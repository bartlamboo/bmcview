//! Where a login's user name and secret come from: the keychain entry of a
//! profile, a prompt, or a helper command.
// Most cases start a helper script and are Unix-only; elsewhere their
// imports and helpers are unused.
#![cfg_attr(not(unix), allow(unused_imports, dead_code))]

use crate::common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bmcview_core::config::{Bmc, Config, Profile, Source};
use bmcview_core::credentials::{
    self, CommandFailure, CredentialError, NoPrompt, PromptRequest, Prompter, Resolver, SourceKind,
    Vars,
};
use bmcview_core::paths::Paths;
use bmcview_core::secrets::{MemoryStore, Secret, SecretStore};

/// The one log file of this test binary (logging starts once per process).
/// It lives in cargo's directory for test files and starts empty.
fn log_file() -> &'static Path {
    static LOG: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    LOG.get_or_init(|| {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("credentials-log");
        let _ = std::fs::remove_dir_all(&dir);
        let file = Paths::under(&dir).log_file();
        bmcview_core::logging::init(&file);
        file
    })
}

fn bmc(id: &str, host: &str, username: &str, profile: Option<&str>) -> Bmc {
    let mut b = Bmc::new(id, host, "generic", username);
    b.id = id.into();
    b.profile = profile.map(str::to_owned);
    b
}

fn config(profiles: Vec<Profile>, bmcs: Vec<Bmc>) -> Config {
    let mut cfg = Config::default();
    for p in profiles {
        cfg.upsert_profile(p).unwrap();
    }
    for b in bmcs {
        cfg.upsert_without_driver(b).unwrap();
    }
    cfg
}

fn profile(name: &str, username: &str, source: Source) -> Profile {
    Profile {
        name: name.into(),
        username: username.into(),
        source,
    }
}

#[test]
fn two_bmcs_on_one_profile_get_the_same_secret() {
    let store = Arc::new(MemoryStore::new());
    store
        .set(
            &credentials::profile_entry("lab"),
            &Secret::new("shared-value"),
        )
        .unwrap();
    store
        .set(&credentials::bmc_entry("solo"), &Secret::new("own-value"))
        .unwrap();
    // A BMC's own entry does not win over its profile.
    store
        .set(
            &credentials::bmc_entry("a"),
            &Secret::new("stale-own-value"),
        )
        .unwrap();
    let cfg = config(
        vec![
            profile("lab", "labadmin", Source::Keychain),
            profile("nameless", "", Source::Keychain),
        ],
        vec![
            bmc("a", "192.0.2.1", "ignored", Some("lab")),
            bmc("b", "192.0.2.2", "", Some("lab")),
            bmc("solo", "192.0.2.3", "root", None),
            bmc("c", "192.0.2.4", "per-bmc-user", Some("nameless")),
        ],
    );
    let resolver = Resolver::new(store.clone(), Arc::new(NoPrompt));

    let a = resolver.resolve(&cfg, cfg.get("a").unwrap()).unwrap();
    let b = resolver.resolve(&cfg, cfg.get("b").unwrap()).unwrap();
    assert_eq!(a.secret.expose(), "shared-value");
    assert_eq!(b.secret.expose(), "shared-value");
    assert_eq!(
        (a.username.as_str(), b.username.as_str()),
        ("labadmin", "labadmin")
    );
    assert_eq!(a.guard_key, b.guard_key, "one credential, one guard key");
    assert_eq!(a.guard_key, "profile:lab");
    assert_eq!(a.source, SourceKind::Keychain);
    assert_eq!(a.credentials().username, "labadmin");

    let solo = resolver.resolve(&cfg, cfg.get("solo").unwrap()).unwrap();
    assert_eq!(
        (solo.username.as_str(), solo.secret.expose()),
        ("root", "own-value")
    );
    assert_eq!(solo.guard_key, "bmc:solo");
    assert_ne!(solo.guard_key, a.guard_key);

    // Changing the one entry changes it for both.
    store
        .set(&credentials::profile_entry("lab"), &Secret::new("rotated"))
        .unwrap();
    for id in ["a", "b"] {
        assert_eq!(
            resolver
                .resolve(&cfg, cfg.get(id).unwrap())
                .unwrap()
                .secret
                .expose(),
            "rotated"
        );
    }

    // A profile without a user name takes the BMC's; without a stored
    // secret it says so and names the profile.
    match resolver.resolve(&cfg, cfg.get("c").unwrap()) {
        Err(CredentialError::NoSecret(what)) => assert!(what.contains("nameless"), "{what}"),
        other => panic!("{other:?}"),
    }
    store
        .set(&credentials::profile_entry("nameless"), &Secret::new("n"))
        .unwrap();
    assert_eq!(
        resolver
            .resolve(&cfg, cfg.get("c").unwrap())
            .unwrap()
            .username,
        "per-bmc-user"
    );

    // A profile that is not in the config (a hand-built entry).
    let stray = bmc("z", "192.0.2.9", "u", Some("gone"));
    assert!(
        matches!(resolver.resolve(&cfg, &stray), Err(CredentialError::UnknownProfile(p)) if p == "gone")
    );

    // The debug form of a resolved credential shows no secret.
    assert!(!format!("{a:?}").contains("shared-value"));
}

#[test]
fn the_entry_names_cannot_collide() {
    // A BMC id may not contain ':', so no id can equal a profile's or a
    // proxy's entry.
    let mut cfg = Config::default();
    let clash = bmc("profile:lab", "192.0.2.1", "u", None);
    assert!(cfg.upsert_without_driver(clash).is_err());
    assert_eq!(credentials::profile_entry("lab"), "profile:lab");
    assert_eq!(credentials::proxy_entry("lab"), "proxy:lab");
    assert_eq!(credentials::bmc_entry("lab"), "lab");

    let store = Arc::new(MemoryStore::new());
    store
        .set(
            &credentials::proxy_entry("jump"),
            &Secret::new("jump-value"),
        )
        .unwrap();
    let resolver = Resolver::new(store, Arc::new(NoPrompt));
    assert_eq!(
        resolver.proxy_password("jump").unwrap().unwrap().expose(),
        "jump-value"
    );
    assert!(resolver.proxy_password("other").unwrap().is_none());
}

/// Counts the questions and answers each with the next secret.
struct Asker {
    asked: Mutex<Vec<PromptRequest>>,
    count: AtomicUsize,
    answers: Vec<Option<&'static str>>,
}

impl Asker {
    fn new(answers: &[Option<&'static str>]) -> Arc<Self> {
        Arc::new(Self {
            asked: Mutex::new(Vec::new()),
            count: AtomicUsize::new(0),
            answers: answers.to_vec(),
        })
    }
    fn count(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }
}

impl Prompter for Asker {
    fn ask(&self, request: &PromptRequest) -> Option<Secret> {
        let n = self.count.fetch_add(1, Ordering::SeqCst);
        self.asked.lock().unwrap().push(request.clone());
        self.answers.get(n).copied().flatten().map(Secret::new)
    }
}

#[test]
fn a_prompted_secret_is_asked_once_and_written_nowhere() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::under(dir.path());
    let typed = "NEEDLE-typed-at-the-prompt-7c2e";
    let cfg = config(
        vec![profile(
            "NEEDLE-profile-name-19ab",
            "operator",
            Source::Prompt,
        )],
        vec![
            bmc("a", "192.0.2.1", "", Some("NEEDLE-profile-name-19ab")),
            bmc("b", "192.0.2.2", "", Some("NEEDLE-profile-name-19ab")),
        ],
    );
    cfg.save(&paths.config_file()).unwrap();
    let log = log_file();

    let asker = Asker::new(&[Some(typed), Some("second-answer"), None]);
    let resolver = Resolver::new(Arc::new(MemoryStore::new()), asker.clone());

    let a = resolver.resolve(&cfg, cfg.get("a").unwrap()).unwrap();
    let b = resolver.resolve(&cfg, cfg.get("b").unwrap()).unwrap();
    assert_eq!((a.secret.expose(), b.secret.expose()), (typed, typed));
    assert_eq!(a.source, SourceKind::Prompt);
    assert_eq!(asker.count(), 1, "two BMCs on one profile are one question");
    assert_eq!(
        asker.asked.lock().unwrap()[0],
        PromptRequest {
            profile: "NEEDLE-profile-name-19ab".into(),
            username: "operator".into()
        }
    );

    // Saving again with the secret resolved still writes none of it.
    cfg.save(&paths.config_file()).unwrap();
    // The search finds what is on disk (the profile name, in the config)...
    assert_eq!(
        common::files_containing(dir.path(), "NEEDLE-profile-name-19ab"),
        [paths.config_file()]
    );
    // ...and not the secret, anywhere under the data directory.
    assert_eq!(
        common::files_containing(dir.path(), typed),
        Vec::<PathBuf>::new()
    );
    // Nor in the log, which does take lines from this thread.
    tracing::warn!("NEEDLE-marker-of-the-prompt-test");
    let log_text = std::fs::read_to_string(log).unwrap();
    assert!(log_text.contains("NEEDLE-marker-of-the-prompt-test"));
    assert!(!log_text.contains(typed));

    // Forgetting (after a refused login) asks again; a cancel is an error
    // and is not remembered as an answer.
    resolver.forget_prompted("NEEDLE-profile-name-19ab");
    assert_eq!(
        resolver
            .resolve(&cfg, cfg.get("b").unwrap())
            .unwrap()
            .secret
            .expose(),
        "second-answer"
    );
    assert_eq!(asker.count(), 2);
    resolver.forget_prompted("NEEDLE-profile-name-19ab");
    assert!(matches!(
        resolver.resolve(&cfg, cfg.get("a").unwrap()),
        Err(CredentialError::PromptCancelled(_))
    ));
    assert!(resolver.resolve(&cfg, cfg.get("a").unwrap()).is_err());
    assert_eq!(
        asker.count(),
        4,
        "a cancelled prompt is asked again next time"
    );
}

#[test]
fn a_prompt_from_two_threads_is_one_question() {
    let cfg = Arc::new(config(
        vec![profile("p", "u", Source::Prompt)],
        (0..8)
            .map(|n| bmc(&format!("b{n}"), &format!("192.0.2.{n}"), "", Some("p")))
            .collect(),
    ));
    let asker = Asker::new(&[Some("once")]);
    let resolver = Arc::new(Resolver::new(Arc::new(MemoryStore::new()), asker.clone()));
    let threads: Vec<_> = (0..8)
        .map(|n| {
            let (cfg, resolver) = (cfg.clone(), resolver.clone());
            std::thread::spawn(move || {
                let b = cfg.get(&format!("b{n}")).unwrap();
                resolver
                    .resolve(&cfg, b)
                    .unwrap()
                    .secret
                    .expose()
                    .to_owned()
            })
        })
        .collect();
    for t in threads {
        assert_eq!(t.join().unwrap(), "once");
    }
    assert_eq!(asker.count(), 1);
}

/// Writes a helper script. It is run as `/bin/sh <script> ...`.
#[cfg(unix)]
fn script(dir: &Path, name: &str, body: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, body).unwrap();
    path.to_str().unwrap().to_owned()
}

#[cfg(unix)]
fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

#[cfg(unix)]
const VARS: Vars = Vars {
    profile: "lab",
    host: "192.0.2.7",
    user: "admin",
};

#[cfg(unix)]
#[test]
fn the_command_gets_its_arguments_verbatim() {
    let dir = tempfile::tempdir().unwrap();
    let tmp = dir.path().to_str().unwrap();
    // The helper writes its arguments, one per line, next to itself.
    let helper = script(
        dir.path(),
        "helper.sh",
        "out=\"$(dirname \"$0\")/args\"\n: > \"$out\"\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> \"$out\"; done\necho the-secret\necho a second line\n",
    );
    let hostile = [
        format!("; touch {tmp}/x"),
        format!("$(touch {tmp}/x)"),
        format!("`touch {tmp}/x`"),
        format!("a b  c | touch {tmp}/x && touch {tmp}/x"),
        format!("> {tmp}/x"),
        "*".to_string(),
        "--for={profile}@{host} as {user}".to_string(),
        "{unknown} {profile".to_string(),
        String::new(),
    ];
    let mut argv = vec!["/bin/sh".to_string(), helper];
    argv.extend(hostile.iter().cloned());

    let secret = credentials::run_command(&argv, Duration::from_secs(10), &VARS).unwrap();
    assert_eq!(
        secret.expose(),
        "the-secret",
        "the first line, without its line end"
    );

    let seen = std::fs::read_to_string(dir.path().join("args")).unwrap();
    let seen: Vec<&str> = seen.split('\n').collect();
    let mut expected: Vec<String> = hostile.to_vec();
    expected[6] = "--for=lab@192.0.2.7 as admin".into();
    expected.push(String::new()); // the end of the last line
    assert_eq!(seen, expected, "each argument arrived as one argument");
    assert!(
        !dir.path().join("x").exists(),
        "an argument was run by a shell"
    );
    let mut left: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    left.sort();
    assert_eq!(left, ["args", "helper.sh"]);
}

#[cfg(unix)]
#[test]
fn a_placeholder_value_cannot_add_arguments_or_placeholders() {
    let dir = tempfile::tempdir().unwrap();
    let helper = script(
        dir.path(),
        "helper.sh",
        "out=\"$(dirname \"$0\")/args\"\n: > \"$out\"\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> \"$out\"; done\necho s\n",
    );
    let vars = Vars {
        profile: "two words; {host}",
        host: "h -o Proxy=x",
        user: "{profile}",
    };
    let argv = strings(&["/bin/sh", &helper, "{profile}", "{host}", "{user}"]);
    credentials::run_command(&argv, Duration::from_secs(10), &vars).unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.path().join("args")).unwrap(),
        "two words; {host}\nh -o Proxy=x\n{profile}\n"
    );
}

#[cfg(unix)]
fn process_exists(pid: u32) -> bool {
    // Signal 0 only asks whether the process is there. A zombie still
    // counts, so this also catches a child that was killed but never waited
    // for. (`/proc` would do on Linux, but macOS has none.)
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap()
        .success()
}

#[cfg(unix)]
#[test]
fn a_command_past_its_timeout_is_killed() {
    let dir = tempfile::tempdir().unwrap();
    let helper = script(
        dir.path(),
        "slow.sh",
        "echo $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 30\n",
    );
    let started = Instant::now();
    let result = credentials::run_command(
        &strings(&["/bin/sh", &helper]),
        Duration::from_millis(400),
        &VARS,
    );
    let took = started.elapsed();
    assert_eq!(result.unwrap_err(), CommandFailure::Timeout(0));
    assert!(
        took >= Duration::from_millis(400) && took < Duration::from_secs(5),
        "{took:?}"
    );

    let pid: u32 = std::fs::read_to_string(dir.path().join("pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert_ne!(pid, std::process::id());
    assert!(process_exists(std::process::id()), "the check itself works");
    assert!(
        !process_exists(pid),
        "the helper (pid {pid}) is still there"
    );
}

#[cfg(unix)]
#[test]
fn the_timeout_of_the_profile_is_the_one_used() {
    let dir = tempfile::tempdir().unwrap();
    let helper = script(
        dir.path(),
        "slow.sh",
        "echo $$ > \"$(dirname \"$0\")/pid\"\nexec sleep 30\n",
    );
    let cfg = config(
        vec![profile(
            "slow",
            "u",
            Source::Command {
                argv: strings(&["/bin/sh", &helper]),
                timeout_secs: 1,
            },
        )],
        vec![bmc("a", "192.0.2.1", "", Some("slow"))],
    );
    let resolver = Resolver::new(Arc::new(MemoryStore::new()), Arc::new(NoPrompt));
    let started = Instant::now();
    let err = resolver.resolve(&cfg, cfg.get("a").unwrap()).unwrap_err();
    let took = started.elapsed();
    assert!(
        matches!(&err, CredentialError::Command { profile, failure: CommandFailure::Timeout(1) } if profile == "slow"),
        "{err:?}"
    );
    assert!(
        took >= Duration::from_secs(1) && took < Duration::from_secs(6),
        "{took:?}"
    );
    let pid: u32 = std::fs::read_to_string(dir.path().join("pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(!process_exists(pid));
    assert_eq!(err.to_error().kind, bmcview_driver_api::ErrorKind::Local);
}

#[cfg(unix)]
#[test]
fn neither_the_helper_output_nor_the_secret_reaches_the_log() {
    let log_path = log_file();

    let scripts = tempfile::tempdir().unwrap();
    let good = script(
        scripts.path(),
        "good.sh",
        "echo NEEDLE-stderr-of-good-helper >&2\necho NEEDLE-secret-from-helper-e41\n",
    );
    let bad = script(
        scripts.path(),
        "bad.sh",
        "echo NEEDLE-stdout-of-failed-helper\necho NEEDLE-stderr-of-failed-helper >&2\nexit 3\n",
    );
    let silent = script(scripts.path(), "silent.sh", "exit 0\n");
    let cfg = config(
        vec![
            profile(
                "good",
                "u",
                Source::Command {
                    argv: strings(&["/bin/sh", &good]),
                    timeout_secs: 10,
                },
            ),
            profile(
                "NEEDLE-bad-profile",
                "u",
                Source::Command {
                    argv: strings(&["/bin/sh", &bad]),
                    timeout_secs: 10,
                },
            ),
            profile(
                "silent",
                "u",
                Source::Command {
                    argv: strings(&["/bin/sh", &silent]),
                    timeout_secs: 10,
                },
            ),
            profile(
                "missing",
                "u",
                Source::Command {
                    argv: strings(&["/nonexistent/NEEDLE-helper"]),
                    timeout_secs: 10,
                },
            ),
        ],
        vec![
            bmc("g", "192.0.2.1", "", Some("good")),
            bmc("b", "192.0.2.2", "", Some("NEEDLE-bad-profile")),
            bmc("s", "192.0.2.3", "", Some("silent")),
            bmc("m", "192.0.2.4", "", Some("missing")),
        ],
    );
    let resolver = Resolver::new(Arc::new(MemoryStore::new()), Arc::new(NoPrompt));

    let good = resolver.resolve(&cfg, cfg.get("g").unwrap()).unwrap();
    assert_eq!(good.secret.expose(), "NEEDLE-secret-from-helper-e41");
    assert_eq!(good.source, SourceKind::Command);

    let err = resolver.resolve(&cfg, cfg.get("b").unwrap()).unwrap_err();
    assert!(
        matches!(
            &err,
            CredentialError::Command {
                failure: CommandFailure::Exit(Some(3)),
                ..
            }
        ),
        "{err:?}"
    );
    let shown = format!("{err} / {err:?} / {}", err.to_error().detail);
    assert!(!shown.contains("helper"), "{shown}");
    assert!(shown.contains("exit code 3"), "{shown}");

    let err = resolver.resolve(&cfg, cfg.get("s").unwrap()).unwrap_err();
    assert!(
        matches!(
            &err,
            CredentialError::Command {
                failure: CommandFailure::Empty,
                ..
            }
        ),
        "{err:?}"
    );
    let err = resolver.resolve(&cfg, cfg.get("m").unwrap()).unwrap_err();
    assert!(
        matches!(
            &err,
            CredentialError::Command {
                failure: CommandFailure::Spawn(_),
                ..
            }
        ),
        "{err:?}"
    );

    tracing::warn!("NEEDLE-marker-of-the-log-test");
    let log = std::fs::read_to_string(log_path).unwrap();
    assert!(
        log.contains("NEEDLE-marker-of-the-log-test"),
        "the log file takes this thread's lines"
    );

    // The failure was logged (so the absence below means something)...
    assert!(
        log.contains("credential command of profile \"NEEDLE-bad-profile\" failed"),
        "{log}"
    );
    assert!(log.contains("exit code 3"), "{log}");
    // ...without anything the helpers printed, and without the secret.
    for needle in [
        "NEEDLE-stderr-of-failed-helper",
        "NEEDLE-stdout-of-failed-helper",
        "NEEDLE-stderr-of-good-helper",
        "NEEDLE-secret-from-helper-e41",
    ] {
        assert!(!log.contains(needle), "{needle} is in the log:\n{log}");
    }
}

#[cfg(unix)]
#[test]
fn what_counts_as_the_secret() {
    let dir = tempfile::tempdir().unwrap();
    let run = |body: &str| {
        let helper = script(dir.path(), "h.sh", body);
        credentials::run_command(
            &strings(&["/bin/sh", &helper]),
            Duration::from_secs(10),
            &VARS,
        )
    };
    assert_eq!(run("printf 'no line end'").unwrap().expose(), "no line end");
    assert_eq!(
        run("printf 'windows\\r\\nmore\\r\\n'").unwrap().expose(),
        "windows"
    );
    assert_eq!(
        run("printf ' spaces kept \\n'").unwrap().expose(),
        " spaces kept "
    );
    assert_eq!(run("printf '\\n'").unwrap_err(), CommandFailure::Empty);
    assert_eq!(
        run("printf '\\377\\376\\n'").unwrap_err(),
        CommandFailure::NotText
    );
    assert_eq!(
        run("echo value; exit 1").unwrap_err(),
        CommandFailure::Exit(Some(1)),
        "a failed helper's output is not a secret"
    );
    assert_eq!(run("kill -9 $$").unwrap_err(), CommandFailure::Exit(None));
    assert!(matches!(
        credentials::run_command(&[], Duration::from_secs(1), &VARS),
        Err(CommandFailure::Spawn(_))
    ));
    // A helper that reads standard input gets none and does not hang.
    assert_eq!(
        run("read line; echo \"got:$line\"").unwrap().expose(),
        "got:"
    );
}

#[cfg(unix)]
#[test]
fn a_command_secret_is_fetched_each_time() {
    let dir = tempfile::tempdir().unwrap();
    let helper = script(
        dir.path(),
        "count.sh",
        "f=\"$(dirname \"$0\")/calls\"\necho \"$1\" >> \"$f\"\necho \"value-$(wc -l < \"$f\" | tr -d ' ')\"\n",
    );
    let cfg = config(
        vec![profile(
            "c",
            "u",
            Source::Command {
                argv: strings(&["/bin/sh", &helper, "{host}"]),
                timeout_secs: 10,
            },
        )],
        vec![
            bmc("a", "192.0.2.1", "", Some("c")),
            bmc("b", "192.0.2.2", "", Some("c")),
        ],
    );
    let resolver = Resolver::new(Arc::new(MemoryStore::new()), Arc::new(NoPrompt));
    assert_eq!(
        resolver
            .resolve(&cfg, cfg.get("a").unwrap())
            .unwrap()
            .secret
            .expose(),
        "value-1"
    );
    assert_eq!(
        resolver
            .resolve(&cfg, cfg.get("b").unwrap())
            .unwrap()
            .secret
            .expose(),
        "value-2"
    );
    assert_eq!(
        resolver
            .resolve(&cfg, cfg.get("a").unwrap())
            .unwrap()
            .secret
            .expose(),
        "value-3"
    );
    // The helper's own record: called three times, with the host of each BMC.
    assert_eq!(
        std::fs::read_to_string(dir.path().join("calls")).unwrap(),
        "192.0.2.1\n192.0.2.2\n192.0.2.1\n"
    );
}
