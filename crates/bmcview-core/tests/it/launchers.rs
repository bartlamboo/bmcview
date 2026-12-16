//! Launchers end to end: what the config file accepts, and what a started
//! program really receives.
//!
//! The helper program is this test binary itself: started with
//! `--exact launchers::argv_helper -- <arguments>`, the test `argv_helper` writes the
//! arguments it got to the file one of them names. That works on every
//! platform without a shell, a script or `/bin/anything`.

use bmcview_core::catalog;
use bmcview_core::config::Config;
use bmcview_core::launchers::{LaunchError, Launcher, Vars};

const OUT: &str = "argv-out=";
const SEPARATOR: &str = "\n--next--\n";

/// Not a test of anything by itself: the recording side of
/// `the_program_gets_each_argument_exactly_as_built`.
#[test]
fn argv_helper() {
    let args: Vec<String> = std::env::args().collect();
    let Some(out) = args.iter().find_map(|a| a.strip_prefix(OUT)) else {
        return;
    };
    let from = args.iter().position(|a| a.starts_with(OUT)).unwrap();
    std::fs::write(out, args[from + 1..].join(SEPARATOR)).unwrap();
}

fn recorded(launcher: &Launcher, vars: &Vars, out: &std::path::Path) -> Vec<String> {
    let mut child = launcher.spawn(vars).unwrap();
    assert!(child.wait().unwrap().success());
    std::fs::read_to_string(out)
        .unwrap()
        .split(SEPARATOR)
        .map(str::to_owned)
        .collect()
}

#[test]
fn the_program_gets_each_argument_exactly_as_built() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("argv");
    let exe = std::env::current_exe().unwrap();
    let launcher = Launcher {
        name: "record".into(),
        argv: vec![
            exe.to_string_lossy().into_owned(),
            "--exact".into(),
            "launchers::argv_helper".into(),
            "--".into(),
            format!("{OUT}{}", out.display()),
            "{user}@{host}".into(),
            "port={port}".into(),
            "{name}".into(),
            "$HOME %PATH% `id` $(id) * ~ ; & | > x".into(),
            "".into(),
        ],
    };
    launcher.validate().unwrap();
    // Everything a shell would act on, in a value that comes from the entry.
    let name = "rack 4\"; echo $HOME `id` $(id) %PATH% * && x | y > z 'q' {host}";
    let vars = Vars {
        host: "bmc.example".into(),
        port: 8443,
        name: name.into(),
        user: "operator".into(),
    };
    let got = recorded(&launcher, &vars, &out);
    assert_eq!(
        got,
        [
            "operator@bmc.example",
            "port=8443",
            name,
            "$HOME %PATH% `id` $(id) * ~ ; & | > x",
            "",
        ],
        "an argument was split, expanded or changed on its way to the program"
    );

    // Twin: the recording really depends on the values (it is not a file
    // left over from the run above).
    let vars = Vars {
        host: "other.example".into(),
        port: 1,
        name: "n".into(),
        user: "u".into(),
    };
    assert_eq!(
        recorded(&launcher, &vars, &out)[..3],
        ["u@other.example", "port=1", "n"]
    );
}

#[test]
fn a_refused_value_starts_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("argv");
    let exe = std::env::current_exe().unwrap();
    let launcher = Launcher {
        name: "record".into(),
        argv: vec![
            exe.to_string_lossy().into_owned(),
            "--exact".into(),
            "launchers::argv_helper".into(),
            "--".into(),
            format!("{OUT}{}", out.display()),
            "{host}".into(),
        ],
    };
    let vars = Vars {
        host: "-oProxyCommand=x".into(),
        port: 443,
        name: "n".into(),
        user: "u".into(),
    };
    assert!(matches!(
        launcher.spawn(&vars),
        Err(LaunchError::OptionInjection {
            placeholder: "host",
            ..
        })
    ));
    assert!(
        !out.exists(),
        "the program ran although the value was refused"
    );
}

#[test]
fn a_program_that_does_not_exist_is_an_error_not_a_panic() {
    let launcher = Launcher {
        name: "gone".into(),
        argv: vec!["bmcview-no-such-program-7731".into(), "{host}".into()],
    };
    let vars = Vars {
        host: "h".into(),
        port: 1,
        name: "n".into(),
        user: "u".into(),
    };
    assert!(matches!(
        launcher.spawn(&vars),
        Err(LaunchError::Spawn { .. })
    ));
}

#[test]
fn the_config_file_holds_launchers_and_refuses_a_password_placeholder() {
    let good = "[[launcher]]\nname = \"SSH\"\nargv = [\"ssh\", \"-p\", \"22\", \"{user}@{host}\"]\n\n\
                [[launcher]]\nname = \"Ticket\"\nargv = [\"xdg-open\", \"https://tickets.example/?q={name}\"]\n";
    let config = Config::from_toml(good).unwrap();
    assert_eq!(config.launchers.len(), 2);
    assert_eq!(config.launcher("SSH").unwrap().argv[3], "{user}@{host}");
    assert!(config.launcher("ssh").is_none());
    // It survives a save and a load unchanged.
    assert_eq!(
        Config::from_toml(&config.to_toml()).unwrap().launchers,
        config.launchers
    );
    // A config without launchers does not grow a table.
    assert!(!Config::default().to_toml().contains("launcher"));

    for (bad, why) in [
        (
            "argv = [\"ssh\", \"{password}@{host}\"]",
            "never gets a password",
        ),
        (
            "argv = [\"sshpass\", \"-p\", \"{password}\", \"ssh\", \"{host}\"]",
            "never gets a password",
        ),
        ("argv = [\"ssh\", \"{secret}\"]", "is not a placeholder"),
        ("argv = [\"{host}\"]", "must not contain a placeholder"),
        ("argv = []", "empty"),
        ("argv = [\"ssh\"]\nshell = true", "unknown field"),
        ("command = \"ssh {host}\"", "unknown field"),
    ] {
        let text = format!("[[launcher]]\nname = \"x\"\n{bad}\n");
        let err = Config::from_toml(&text).expect_err(bad);
        assert!(err.contains(why), "{bad}: {err}");
    }
    let twice =
        "[[launcher]]\nname = \"a\"\nargv = [\"x\"]\n[[launcher]]\nname = \"a\"\nargv = [\"y\"]\n";
    assert!(Config::from_toml(twice).is_err());
}

#[test]
fn a_shared_catalog_cannot_define_a_launcher() {
    // The same lines the personal config accepts.
    let text = "[[launcher]]\nname = \"SSH\"\nargv = [\"ssh\", \"{host}\"]\n";
    assert!(Config::from_toml(text).is_ok());
    let err = catalog::parse(text).expect_err("a catalog with a launcher was accepted");
    assert!(err.to_string().contains("launcher"), "{err}");
}
