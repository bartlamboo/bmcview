//! A server's own sign-in page, shown in a window of the browser that is
//! installed on this computer.
//!
//! Some servers do not take a user name and a password themselves: they
//! send the user to the sign-in page of an identity provider and keep the
//! result in a session cookie only a browser gets. This module shows that
//! page in a window of its own and, once the window is back at the server,
//! asks the server from inside that page for what the application needs
//! (one `POST`, same origin, so the cookie goes along and never leaves the
//! browser).
//!
//! Which browser: the one the user made the default of this computer
//! ([`default_browser`]) when it is of a family this module can drive, else
//! another installed one ([`find_browser`]). Each family has its own way of
//! being driven ([`Family`]).
//!
//! How:
//! - The browser is started with a profile directory of its own. The user's
//!   own browser profile is not touched.
//! - A Chromium-family browser shows one window without tabs or address bar
//!   (`--app=`) and is driven over a pipe only this process holds
//!   (`--remote-debugging-pipe`), never over a network port: a debugging
//!   port on the loopback address is open to every local user.
//! - Firefox has no such pipe; how its control channel is kept to this
//!   process is in [`firefox`].
//! - Script is evaluated in a page only while that page is on the server's
//!   own origin ([`on_origin`]). On the identity provider's pages nothing is
//!   read and nothing is run.
//! - Nothing is retried: the page is asked until it answers something else
//!   than "not signed in yet", the user closes the window, or the time is
//!   up.

mod default;
mod firefox;

pub use default::default_browser;

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use bmcview_driver_api::{Error, ErrorKind};
use serde_json::{Value, json};

/// Overrides the search for a browser: the path of its program.
pub const BROWSER_ENV: &str = "BMCVIEW_BROWSER";

/// What to show and what to ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// The address the window opens.
    pub start: String,
    /// `scheme://host[:port]` of the server. Script runs only on pages of
    /// exactly this origin.
    pub origin: String,
    /// The path that is `POST`ed to, from a page of the origin, to learn
    /// whether the sign-in is complete.
    pub exchange: String,
    /// The status that path answers while nobody is signed in yet.
    pub waiting: u16,
}

/// What the exchange answered. The body may hold a token: `Debug` hides it.
#[derive(Clone, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    pub body: String,
}

impl std::fmt::Debug for Answer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Answer")
            .field("status", &self.status)
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .finish()
    }
}

/// A family of browsers that is driven the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// Chrome, Edge, Chromium, Brave, Vivaldi.
    Chromium,
    Firefox,
}

impl Family {
    /// The family of the browser whose program is `program`, by its name.
    /// `None`: not a browser this module can drive.
    pub fn of(program: &Path) -> Option<Self> {
        let name = program.file_name()?.to_string_lossy().to_lowercase();
        if name.contains("firefox") {
            return Some(Self::Firefox);
        }
        ["chrome", "chromium", "edge", "brave", "vivaldi"]
            .iter()
            .any(|n| name.contains(n))
            .then_some(Self::Chromium)
    }
}

/// How the browser is started.
#[derive(Debug, Clone)]
pub struct Launch {
    pub browser: PathBuf,
    /// How it is driven.
    pub family: Family,
    /// The profile directory of this window; created when missing. What the
    /// identity provider remembers about the user is in here.
    pub profile: PathBuf,
    /// More arguments for the browser (tests: no visible window).
    pub extra: Vec<String>,
    /// How long the user may take.
    pub limit: Duration,
}

impl Launch {
    /// The family follows from the program's name; a name that says
    /// nothing is taken for a Chromium-family browser.
    pub fn new(browser: PathBuf, profile: PathBuf) -> Self {
        Self {
            family: Family::of(&browser).unwrap_or(Family::Chromium),
            browser,
            profile,
            extra: Vec::new(),
            limit: Duration::from_secs(600),
        }
    }
}

/// The largest exchange answer that is taken over, in characters.
const MAX_BODY: usize = 64 * 1024;
/// How often the window is looked at.
const LOOK_EVERY: Duration = Duration::from_millis(400);
/// One request to the browser.
const CALL_LIMIT: Duration = Duration::from_secs(15);
/// A browser that shows no page this long after its start has no window.
const FIRST_PAGE: Duration = Duration::from_secs(20);
/// What a browser gets to leave by itself before it is stopped.
const LEAVE: Duration = Duration::from_secs(5);

/// The browser to use: [`BROWSER_ENV`] when set; else the default browser
/// of this computer when it is one this module can drive; else the first
/// installed one at a well-known place. May start a helper program of the
/// system: call it off the runtime.
pub fn find_browser() -> Option<PathBuf> {
    if let Some(named) = std::env::var_os(BROWSER_ENV).filter(|v| !v.is_empty()) {
        let path = PathBuf::from(named);
        return path.is_file().then_some(path);
    }
    default_browser()
        .filter(|p| Family::of(p).is_some())
        .or_else(|| installed(Family::Chromium))
        .or_else(|| installed(Family::Firefox))
}

/// The first installed browser of `family` at a well-known place.
pub fn installed(family: Family) -> Option<PathBuf> {
    let places = match family {
        Family::Chromium => candidates(),
        Family::Firefox => firefox::candidates(),
    };
    places.into_iter().find(|p| p.is_file())
}

#[cfg(target_os = "windows")]
fn candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let roots: Vec<PathBuf> = ["ProgramFiles(x86)", "ProgramFiles", "LocalAppData"]
        .iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .collect();
    for tail in [
        r"Microsoft\Edge\Application\msedge.exe",
        r"Google\Chrome\Application\chrome.exe",
        r"Chromium\Application\chrome.exe",
        r"BraveSoftware\Brave-Browser\Application\brave.exe",
    ] {
        for root in &roots {
            out.push(root.join(tail));
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut roots = vec![PathBuf::from("/Applications")];
    if let Some(home) = std::env::var_os("HOME") {
        roots.push(PathBuf::from(home).join("Applications"));
    }
    for (app, program) in [
        ("Google Chrome.app", "Google Chrome"),
        ("Microsoft Edge.app", "Microsoft Edge"),
        ("Chromium.app", "Chromium"),
        ("Brave Browser.app", "Brave Browser"),
    ] {
        for root in &roots {
            out.push(root.join(app).join("Contents/MacOS").join(program));
        }
    }
    out
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    for name in [
        "google-chrome",
        "google-chrome-stable",
        "microsoft-edge",
        "microsoft-edge-stable",
        "chromium",
        "chromium-browser",
        "brave-browser",
    ] {
        for dir in &dirs {
            out.push(dir.join(name));
        }
    }
    out
}

/// Is `url` a page of `origin` (`scheme://host[:port]`, no trailing slash)?
/// Exact: a longer host name, a user name in front of another host or
/// another port is not.
pub fn on_origin(url: &str, origin: &str) -> bool {
    if origin.is_empty() || !origin.contains("://") {
        return false;
    }
    let Some(rest) = url.strip_prefix(origin) else {
        return false;
    };
    matches!(rest.chars().next(), None | Some('/' | '?' | '#'))
}

/// Shows the page and returns what the exchange answered once that is
/// something else than [`Page::waiting`]. Blocks; call it off the runtime
/// ([`sign_in`] does).
pub fn sign_in_blocking(launch: &Launch, page: &Page) -> Result<Answer, Error> {
    private_dir(&launch.profile).map_err(|e| {
        Error::new(
            ErrorKind::Local,
            format!("the profile directory of the sign-in window: {e}"),
        )
    })?;
    let mut browser: Box<dyn Driver> = match launch.family {
        Family::Chromium => Box::new(Browser::start(launch, &page.start)?),
        Family::Firefox => Box::new(firefox::Firefox::start(launch, &page.start)?),
    };
    let result = watch(browser.as_mut(), page, launch.limit);
    browser.leave();
    result
}

/// One started browser.
trait Driver {
    /// The pages that are open now: what names each, and its address.
    fn pages(&mut self) -> Result<Vec<(String, String)>, Error>;
    /// Asks the exchange from inside one page of the server's origin.
    /// `None`: the page could not be asked right now (it is loading, it
    /// moved on, or the request failed).
    fn ask(&mut self, id: &str, page: &Page) -> Result<Option<Answer>, Error>;
    /// Ends the browser: asked first, stopped when it does not go.
    fn leave(&mut self);
}

/// The script that asks the exchange. It answers `null` on a page that is
/// not of the origin (the page may have moved on since it was listed), else
/// a promise of `{"status":…,"body":…}` as text.
fn exchange_script(page: &Page) -> String {
    let origin = Value::from(page.origin.as_str()).to_string();
    let path = Value::from(page.exchange.as_str()).to_string();
    format!(
        "location.origin!=={origin}?null:fetch({path},{{method:'POST',\
         credentials:'same-origin',cache:'no-store',redirect:'error'}})\
         .then(r=>r.text().then(t=>JSON.stringify(\
         {{status:r.status,body:t.slice(0,{MAX_BODY})}})))"
    )
}

/// What [`exchange_script`] returned, as an answer.
fn parse_answer(text: &str) -> Option<Answer> {
    let parsed = serde_json::from_str::<Value>(text).ok()?;
    Some(Answer {
        status: u16::try_from(parsed["status"].as_u64()?).unwrap_or(0),
        body: parsed["body"].as_str()?.to_owned(),
    })
}

fn watch(browser: &mut dyn Driver, page: &Page, limit: Duration) -> Result<Answer, Error> {
    let started = Instant::now();
    let mut seen_page = false;
    loop {
        if started.elapsed() > limit {
            return Err(Error::new(
                ErrorKind::Timeout,
                "the sign-in was not completed in time",
            ));
        }
        let pages = browser.pages()?;
        if pages.is_empty() {
            // The window is gone (on some systems the browser stays).
            if seen_page || started.elapsed() > FIRST_PAGE {
                return Err(closed());
            }
        } else {
            seen_page = true;
        }
        for (id, url) in &pages {
            if !on_origin(url, &page.origin) {
                continue;
            }
            if let Some(answer) = browser.ask(id, page)?
                && answer.status != page.waiting
            {
                return Ok(answer);
            }
        }
        std::thread::sleep(LOOK_EVERY);
    }
}

/// [`sign_in_blocking`] on a thread of its own.
pub async fn sign_in(launch: Launch, page: Page) -> Result<Answer, Error> {
    tokio::task::spawn_blocking(move || sign_in_blocking(&launch, &page))
        .await
        .unwrap_or_else(|e| Err(Error::new(ErrorKind::Local, e.to_string())))
}

/// Creates the profile directory, for this user only: what is in it signs
/// in as the user.
fn private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}

fn closed() -> Error {
    Error::new(
        ErrorKind::Disconnected,
        "the sign-in window was closed before the sign-in was complete",
    )
}

struct Browser {
    child: Child,
    to: Box<dyn Write + Send>,
    from: mpsc::Receiver<Value>,
    next: u64,
}

impl Browser {
    fn start(launch: &Launch, url: &str) -> Result<Self, Error> {
        let mut cmd = Command::new(&launch.browser);
        cmd.arg("--remote-debugging-pipe")
            .arg(format!("--user-data-dir={}", launch.profile.display()))
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--window-size=560,760")
            .args(&launch.extra)
            .arg(format!("--app={url}"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let (child, to, from) = pipes::spawn(cmd).map_err(|e| {
            Error::new(
                ErrorKind::Local,
                format!("starting {}: {e}", launch.browser.display()),
            )
        })?;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || read_messages(from, &tx));
        Ok(Self {
            child,
            to,
            from: rx,
            next: 0,
        })
    }

    /// One request and its answer. Events in between are dropped. An error
    /// the browser reports for the request comes back as `Ok(Err(text))`.
    fn call(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
    ) -> Result<Result<Value, String>, Error> {
        self.next += 1;
        let id = self.next;
        let mut message = json!({"id": id, "method": method, "params": params});
        if let Some(session) = session {
            message["sessionId"] = Value::from(session);
        }
        let mut bytes = serde_json::to_vec(&message)
            .map_err(|e| Error::new(ErrorKind::Local, e.to_string()))?;
        bytes.push(0);
        if self
            .to
            .write_all(&bytes)
            .and_then(|()| self.to.flush())
            .is_err()
        {
            return Err(closed());
        }
        let until = Instant::now() + CALL_LIMIT;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            match self.from.recv_timeout(left) {
                Ok(mut answer) => {
                    if answer.get("id").and_then(Value::as_u64) != Some(id) {
                        continue;
                    }
                    if let Some(error) = answer.get("error") {
                        let text = error
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("error")
                            .to_owned();
                        return Ok(Err(text));
                    }
                    return Ok(Ok(answer["result"].take()));
                }
                Err(RecvTimeoutError::Disconnected) => return Err(closed()),
                Err(RecvTimeoutError::Timeout) => {
                    return Err(Error::new(
                        ErrorKind::Timeout,
                        "the browser of the sign-in window does not answer",
                    ));
                }
            }
        }
    }

    fn ask_attached(&mut self, session: &str, page: &Page) -> Result<Option<Answer>, Error> {
        let result = self.call(
            "Runtime.evaluate",
            json!({
                "expression": exchange_script(page),
                "awaitPromise": true,
                "returnByValue": true,
            }),
            Some(session),
        )?;
        let Ok(result) = result else {
            return Ok(None);
        };
        if !result["exceptionDetails"].is_null() {
            return Ok(None);
        }
        Ok(result["result"]["value"].as_str().and_then(parse_answer))
    }
}

impl Driver for Browser {
    fn pages(&mut self) -> Result<Vec<(String, String)>, Error> {
        let targets = match self.call("Target.getTargets", json!({}), None)? {
            Ok(t) => t,
            Err(text) => return Err(Error::new(ErrorKind::Protocol, text)),
        };
        Ok(targets["targetInfos"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .filter(|t| t["type"] == "page")
            .filter_map(|t| {
                Some((
                    t["targetId"].as_str()?.to_owned(),
                    t["url"].as_str()?.to_owned(),
                ))
            })
            .collect())
    }

    fn ask(&mut self, target: &str, page: &Page) -> Result<Option<Answer>, Error> {
        let attached = self.call(
            "Target.attachToTarget",
            json!({"targetId": target, "flatten": true}),
            None,
        )?;
        let Ok(attached) = attached else {
            return Ok(None);
        };
        let Some(session) = attached["sessionId"].as_str().map(str::to_owned) else {
            return Ok(None);
        };
        let answer = self.ask_attached(&session, page);
        let _ = self.call(
            "Target.detachFromTarget",
            json!({"sessionId": session}),
            None,
        )?;
        answer
    }

    fn leave(&mut self) {
        self.next += 1;
        let bye = json!({"id": self.next, "method": "Browser.close", "params": {}});
        if let Ok(mut bytes) = serde_json::to_vec(&bye) {
            bytes.push(0);
            let _ = self.to.write_all(&bytes).and_then(|()| self.to.flush());
        }
        wait_or_stop(&mut self.child);
    }
}

/// Gives a browser that was asked to go the time to do so, then stops it.
fn wait_or_stop(child: &mut Child) {
    let until = Instant::now() + LEAVE;
    while Instant::now() < until {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Messages are JSON, each ended by a zero byte.
fn read_messages(mut from: Box<dyn Read + Send>, tx: &mpsc::Sender<Value>) {
    let mut pending = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let n = match from.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        pending.extend_from_slice(&chunk[..n]);
        while let Some(end) = pending.iter().position(|b| *b == 0) {
            let message: Vec<u8> = pending.drain(..=end).collect();
            if let Ok(value) = serde_json::from_slice::<Value>(&message[..end])
                && tx.send(value).is_err()
            {
                return;
            }
        }
    }
}

/// Starting the browser with the two pipes it is driven over.
mod pipes {
    use std::io::{Read, Write};
    use std::process::{Child, Command};

    type Started = (Child, Box<dyn Write + Send>, Box<dyn Read + Send>);

    /// The browser reads requests from descriptor 3 and writes to 4.
    #[cfg(unix)]
    pub fn spawn(mut cmd: Command) -> std::io::Result<Started> {
        use command_fds::{CommandFdExt, FdMapping};
        use std::os::fd::OwnedFd;

        let (their_in, our_out) = std::io::pipe()?;
        let (our_in, their_out) = std::io::pipe()?;
        cmd.fd_mappings(vec![
            FdMapping {
                parent_fd: OwnedFd::from(their_in),
                child_fd: 3,
            },
            FdMapping {
                parent_fd: OwnedFd::from(their_out),
                child_fd: 4,
            },
        ])
        .map_err(|e| std::io::Error::other(e.to_string()))?;
        let child = cmd.spawn()?;
        // The command holds the browser's ends: without this the read side
        // here never sees the browser go.
        drop(cmd);
        Ok((child, Box::new(our_out), Box::new(our_in)))
    }

    /// The browser is told the two handles by number; they are made
    /// inheritable for it.
    #[cfg(windows)]
    pub fn spawn(mut cmd: Command) -> std::io::Result<Started> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};

        let (their_in, our_out) = std::io::pipe()?;
        let (our_in, their_out) = std::io::pipe()?;
        for handle in [their_in.as_raw_handle(), their_out.as_raw_handle()] {
            // SAFETY: `handle` is a pipe handle this function owns and that
            // stays open until after the call; the call only sets a flag.
            let ok =
                unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
            if ok == 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        cmd.arg(format!(
            "--remote-debugging-io-pipes={},{}",
            their_in.as_raw_handle() as usize,
            their_out.as_raw_handle() as usize
        ));
        let child = cmd.spawn()?;
        drop((their_in, their_out));
        Ok((child, Box::new(our_out), Box::new(our_in)))
    }
}

/// The profile directory of the sign-in window for the server called
/// `name`, under `root`.
pub fn profile_dir(root: &Path, name: &str) -> PathBuf {
    let safe: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    root.join(safe)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_exact_origin_counts() {
        let origin = "https://srv.example";
        for yes in [
            "https://srv.example",
            "https://srv.example/",
            "https://srv.example/a/b?c#d",
            "https://srv.example?x",
            "https://srv.example#x",
        ] {
            assert!(on_origin(yes, origin), "{yes}");
        }
        for no in [
            "https://srv.example.evil.test/",
            "https://srv.example@evil.test/",
            "https://srv.example:8443/",
            "https://srv.examplex/",
            "http://srv.example/",
            "https://login.other.test/?redirect=https://srv.example/",
            "about:blank",
            "",
        ] {
            assert!(!on_origin(no, origin), "{no}");
        }
        assert!(!on_origin("anything", ""));
        assert!(!on_origin("srv.example/", "srv.example"));
        assert!(on_origin(
            "https://srv.example:8443/x",
            "https://srv.example:8443"
        ));
    }

    #[test]
    fn debug_of_an_answer_hides_the_body() {
        let answer = Answer {
            status: 200,
            body: "{\"access_token\":\"very-secret\"}".into(),
        };
        let shown = format!("{answer:?}");
        assert!(!shown.contains("very-secret"), "{shown}");
        assert!(shown.contains("200"));
    }

    #[test]
    fn the_family_follows_from_the_name_of_the_program() {
        for (program, family) in [
            ("/usr/bin/firefox", Some(Family::Firefox)),
            ("/usr/bin/firefox-esr", Some(Family::Firefox)),
            (
                "/Applications/Firefox.app/Contents/MacOS/firefox",
                Some(Family::Firefox),
            ),
            (
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                Some(Family::Chromium),
            ),
            ("/usr/bin/chromium-browser", Some(Family::Chromium)),
            ("/opt/x/msedge.exe", Some(Family::Chromium)),
            ("/usr/bin/brave-browser", Some(Family::Chromium)),
            ("/Applications/Safari.app/Contents/MacOS/Safari", None),
            ("/usr/bin/epiphany", None),
        ] {
            assert_eq!(Family::of(Path::new(program)), family, "{program}");
        }
        // A name that says nothing is driven as before.
        let launch = Launch::new("/x/browser".into(), "/p".into());
        assert_eq!(launch.family, Family::Chromium);
        let launch = Launch::new("/usr/bin/firefox".into(), "/p".into());
        assert_eq!(launch.family, Family::Firefox);
    }

    #[test]
    fn the_script_asks_nothing_on_another_origin() {
        let page = Page {
            start: "https://srv.example/".into(),
            origin: "https://srv.example".into(),
            exchange: "/api/x".into(),
            waiting: 401,
        };
        let script = exchange_script(&page);
        assert!(
            script.starts_with(r#"location.origin!=="https://srv.example"?null:fetch("/api/x","#),
            "{script}"
        );
        assert_eq!(
            parse_answer(r#"{"status":200,"body":"b"}"#),
            Some(Answer {
                status: 200,
                body: "b".into()
            })
        );
        assert_eq!(parse_answer("null"), None);
        assert_eq!(parse_answer(r#"{"status":200}"#), None);
    }

    #[test]
    fn profile_names_stay_inside_the_root() {
        let root = Path::new("/r");
        assert_eq!(profile_dir(root, "carlo"), Path::new("/r/carlo"));
        assert_eq!(profile_dir(root, "../x y"), Path::new("/r/.._x_y"));
    }
}
