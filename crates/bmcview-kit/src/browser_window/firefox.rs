//! Firefox, driven over WebDriver BiDi.
//!
//! Firefox cannot be driven over a pipe: its control channel is a websocket
//! on the loopback address (`--remote-debugging-port`), which other users
//! of this computer can reach too. What keeps it to this process:
//! - Firefox allows ONE control session. This module takes it right after
//!   the start, before the window shows anything the user could type into.
//!   A connection without the session can do nothing, and joining a session
//!   takes its random id, which only this process has.
//! - When the session cannot be taken (somebody else was first), the
//!   browser is stopped at once and the sign-in fails.
//! - The port is chosen by the system (`0`) and read from a file Firefox
//!   writes into the profile directory, which is this user's only.

use std::io::ErrorKind as IoKind;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use bmcview_driver_api::{Error, ErrorKind};
use serde_json::{Value, json};
use tungstenite::{Message, WebSocket};

use super::{
    Answer, CALL_LIMIT, Driver, Launch, Page, closed, exchange_script, parse_answer, private_dir,
    wait_or_stop,
};

/// Where Firefox writes the port of its control channel, in the profile.
const PORT_FILE: &str = "WebDriverBiDiServer.json";
/// A browser that names no port this long after its start does not come.
const START: Duration = Duration::from_secs(60);

/// What a profile of the sign-in window starts with: no first-run pages
/// and no questions that have nothing to do with signing in.
const PREFS: &str = r#"user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.aboutwelcome.enabled", false);
user_pref("browser.preonboarding.enabled", false);
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("startup.homepage_welcome_url", "");
user_pref("startup.homepage_welcome_url.additional", "");
user_pref("datareporting.policy.dataSubmissionPolicyBypassNotification", true);
user_pref("browser.sessionstore.resume_from_crash", false);
user_pref("browser.tabs.warnOnClose", false);
user_pref("browser.warnOnQuit", false);
user_pref("remote.active-protocols", 1);
"#;

/// The profile of the Firefox window, inside the window's directory: the
/// two families keep their files apart.
pub(super) fn profile(launch: &Launch) -> PathBuf {
    launch.profile.join("firefox")
}

#[cfg(target_os = "windows")]
pub(super) fn candidates() -> Vec<PathBuf> {
    ["ProgramFiles", "ProgramFiles(x86)", "LocalAppData"]
        .iter()
        .filter_map(std::env::var_os)
        .map(|root| PathBuf::from(root).join(r"Mozilla Firefox\firefox.exe"))
        .collect()
}

#[cfg(target_os = "macos")]
pub(super) fn candidates() -> Vec<PathBuf> {
    let mut roots = vec![PathBuf::from("/Applications")];
    if let Some(home) = std::env::var_os("HOME") {
        roots.push(PathBuf::from(home).join("Applications"));
    }
    roots
        .into_iter()
        .map(|root| root.join("Firefox.app/Contents/MacOS/firefox"))
        .collect()
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub(super) fn candidates() -> Vec<PathBuf> {
    let dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    let mut out = Vec::new();
    for name in ["firefox", "firefox-esr"] {
        for dir in &dirs {
            out.push(dir.join(name));
        }
    }
    out
}

pub(super) struct Firefox {
    child: Child,
    ws: WebSocket<TcpStream>,
    next: u64,
}

fn local(text: impl Into<String>) -> Error {
    Error::new(ErrorKind::Local, text)
}

impl Firefox {
    pub(super) fn start(launch: &Launch, url: &str) -> Result<Self, Error> {
        let profile = profile(launch);
        private_dir(&profile)
            .and_then(|()| std::fs::write(profile.join("user.js"), PREFS))
            .map_err(|e| local(format!("the profile directory of the sign-in window: {e}")))?;
        // A port file from an earlier run names a port that is not ours.
        let port_file = profile.join(PORT_FILE);
        match std::fs::remove_file(&port_file) {
            Ok(()) => {}
            Err(e) if e.kind() == IoKind::NotFound => {}
            Err(e) => return Err(local(format!("{}: {e}", port_file.display()))),
        }
        let mut child = Command::new(&launch.browser)
            .arg("--no-remote")
            .arg("--new-instance")
            .arg("--profile")
            .arg(&profile)
            .args(["--remote-debugging-port", "0"])
            .args(["--width", "560", "--height", "760"])
            .args(&launch.extra)
            .arg(url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| local(format!("starting {}: {e}", launch.browser.display())))?;
        match connect(&mut child, &port_file) {
            Ok(ws) => Ok(Self { child, ws, next: 0 }),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(e)
            }
        }
    }

    /// One request and its answer. Events in between are dropped. An error
    /// the browser reports for the request comes back as `Ok(Err(text))`.
    fn call(&mut self, method: &str, params: Value) -> Result<Result<Value, String>, Error> {
        call(&mut self.ws, &mut self.next, method, params)
    }
}

/// Waits for the port, connects and takes the one control session.
fn connect(child: &mut Child, port_file: &Path) -> Result<WebSocket<TcpStream>, Error> {
    let until = Instant::now() + START;
    let port = loop {
        if let Some(port) = read_port(port_file) {
            break port;
        }
        if matches!(child.try_wait(), Ok(Some(_))) {
            return Err(closed());
        }
        if Instant::now() > until {
            return Err(Error::new(
                ErrorKind::Timeout,
                "the browser of the sign-in window did not start",
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let stream = TcpStream::connect_timeout(&addr, CALL_LIMIT)
        .and_then(|s| {
            s.set_read_timeout(Some(CALL_LIMIT))?;
            s.set_write_timeout(Some(CALL_LIMIT))?;
            s.set_nodelay(true)?;
            Ok(s)
        })
        .map_err(|e| local(format!("the control channel of the browser: {e}")))?;
    let (mut ws, _) = tungstenite::client(format!("ws://127.0.0.1:{port}/session"), stream)
        .map_err(|e| local(format!("the control channel of the browser: {e}")))?;
    let mut next = 0;
    match call(
        &mut ws,
        &mut next,
        "session.new",
        json!({"capabilities": {}}),
    )? {
        Ok(_) => Ok(ws),
        // Somebody else holds the one session: this window is not ours
        // alone, so nobody signs in in it.
        Err(text) => Err(Error::new(
            ErrorKind::Protocol,
            format!("the browser of the sign-in window is driven by another program ({text})"),
        )),
    }
}

/// The port in Firefox's port file; `None` while it is not (fully) there.
fn read_port(port_file: &Path) -> Option<u16> {
    let text = std::fs::read_to_string(port_file).ok()?;
    let value = serde_json::from_str::<Value>(&text).ok()?;
    u16::try_from(value["ws_port"].as_u64()?)
        .ok()
        .filter(|p| *p != 0)
}

fn call(
    ws: &mut WebSocket<TcpStream>,
    next: &mut u64,
    method: &str,
    params: Value,
) -> Result<Result<Value, String>, Error> {
    *next += 1;
    let id = *next;
    let message = json!({"id": id, "method": method, "params": params}).to_string();
    if ws.send(Message::text(message)).is_err() {
        return Err(closed());
    }
    let until = Instant::now() + CALL_LIMIT;
    loop {
        let timeout = || {
            Error::new(
                ErrorKind::Timeout,
                "the browser of the sign-in window does not answer",
            )
        };
        if Instant::now() > until {
            return Err(timeout());
        }
        let text = match ws.read() {
            Ok(Message::Text(text)) => text,
            Ok(_) => continue,
            Err(tungstenite::Error::Io(e))
                if matches!(e.kind(), IoKind::WouldBlock | IoKind::TimedOut) =>
            {
                return Err(timeout());
            }
            Err(_) => return Err(closed()),
        };
        let Ok(mut answer) = serde_json::from_str::<Value>(text.as_str()) else {
            continue;
        };
        if answer.get("id").and_then(Value::as_u64) != Some(id) {
            continue;
        }
        if answer["type"] == "error" {
            let text = answer["message"]
                .as_str()
                .or_else(|| answer["error"].as_str())
                .unwrap_or("error")
                .to_owned();
            return Ok(Err(text));
        }
        return Ok(Ok(answer["result"].take()));
    }
}

impl Driver for Firefox {
    fn pages(&mut self) -> Result<Vec<(String, String)>, Error> {
        let tree = match self.call("browsingContext.getTree", json!({"maxDepth": 0}))? {
            Ok(t) => t,
            Err(text) => return Err(Error::new(ErrorKind::Protocol, text)),
        };
        Ok(tree["contexts"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
            .iter()
            .filter_map(|c| {
                Some((
                    c["context"].as_str()?.to_owned(),
                    c["url"].as_str()?.to_owned(),
                ))
            })
            .collect())
    }

    fn ask(&mut self, context: &str, page: &Page) -> Result<Option<Answer>, Error> {
        let result = self.call(
            "script.evaluate",
            json!({
                "expression": exchange_script(page),
                "target": {"context": context},
                "awaitPromise": true,
                "resultOwnership": "none",
            }),
        )?;
        let Ok(result) = result else {
            return Ok(None);
        };
        if result["type"] != "success" || result["result"]["type"] != "string" {
            return Ok(None);
        }
        Ok(result["result"]["value"].as_str().and_then(parse_answer))
    }

    fn leave(&mut self) {
        self.next += 1;
        let bye = json!({"id": self.next, "method": "browser.close", "params": {}}).to_string();
        let _ = self.ws.send(Message::text(bye));
        wait_or_stop(&mut self.child);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_port_is_read_only_from_a_complete_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(PORT_FILE);
        assert_eq!(read_port(&file), None);
        std::fs::write(&file, "{\"ws_host\": \"127.0.0.1\", \"ws_po").unwrap();
        assert_eq!(read_port(&file), None);
        std::fs::write(&file, r#"{"ws_host":"127.0.0.1","ws_port":0}"#).unwrap();
        assert_eq!(read_port(&file), None);
        std::fs::write(&file, r#"{"ws_host":"127.0.0.1","ws_port":70000}"#).unwrap();
        assert_eq!(read_port(&file), None);
        std::fs::write(&file, r#"{"ws_host":"127.0.0.1","ws_port":37289}"#).unwrap();
        assert_eq!(read_port(&file), Some(37289));
    }
}
