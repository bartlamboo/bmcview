//! F38a: bmcview contacts what the user points it at, and one address more.
//!
//! Two checks over the source, not over behaviour:
//!
//! 1. Every outgoing connection is made in one place, `bmcview-kit`'s
//!    `net.rs` (which knows about proxies), and every HTTP client is built in
//!    `http.rs` (which goes through the same target). A raw socket connect, a
//!    name lookup or a client constructor anywhere else in shipped code fails
//!    this test until it is listed below with a reason.
//! 2. No crate in `Cargo.lock` is one whose job is to report home: telemetry,
//!    crash reporting, self-update, or a second HTTP stack.
//!
//! The one address the user did not type is that of the update check
//! (`bmcview_core::update`, D-059), which can be switched off. It asks through
//! `http.rs` like everything else; what it sends and that nothing is asked
//! when it is off are tested in `update.rs` here and in the window tests.
//!
//! Scanned: `src/` of every workspace crate and driver. Not scanned: `tests/`
//! directories and the test fixtures named in `FIXTURES`, which talk to fakes
//! on 127.0.0.1.

use std::path::{Path, PathBuf};

/// What opens, or prepares to open, a connection to somewhere.
const PATTERNS: &[&str] = &[
    "TcpStream::connect",
    "TcpSocket::new",
    "UdpSocket::bind",
    "UnixStream::connect",
    "lookup_host",
    "to_socket_addrs",
    "Client::new(",
    "Client::builder(",
    "ClientBuilder::new(",
    "reqwest::get(",
    "reqwest::blocking",
    "connect_async",
    "client::connect(",
    "hyper::client",
    "hyper_util::client",
];

/// Shipped code that may do so: file, pattern, how many times, and why.
/// The count is exact, so a second use in a listed file fails too.
const ALLOWED: &[(&str, &str, usize, &str)] = &[
    (
        "crates/bmcview-kit/src/net.rs",
        "TcpStream::connect",
        1,
        "the one outgoing connect: direct, or to the BMC's proxy",
    ),
    (
        "crates/bmcview-kit/src/browser_window/firefox.rs",
        "TcpStream::connect",
        1,
        "to the control port of the browser bmcview started, on 127.0.0.1 only",
    ),
    (
        "crates/bmcview-kit/src/http.rs",
        "Client::builder(",
        1,
        "the one HTTP client: built for a Target, with its trust and proxy",
    ),
    (
        "crates/bmcview-core/src/forward.rs",
        "hyper::client",
        2,
        "HTTP framing on a connection that net::dial_tls made: opens none itself",
    ),
    (
        "crates/bmcview-core/src/fleet.rs",
        "lookup_host",
        1,
        "resolves a host name the user entered; opens no connection",
    ),
    (
        "crates/bmcview-kit/src/isoserver.rs",
        "to_socket_addrs",
        2,
        "resolves the BMC's name to pick the local address it can reach",
    ),
    (
        "crates/bmcview-kit/src/isoserver.rs",
        "UdpSocket::bind",
        1,
        "asks the routing table for the local address; sends no packet",
    ),
];

/// Test fixtures that live under `src/` (behind a feature) and only ever
/// talk to 127.0.0.1.
const FIXTURES: &[&str] = &[
    "crates/bmcview-kit/src/testkit.rs",
    "crates/bmcview-kit/src/testkit/",
    "crates/bmcview-carlo/src/testkit.rs",
    "crates/bmcview-ssh/src/testserver.rs",
];

/// Crates that exist to phone home, or that would be a second way out next
/// to the one HTTP client. Exact names, or a prefix when ending in `*`.
const DENIED_CRATES: &[&str] = &[
    "sentry*",
    "opentelemetry*",
    "tracing-opentelemetry",
    "datadog*",
    "dd-trace*",
    "newrelic*",
    "honeycomb*",
    "bugsnag*",
    "rollbar*",
    "backtrace-io*",
    "minidump-writer",
    "crash-handler",
    "crashpad*",
    "posthog*",
    "amplitude*",
    "segment*",
    "mixpanel*",
    "google-analytics*",
    "aptabase*",
    "self_update",
    "self-replace",
    "update-informer",
    "tauri-plugin-updater",
    "cargo-update",
    "ureq",
    "isahc",
    "surf",
    "attohttpc",
    "minreq",
    "curl",
    "curl-sys",
    "awc",
    "native-tls",
    "openssl",
    "openssl-sys",
];

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// `crates/x/src/y.rs`, with forward slashes on every platform.
fn relative(root: &Path, file: &Path) -> String {
    file.strip_prefix(root)
        .unwrap()
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// The shipped sources: (relative path, text).
fn sources(root: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for group in ["crates", "drivers"] {
        let Ok(entries) = std::fs::read_dir(root.join(group)) else {
            continue;
        };
        for entry in entries {
            let src = entry.unwrap().path().join("src");
            if !src.is_dir() {
                continue;
            }
            let mut files = Vec::new();
            rust_files(&src, &mut files);
            for file in files {
                let name = relative(root, &file);
                if FIXTURES
                    .iter()
                    .any(|f| name == *f || (f.ends_with('/') && name.starts_with(f)))
                {
                    continue;
                }
                out.push((name, std::fs::read_to_string(&file).unwrap()));
            }
        }
    }
    out.sort();
    out
}

/// Every (pattern, line number) in code; comment lines do not count.
fn hits(text: &str) -> Vec<(&'static str, usize)> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        for pattern in PATTERNS {
            for _ in line.matches(pattern) {
                out.push((*pattern, n + 1));
            }
        }
    }
    out
}

/// What is wrong with these sources, given what is allowed.
fn problems(sources: &[(String, String)], allowed: &[(&str, &str, usize, &str)]) -> Vec<String> {
    let mut out = Vec::new();
    let mut counted = vec![0usize; allowed.len()];
    for (name, text) in sources {
        for (pattern, line) in hits(text) {
            match allowed.iter().position(|a| a.0 == name && a.1 == pattern) {
                Some(i) => counted[i] += 1,
                None => out.push(format!(
                    "{name}:{line}: `{pattern}` outside bmcview-kit's net.rs: dial through \
                     bmcview_kit::net (it knows the proxy), or list it in ALLOWED with a reason"
                )),
            }
        }
    }
    for (i, (file, pattern, count, _)) in allowed.iter().enumerate() {
        if counted[i] != *count {
            out.push(format!(
                "{file}: `{pattern}` is allowed {count} time(s) and occurs {} time(s): \
                 review the new use, or drop the stale entry",
                counted[i]
            ));
        }
    }
    out
}

fn lock_names(lock: &str) -> Vec<&str> {
    lock.lines()
        .filter_map(|l| l.strip_prefix("name = \""))
        .filter_map(|l| l.strip_suffix('"'))
        .collect()
}

fn denied(name: &str) -> bool {
    DENIED_CRATES.iter().any(|d| match d.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => name == *d,
    })
}

#[test]
fn every_outgoing_connection_is_made_in_one_place() {
    let root = workspace();
    let sources = sources(&root);
    // The scan sees the tree it is meant to see.
    for must in [
        "crates/bmcview-kit/src/net.rs",
        "crates/bmcview-core/src/tofu.rs",
        "crates/bmcview/src/main.rs",
        "crates/bmcview-ssh/src/client.rs",
    ] {
        assert!(
            sources.iter().any(|(n, _)| n == must),
            "{must} was not scanned"
        );
    }
    assert!(
        sources.iter().any(|(n, _)| n.starts_with("drivers/")),
        "no driver was scanned"
    );
    assert!(!sources.iter().any(|(n, _)| n.contains("/testkit")));
    let found = problems(&sources, ALLOWED);
    assert!(found.is_empty(), "\n{}", found.join("\n"));
}

/// The matcher itself: it would catch what it is there to catch.
#[test]
fn the_scan_catches_a_stray_connection() {
    let stray = |code: &str| {
        let sources = vec![("crates/x/src/lib.rs".to_owned(), code.to_owned())];
        problems(&sources, &[])
    };
    for code in [
        "let s = tokio::net::TcpStream::connect((host, 443)).await?;",
        "    std::net::TcpStream::connect(\"updates.example:443\")",
        "let c = reqwest::Client::new();",
        "let c = Client::builder().build()?;",
        "let body = reqwest::get(url).await?;",
        "let c = reqwest::blocking::get(url)?;",
        "let (ws, _) = tokio_tungstenite::connect_async(url).await?;",
        "for a in tokio::net::lookup_host(name).await? {}",
        "let a = (host, 443).to_socket_addrs()?;",
        "let h = russh::client::connect(config, addr, handler).await?;",
        "let s = UdpSocket::bind(\"0.0.0.0:0\")?;",
        "let s = TcpSocket::new_v4()?;",
    ] {
        let found = stray(code);
        assert_eq!(found.len(), 1, "{code}: {found:?}");
        assert!(
            found[0].starts_with("crates/x/src/lib.rs:1:"),
            "{}",
            found[0]
        );
    }
    // Comments and unrelated code do not count.
    for code in [
        "// TcpStream::connect is only allowed in net.rs",
        "    /// Uses `Client::builder()` underneath.",
        "let s = net::connect_tcp(host, port, \"BMC\").await?;",
        "let s = connector.connect(name, tcp).await?;",
        "let h = client::connect_stream(config, stream, handler).await?;",
        "let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;",
    ] {
        assert!(stray(code).is_empty(), "{code}");
    }

    // An allowed use is allowed in its file only, and only that often.
    let allowed: &[(&str, &str, usize, &str)] =
        &[("crates/k/src/net.rs", "TcpStream::connect", 1, "")];
    let one = "TcpStream::connect(a)\n";
    let ok = vec![("crates/k/src/net.rs".to_owned(), one.to_owned())];
    assert!(problems(&ok, allowed).is_empty());
    let twice = vec![("crates/k/src/net.rs".to_owned(), format!("{one}{one}"))];
    assert_eq!(problems(&twice, allowed).len(), 1);
    let elsewhere = vec![
        ("crates/k/src/net.rs".to_owned(), one.to_owned()),
        ("crates/k/src/other.rs".to_owned(), one.to_owned()),
    ];
    assert_eq!(problems(&elsewhere, allowed).len(), 1);
    // A stale entry is reported, so the list cannot rot into a blanket pass.
    let gone = vec![("crates/k/src/net.rs".to_owned(), String::new())];
    assert_eq!(problems(&gone, allowed).len(), 1);
}

#[test]
fn no_dependency_phones_home() {
    let lock = std::fs::read_to_string(workspace().join("Cargo.lock")).unwrap();
    let names = lock_names(&lock);
    // The lock file was read and parsed: these are certainly in it.
    assert!(names.len() > 100, "{} crates", names.len());
    for must in ["tokio", "rustls", "reqwest", "bmcview-core"] {
        assert!(names.contains(&must), "{must} not found in Cargo.lock");
    }
    let bad: Vec<_> = names.iter().filter(|n| denied(n)).collect();
    assert!(bad.is_empty(), "Cargo.lock contains {bad:?}");

    // And the matcher matches.
    let sample = "[[package]]\nname = \"sentry-core\"\nversion = \"1\"\n\n[[package]]\nname = \"ureq\"\n\n[[package]]\nname = \"curly\"\n";
    let caught: Vec<_> = lock_names(sample)
        .into_iter()
        .filter(|n| denied(n))
        .collect();
    assert_eq!(caught, ["sentry-core", "ureq"]);
}
