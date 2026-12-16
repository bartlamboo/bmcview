//! The window, driven headlessly through its accessibility tree: what a user
//! does (click, type) and what ends up on disk and in the keychain.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bmcview::{Deps, MainUi};
use bmcview_core::config::Config;
use bmcview_core::paths::Paths;
use bmcview_core::secrets::{MemoryStore, SecretStore};
use bmcview_core::tofu::{self, PinStore};
use eframe::egui::accesskit::Role;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

const PASSWORD: &str = "Zx9-canary-PASSWORD-41c7";
const PASSWORD_2: &str = "second-CANARY-pw-88e1";

struct Fixture {
    _dir: tempfile::TempDir,
    paths: Paths,
    secrets: Arc<MemoryStore>,
    pins: Arc<PinStore>,
    runtime: tokio::runtime::Runtime,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let pins = Arc::new(PinStore::load(&paths.known_hosts_file()).unwrap());
        Self {
            paths,
            secrets: Arc::new(MemoryStore::new()),
            pins,
            runtime: tokio::runtime::Runtime::new().unwrap(),
            _dir: dir,
        }
    }

    fn harness(&self) -> Harness<'static, MainUi> {
        let ui = MainUi::new(Deps {
            paths: self.paths.clone(),
            secrets: self.secrets.clone(),
            pins: self.pins.clone(),
            registry: bmcview_drivers::registry(),
            runtime: self.runtime.handle().clone(),
        });
        Harness::builder()
            .with_size([1000.0, 700.0])
            .build_ui_state(|ui, state: &mut MainUi| state.show(ui), ui)
    }

    fn saved(&self) -> Config {
        Config::load(&self.paths.config_file()).unwrap()
    }
}

fn click(h: &mut Harness<'_, MainUi>, role: Role, label: &str) {
    h.get_by_role_and_label(role, label).click();
    h.run();
}

fn type_into(h: &mut Harness<'_, MainUi>, role: Role, label: &str, text: &str) {
    let node = h.get_by_role_and_label(role, label);
    node.focus();
    h.run();
    h.get_by_role_and_label(role, label).type_text(text);
    h.run();
}

fn add_bmc(h: &mut Harness<'_, MainUi>, name: &str, host: &str, user: &str, password: &str) {
    click(h, Role::Button, "Add BMC");
    type_into(h, Role::TextInput, "Name", name);
    type_into(h, Role::TextInput, "Host", host);
    type_into(h, Role::TextInput, "User name", user);
    if !password.is_empty() {
        type_into(h, Role::PasswordInput, "Password", password);
    }
    click(h, Role::Button, "Save");
}

/// Every regular file under `root`, with its bytes.
fn all_files(root: &Path, out: &mut Vec<(std::path::PathBuf, Vec<u8>)>) {
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            all_files(&path, out);
        } else {
            out.push((path.clone(), std::fs::read(&path).unwrap()));
        }
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn add_edit_delete_and_no_password_on_disk() {
    let fx = Fixture::new();
    // The log file takes part in the "no password on disk" check.
    crate::program_log();
    let mut h = fx.harness();

    // --- add
    add_bmc(&mut h, "rack-1", "192.0.2.10", "operator", PASSWORD);
    let cfg = fx.saved();
    assert_eq!(cfg.bmcs.len(), 1);
    let bmc = cfg.bmcs[0].clone();
    assert_eq!(
        (bmc.name.as_str(), bmc.host.as_str()),
        ("rack-1", "192.0.2.10")
    );
    assert_eq!(bmc.username, "operator");
    // A new entry has no type of its own: it is detected when connecting.
    assert!(bmc.driver.is_empty(), "type {:?}", bmc.driver);
    assert_eq!(fx.secrets.get(&bmc.id).unwrap().unwrap().expose(), PASSWORD);
    h.get_by_label("rack-1");
    // The login and the certificate are columns of the table, not on a card.
    click(&mut h, Role::Button, "List");
    h.get_by_label("operator · password saved");

    // --- a second window on the same files shows the same entry (reconnect
    // after restart) and still knows there is a password.
    {
        let mut again = fx.harness();
        again.run();
        again.get_by_label("rack-1");
        again.get_by_label("operator · password saved");
    }

    // --- edit: new name, new password; the id stays
    click(&mut h, Role::Button, "…");
    click(&mut h, Role::Button, "Edit");
    type_into(&mut h, Role::TextInput, "Name", "-b");
    type_into(&mut h, Role::PasswordInput, "Password", PASSWORD_2);
    click(&mut h, Role::Button, "Save");
    let cfg = fx.saved();
    assert_eq!(cfg.bmcs.len(), 1);
    assert_eq!(cfg.bmcs[0].id, bmc.id);
    assert_eq!(cfg.bmcs[0].name, "rack-1-b");
    assert_eq!(
        fx.secrets.get(&bmc.id).unwrap().unwrap().expose(),
        PASSWORD_2
    );

    // --- edit without typing a password keeps it
    click(&mut h, Role::Button, "…");
    click(&mut h, Role::Button, "Edit");
    click(&mut h, Role::Button, "Save");
    assert_eq!(
        fx.secrets.get(&bmc.id).unwrap().unwrap().expose(),
        PASSWORD_2
    );

    // --- an invalid form saves nothing and says why
    click(&mut h, Role::Button, "Add BMC");
    type_into(&mut h, Role::PasswordInput, "Password", PASSWORD);
    click(&mut h, Role::Button, "Save");
    h.get_by_label("Host is required.");
    assert_eq!(fx.saved().bmcs.len(), 1);
    click(&mut h, Role::Button, "Cancel");

    // --- nothing on disk contains a password. First make sure the check has
    // something to look at.
    let mut files = Vec::new();
    all_files(fx._dir.path(), &mut files);
    files.push(crate::program_log_file());
    let names: Vec<_> = files
        .iter()
        .map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert!(names.contains(&"config.toml".to_owned()), "{names:?}");
    assert!(names.contains(&"bmcview.log".to_owned()), "{names:?}");
    let log = &files
        .iter()
        .find(|(p, _)| p.ends_with("bmcview.log"))
        .unwrap()
        .1;
    assert!(
        contains(log, b"saved BMC entry"),
        "the log must have recorded the saves"
    );
    assert!(contains(log, bmc.id.as_bytes()));
    for (path, bytes) in &files {
        for secret in [PASSWORD, PASSWORD_2] {
            assert!(
                !contains(bytes, secret.as_bytes()),
                "password found in {}",
                path.display()
            );
        }
    }
    // The check itself can find a string in these files.
    assert!(files.iter().any(|(_, b)| contains(b, b"rack-1-b")));

    // --- delete: entry, password and pin go
    fx.pins
        .trust(&tofu::endpoint("192.0.2.10", 443), "AA:BB")
        .unwrap();
    click(&mut h, Role::Button, "…");
    click(&mut h, Role::Button, "Remove");
    click(&mut h, Role::Button, "Remove BMC");
    assert!(fx.saved().bmcs.is_empty());
    assert_eq!(fx.secrets.get(&bmc.id).unwrap(), None);
    assert_eq!(fx.pins.get(&tofu::endpoint("192.0.2.10", 443)), None);
    assert!(h.query_by_label("rack-1-b").is_none());
}

/// A store that is not there (Linux without a Secret Service): the entry is
/// saved, the password is not, and the user is told.
struct NoKeychain;

impl SecretStore for NoKeychain {
    fn get(
        &self,
        _: &str,
    ) -> Result<Option<bmcview_core::secrets::Secret>, bmcview_core::secrets::SecretError> {
        Err(bmcview_core::secrets::SecretError::Unavailable(
            "no store".into(),
        ))
    }
    fn set(
        &self,
        _: &str,
        _: &bmcview_core::secrets::Secret,
    ) -> Result<(), bmcview_core::secrets::SecretError> {
        Err(bmcview_core::secrets::SecretError::Unavailable(
            "no store".into(),
        ))
    }
    fn delete(&self, _: &str) -> Result<(), bmcview_core::secrets::SecretError> {
        Err(bmcview_core::secrets::SecretError::Unavailable(
            "no store".into(),
        ))
    }
}

#[test]
fn missing_keychain_is_reported_not_hidden() {
    let fx = Fixture::new();
    let ui = MainUi::new(Deps {
        paths: fx.paths.clone(),
        secrets: Arc::new(NoKeychain),
        pins: fx.pins.clone(),
        registry: bmcview_drivers::registry(),
        runtime: fx.runtime.handle().clone(),
    });
    let mut h = Harness::builder()
        .with_size([1000.0, 700.0])
        .build_ui_state(|ui, state: &mut MainUi| state.show(ui), ui);
    add_bmc(&mut h, "n", "192.0.2.11", "u", PASSWORD);
    assert_eq!(fx.saved().bmcs.len(), 1);
    h.get_by_label_contains("The password was not saved");
    // The login and the certificate are columns of the table, not on a card.
    click(&mut h, Role::Button, "List");
    h.get_by_label("u · keychain unavailable");
    let mut files = Vec::new();
    all_files(fx._dir.path(), &mut files);
    files.push(crate::program_log_file());
    assert!(files.iter().all(|(_, b)| !contains(b, PASSWORD.as_bytes())));
}

/// A store that counts how often a password is handed out. On macOS each
/// such read of a stored password can put a question to the user.
#[derive(Default)]
struct CountsReads {
    inner: MemoryStore,
    reads: std::sync::atomic::AtomicUsize,
}

impl SecretStore for CountsReads {
    fn get(
        &self,
        id: &str,
    ) -> Result<Option<bmcview_core::secrets::Secret>, bmcview_core::secrets::SecretError> {
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.get(id)
    }
    fn has(&self, id: &str) -> Result<bool, bmcview_core::secrets::SecretError> {
        self.inner.has(id)
    }
    fn set(
        &self,
        id: &str,
        secret: &bmcview_core::secrets::Secret,
    ) -> Result<(), bmcview_core::secrets::SecretError> {
        self.inner.set(id, secret)
    }
    fn delete(&self, id: &str) -> Result<(), bmcview_core::secrets::SecretError> {
        self.inner.delete(id)
    }
}

/// Showing "password saved" is not a reason to read the password.
#[test]
fn drawing_the_list_reads_no_password() {
    let fx = Fixture::new();
    let store = Arc::new(CountsReads::default());
    let start = || {
        let ui = MainUi::new(Deps {
            paths: fx.paths.clone(),
            secrets: store.clone(),
            pins: fx.pins.clone(),
            registry: bmcview_drivers::registry(),
            runtime: fx.runtime.handle().clone(),
        });
        Harness::builder()
            .with_size([1000.0, 700.0])
            .build_ui_state(|ui, state: &mut MainUi| state.show(ui), ui)
    };
    let mut h = start();
    add_bmc(&mut h, "n", "192.0.2.11", "u", PASSWORD);
    add_bmc(&mut h, "m", "192.0.2.12", "u", PASSWORD);
    drop(h);
    store.reads.store(0, std::sync::atomic::Ordering::SeqCst);
    // The program started again: both entries drawn, as cards and as a list.
    let mut h = start();
    h.run();
    click(&mut h, Role::Button, "List");
    assert_eq!(h.query_all_by_label("u · password saved").count(), 2);
    assert_eq!(store.reads.load(std::sync::atomic::Ordering::SeqCst), 0);
}

// ---- certificate dialog against a real TLS server -----------------------

fn tls_server(rt: &tokio::runtime::Runtime) -> (u16, String) {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = ck.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let fp = tofu::fingerprint(cert.as_ref());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    rt.spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(tcp).await;
            });
        }
    });
    (port, fp)
}

/// Steps the UI until `label` is on screen (the check runs on another thread).
fn wait_for(h: &mut Harness<'_, MainUi>, label: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        h.step();
        if h.query_by_label_contains(label).is_some() {
            // Let the dialog settle at its final size before anything clicks.
            h.run_steps(4);
            return;
        }
        assert!(Instant::now() < deadline, "{label:?} never appeared");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn check_certificate(h: &mut Harness<'_, MainUi>) {
    click(h, Role::Button, "…");
    h.get_by_role_and_label(Role::Button, "Check certificate")
        .click();
    h.step();
}

#[test]
fn certificate_is_shown_first_then_trusted_then_change_is_refused() {
    let fx = Fixture::new();
    let (port, fp) = tls_server(&fx.runtime);
    let ep = tofu::endpoint("localhost", port);
    let mut h = fx.harness();

    click(&mut h, Role::Button, "Add BMC");
    type_into(&mut h, Role::TextInput, "Host", "localhost");
    type_into(&mut h, Role::TextInput, "Port", &port.to_string());
    click(&mut h, Role::Button, "Save");
    // The login and the certificate are columns of the table, not on a card.
    click(&mut h, Role::Button, "List");
    h.get_by_label("Certificate not trusted yet");

    // First contact: fingerprint shown, nothing pinned until the user says so.
    check_certificate(&mut h);
    wait_for(&mut h, "First connection to this BMC");
    let shown = format!("{}{}", &fp[..47], &fp[47..]);
    assert_eq!(shown, fp);
    h.get_by_label(&fp[..47]);
    assert_eq!(fx.pins.get(&ep), None);
    h.get_by_role_and_label(Role::Button, "Trust this certificate")
        .click();
    h.run_steps(6);
    assert_eq!(fx.pins.get(&ep).as_deref(), Some(fp.as_str()));
    h.get_by_label("Certificate trusted");

    // Second time: recognised.
    check_certificate(&mut h);
    wait_for(&mut h, "certificate you trusted earlier");
    h.get_by_role_and_label(Role::Button, "Close").click();
    h.run_steps(6);

    // Same address, other certificate: refused, with both fingerprints.
    fx.pins.trust(&ep, "00:11:22").unwrap();
    check_certificate(&mut h);
    wait_for(&mut h, "The certificate has changed");
    h.get_by_label("00:11:22");
    assert_eq!(fx.pins.get(&ep).as_deref(), Some("00:11:22"));
    h.get_by_role_and_label(Role::Button, "Trust the new certificate")
        .click();
    h.run_steps(6);
    assert_eq!(fx.pins.get(&ep).as_deref(), Some(fp.as_str()));
}

/// Renders the window to PNG files so a person (or CI artefact) can look at
/// it. Needs a GPU or software rasteriser; set BMCVIEW_UI_SNAPSHOTS=1 to make
/// a missing renderer a failure instead of a skip.
#[test]
fn render_screenshots() {
    let required = std::env::var_os("BMCVIEW_UI_SNAPSHOTS").is_some();
    let fx = Fixture::new();
    let mut h = fx.harness();
    add_bmc(&mut h, "rack-1 node 2", "192.0.2.10", "operator", PASSWORD);
    add_bmc(&mut h, "storage-07", "bmc-storage-07.example", "admin", "");
    add_bmc(&mut h, "", "192.0.2.44", "", "");
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/ui-screenshots");
    std::fs::create_dir_all(&out).unwrap();
    let shoot = |h: &mut Harness<'_, MainUi>, name: &str| match h.render() {
        Ok(img) => {
            img.save(out.join(name)).unwrap();
            true
        }
        Err(e) if required => panic!("cannot render {name}: {e}"),
        Err(e) => {
            eprintln!("SKIPPED screenshot {name}: {e}");
            false
        }
    };
    if !shoot(&mut h, "main-grid.png") {
        return;
    }
    click(&mut h, Role::Button, "List");
    shoot(&mut h, "main-list.png");
    click(&mut h, Role::Button, "Add BMC");
    shoot(&mut h, "add-dialog.png");
}
