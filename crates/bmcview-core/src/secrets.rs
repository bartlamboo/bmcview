//! Passwords. They live in the operating system's credential store and
//! nowhere else: not in the config, not in logs, not in fixtures.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Mutex;

/// A password in memory. It has no `Serialize`, and `Debug`/`Display` never
/// show the value, so it cannot end up in a config file or a log line by
/// accident. Use [`Secret::expose`] at the one place that sends it to a BMC.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(***)")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum SecretError {
    /// No usable credential store (e.g. Linux without a Secret Service).
    #[error("the system keychain is not available: {0}")]
    Unavailable(String),
    #[error("the system keychain refused the request: {0}")]
    Backend(String),
}

/// Password storage keyed by the BMC's config id.
pub trait SecretStore: Send + Sync {
    fn get(&self, bmc_id: &str) -> Result<Option<Secret>, SecretError>;
    /// Whether a password is stored, for showing that it is. A store that
    /// can tell without handing out the password does so: on macOS reading
    /// a password can put a question to the user, per stored password, and
    /// drawing a list must never do that.
    fn has(&self, bmc_id: &str) -> Result<bool, SecretError> {
        Ok(self.get(bmc_id)?.is_some())
    }
    fn set(&self, bmc_id: &str, secret: &Secret) -> Result<(), SecretError>;
    /// Deleting a missing entry is not an error.
    fn delete(&self, bmc_id: &str) -> Result<(), SecretError>;
}

/// The real store: the `keyring` crate (macOS Keychain, Windows Credential
/// Manager, Secret Service on Linux).
pub struct KeyringStore {
    service: String,
}

impl KeyringStore {
    pub const DEFAULT_SERVICE: &'static str = "bmcview";

    pub fn new() -> Self {
        Self::with_service(Self::DEFAULT_SERVICE)
    }

    /// A different service name keeps test entries apart from real ones.
    pub fn with_service(service: &str) -> Self {
        Self {
            service: service.to_owned(),
        }
    }

    fn entry(&self, bmc_id: &str) -> Result<keyring::Entry, SecretError> {
        keyring::Entry::new(&self.service, bmc_id).map_err(map_err)
    }
}

impl Default for KeyringStore {
    fn default() -> Self {
        Self::new()
    }
}

fn map_err(e: keyring::Error) -> SecretError {
    // keyring's messages name the store and the failure, never the secret.
    match e {
        // The store could not be opened at start; say why (e.g. no Secret
        // Service running on this Linux session).
        keyring::Error::NoDefaultStore => match keyring::Entry::store_status() {
            Err(reason) => SecretError::Unavailable(reason.to_string()),
            Ok(()) => SecretError::Unavailable(e.to_string()),
        },
        keyring::Error::NoStorageAccess(_) => SecretError::Unavailable(e.to_string()),
        other => SecretError::Backend(other.to_string()),
    }
}

impl SecretStore for KeyringStore {
    fn get(&self, bmc_id: &str) -> Result<Option<Secret>, SecretError> {
        match self.entry(bmc_id)?.get_password() {
            Ok(p) => Ok(Some(Secret::new(p))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(map_err(e)),
        }
    }

    #[cfg(target_os = "macos")]
    fn has(&self, bmc_id: &str) -> Result<bool, SecretError> {
        macos::has(&self.service, bmc_id)
    }

    fn set(&self, bmc_id: &str, secret: &Secret) -> Result<(), SecretError> {
        self.entry(bmc_id)?
            .set_password(secret.expose())
            .map_err(map_err)
    }

    fn delete(&self, bmc_id: &str) -> Result<(), SecretError> {
        match self.entry(bmc_id)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(map_err(e)),
        }
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use security_framework::item::{ItemClass, ItemSearchOptions};

    use super::SecretError;

    /// `errSecItemNotFound`.
    const NOT_FOUND: i32 = -25300;

    /// Looks the item up by its attributes only. The keychain guards the
    /// password of an item, not the fact that the item exists, so this asks
    /// the user nothing whichever program stored it.
    pub fn has(service: &str, account: &str) -> Result<bool, SecretError> {
        let mut search = ItemSearchOptions::new();
        search
            .class(ItemClass::generic_password())
            .service(service)
            .account(account)
            .load_attributes(true)
            .limit(1);
        match search.search() {
            Ok(found) => Ok(!found.is_empty()),
            Err(e) if e.code() == NOT_FOUND => Ok(false),
            Err(e) => Err(SecretError::Backend(e.to_string())),
        }
    }
}

/// Every password in ONE item of the store underneath, read once per run.
///
/// Where the system asks the user before it hands a password to a program
/// it does not know yet (macOS, for every new build of this program), it
/// asks per stored item. With an item per entry that is a question per
/// entry, each looking the same as the last. With one item it is one
/// question, and after it nothing here touches the store for reading again:
/// neither drawing the list nor checking fifty entries at once.
///
/// A refusal is remembered for the run as well, so "no" is not answered by
/// the same question again; saving a password is the one thing that tries
/// anew. Items from before (one per entry) are moved in the first time they
/// are asked for.
///
/// The copy in memory is the truth while the program runs: two copies of
/// the program writing at the same time overwrite each other's changes.
pub struct Vault<S> {
    inner: S,
    state: Mutex<VaultState>,
}

#[derive(Default)]
struct VaultState {
    entries: Option<HashMap<String, Secret>>,
    refused: Option<SecretError>,
    old_refused: HashMap<String, SecretError>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct VaultDocument {
    v: u32,
    entries: BTreeMap<String, String>,
}

impl<S: SecretStore> Vault<S> {
    /// The name of the one item. No entry has this id.
    pub const ITEM: &'static str = "bmcview-vault";

    pub fn new(inner: S) -> Self {
        Self {
            inner,
            state: Mutex::new(VaultState::default()),
        }
    }

    fn read(&self) -> Result<HashMap<String, Secret>, SecretError> {
        let Some(item) = self.inner.get(Self::ITEM)? else {
            return Ok(HashMap::new());
        };
        let doc: VaultDocument = serde_json::from_str(item.expose())
            .map_err(|_| SecretError::Backend("the stored passwords are not readable".into()))?;
        Ok(doc
            .entries
            .into_iter()
            .map(|(id, p)| (id, Secret::new(p)))
            .collect())
    }

    /// The entries, read from the store the first time. `again` asks anew
    /// after an earlier refusal.
    fn open<'a>(
        &self,
        state: &'a mut VaultState,
        again: bool,
    ) -> Result<&'a mut HashMap<String, Secret>, SecretError> {
        if state.entries.is_none() {
            if let (Some(e), false) = (&state.refused, again) {
                return Err(e.clone());
            }
            match self.read() {
                Ok(entries) => {
                    state.refused = None;
                    state.entries = Some(entries);
                }
                Err(e) => {
                    state.refused = Some(e.clone());
                    return Err(e);
                }
            }
        }
        Ok(state.entries.as_mut().expect("just filled"))
    }

    fn write(&self, entries: &HashMap<String, Secret>) -> Result<(), SecretError> {
        let doc = VaultDocument {
            v: 1,
            entries: entries
                .iter()
                .map(|(id, p)| (id.clone(), p.expose().to_owned()))
                .collect(),
        };
        let text = serde_json::to_string(&doc)
            .map_err(|_| SecretError::Backend("the passwords could not be written".into()))?;
        self.inner.set(Self::ITEM, &Secret::new(text))
    }
}

impl<S: SecretStore> SecretStore for Vault<S> {
    fn get(&self, bmc_id: &str) -> Result<Option<Secret>, SecretError> {
        let mut state = self.state.lock().unwrap();
        if let Some(found) = self.open(&mut state, false)?.get(bmc_id) {
            return Ok(Some(found.clone()));
        }
        // An item of its own, from before the vault: move it in.
        if let Some(e) = state.old_refused.get(bmc_id) {
            return Err(e.clone());
        }
        if !self.inner.has(bmc_id)? {
            return Ok(None);
        }
        let secret = match self.inner.get(bmc_id) {
            Ok(Some(secret)) => secret,
            Ok(None) => return Ok(None),
            Err(e) => {
                state.old_refused.insert(bmc_id.to_owned(), e.clone());
                return Err(e);
            }
        };
        let entries = state.entries.as_mut().expect("opened above");
        entries.insert(bmc_id.to_owned(), secret.clone());
        match self.write(entries) {
            // Only gone from its old place once it is safe in the new one.
            Ok(()) => {
                let _ = self.inner.delete(bmc_id);
            }
            Err(_) => {
                entries.remove(bmc_id);
            }
        }
        Ok(Some(secret))
    }

    fn has(&self, bmc_id: &str) -> Result<bool, SecretError> {
        let mut state = self.state.lock().unwrap();
        if self.open(&mut state, false)?.contains_key(bmc_id) {
            return Ok(true);
        }
        self.inner.has(bmc_id)
    }

    fn set(&self, bmc_id: &str, secret: &Secret) -> Result<(), SecretError> {
        let mut state = self.state.lock().unwrap();
        let entries = self.open(&mut state, true)?;
        let before = entries.insert(bmc_id.to_owned(), secret.clone());
        if let Err(e) = self.write(entries) {
            match before {
                Some(old) => entries.insert(bmc_id.to_owned(), old),
                None => entries.remove(bmc_id),
            };
            return Err(e);
        }
        state.old_refused.remove(bmc_id);
        // The vault answers first from now on; an old item would only be
        // found again after the entry is deleted.
        let _ = self.inner.delete(bmc_id);
        Ok(())
    }

    fn delete(&self, bmc_id: &str) -> Result<(), SecretError> {
        let mut state = self.state.lock().unwrap();
        let entries = self.open(&mut state, true)?;
        if let Some(old) = entries.remove(bmc_id)
            && let Err(e) = self.write(entries)
        {
            entries.insert(bmc_id.to_owned(), old);
            return Err(e);
        }
        state.old_refused.remove(bmc_id);
        self.inner.delete(bmc_id)
    }
}

/// The store the program uses: the system's own, and on macOS every
/// password in one item of it (see [`Vault`]).
#[cfg(target_os = "macos")]
pub fn system_store() -> Vault<KeyringStore> {
    Vault::new(KeyringStore::new())
}

#[cfg(not(target_os = "macos"))]
pub fn system_store() -> KeyringStore {
    KeyringStore::new()
}

/// In-memory store for tests and CI (no keychain there).
#[derive(Default)]
pub struct MemoryStore {
    entries: Mutex<HashMap<String, Secret>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for MemoryStore {
    fn get(&self, bmc_id: &str) -> Result<Option<Secret>, SecretError> {
        Ok(self.entries.lock().unwrap().get(bmc_id).cloned())
    }

    fn set(&self, bmc_id: &str, secret: &Secret) -> Result<(), SecretError> {
        self.entries
            .lock()
            .unwrap()
            .insert(bmc_id.to_owned(), secret.clone());
        Ok(())
    }

    fn delete(&self, bmc_id: &str) -> Result<(), SecretError> {
        self.entries.lock().unwrap().remove(bmc_id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The contract every store must meet.
    pub(crate) fn exercise(store: &dyn SecretStore, id: &str) {
        store.delete(id).unwrap();
        assert_eq!(store.get(id).unwrap(), None);
        assert!(!store.has(id).unwrap());
        store.set(id, &Secret::new("first value")).unwrap();
        assert!(store.has(id).unwrap());
        assert_eq!(store.get(id).unwrap().unwrap().expose(), "first value");
        store.set(id, &Secret::new("second")).unwrap();
        assert_eq!(store.get(id).unwrap().unwrap().expose(), "second");
        store.delete(id).unwrap();
        assert_eq!(store.get(id).unwrap(), None);
        store.delete(id).unwrap();
    }

    #[test]
    fn memory_store_meets_the_contract() {
        exercise(&MemoryStore::new(), "bmc-1");
    }

    #[test]
    fn entries_are_separate_per_bmc() {
        let s = MemoryStore::new();
        s.set("a", &Secret::new("one")).unwrap();
        s.set("b", &Secret::new("two")).unwrap();
        s.delete("a").unwrap();
        assert_eq!(s.get("b").unwrap().unwrap().expose(), "two");
    }

    #[test]
    fn secret_never_prints_its_value() {
        let s = Secret::new("hunter2-very-secret");
        let shown = format!("{s:?} {s} {:?}", Some(&s));
        assert!(!shown.contains("hunter2"), "{shown}");
    }

    /// A store that counts how often a password is read from it, and can
    /// refuse. Like the real one on macOS it can tell that an item is there
    /// without reading it.
    #[derive(Default)]
    struct Counting {
        items: MemoryStore,
        reads: Mutex<Vec<String>>,
        refuse: Mutex<bool>,
    }

    impl Counting {
        fn reads(&self) -> Vec<String> {
            self.reads.lock().unwrap().clone()
        }
        fn refuse(&self, on: bool) {
            *self.refuse.lock().unwrap() = on;
        }
    }

    impl SecretStore for &Counting {
        fn get(&self, id: &str) -> Result<Option<Secret>, SecretError> {
            self.reads.lock().unwrap().push(id.to_owned());
            if *self.refuse.lock().unwrap() {
                return Err(SecretError::Backend("the user said no".into()));
            }
            self.items.get(id)
        }
        fn has(&self, id: &str) -> Result<bool, SecretError> {
            Ok(self.items.entries.lock().unwrap().contains_key(id))
        }
        fn set(&self, id: &str, secret: &Secret) -> Result<(), SecretError> {
            self.items.set(id, secret)
        }
        fn delete(&self, id: &str) -> Result<(), SecretError> {
            self.items.delete(id)
        }
    }

    const ITEM: &str = Vault::<MemoryStore>::ITEM;

    #[test]
    fn vault_meets_the_contract_and_keeps_one_item() {
        let under = Counting::default();
        let vault = Vault::new(&under);
        exercise(&vault, "bmc-1");
        vault.set("a", &Secret::new("one")).unwrap();
        vault.set("b", &Secret::new("two")).unwrap();
        let names: Vec<String> = under
            .items
            .entries
            .lock()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        assert_eq!(names, [ITEM]);
        // Another run of the program finds them again.
        let later = Vault::new(&under);
        assert_eq!(later.get("a").unwrap().unwrap().expose(), "one");
        assert_eq!(later.get("b").unwrap().unwrap().expose(), "two");
        assert_eq!(later.get("c").unwrap(), None);
    }

    /// The point of it: however many entries are looked up, the store is
    /// read once, so the system has one occasion to ask the user.
    #[test]
    fn vault_reads_the_store_once_per_run() {
        let under = Counting::default();
        let first = Vault::new(&under);
        for n in 0..50 {
            first.set(&format!("bmc-{n}"), &Secret::new("p")).unwrap();
        }
        under.reads.lock().unwrap().clear();
        let vault = Vault::new(&under);
        for _ in 0..3 {
            for n in 0..60 {
                let id = format!("bmc-{n}");
                assert_eq!(vault.has(&id).unwrap(), n < 50);
                assert_eq!(vault.get(&id).unwrap().is_some(), n < 50);
            }
        }
        assert_eq!(under.reads(), [ITEM]);
    }

    #[test]
    fn a_refusal_is_not_asked_again_until_a_password_is_saved() {
        let under = Counting::default();
        Vault::new(&under).set("a", &Secret::new("one")).unwrap();
        under.reads.lock().unwrap().clear();
        under.refuse(true);
        let vault = Vault::new(&under);
        for _ in 0..20 {
            assert!(vault.get("a").is_err());
            assert!(vault.has("a").is_err());
        }
        assert_eq!(under.reads(), [ITEM], "asked once");
        // Still refused: saving fails and has not overwritten what is there.
        assert!(vault.set("b", &Secret::new("two")).is_err());
        assert_eq!(under.reads().len(), 2);
        under.refuse(false);
        vault.set("b", &Secret::new("two")).unwrap();
        assert_eq!(vault.get("a").unwrap().unwrap().expose(), "one");
        assert_eq!(under.reads().len(), 3);
    }

    #[test]
    fn an_item_from_before_is_moved_in_the_first_time_it_is_asked_for() {
        let under = Counting::default();
        under.items.set("old", &Secret::new("kept")).unwrap();
        let vault = Vault::new(&under);
        assert!(vault.has("old").unwrap());
        assert_eq!(
            under.reads(),
            [ITEM],
            "showing that it is there reads nothing"
        );
        for _ in 0..3 {
            assert_eq!(vault.get("old").unwrap().unwrap().expose(), "kept");
        }
        assert_eq!(under.reads(), [ITEM, "old"]);
        assert!(!(&under).has("old").unwrap(), "gone from its old place");
        assert_eq!(
            Vault::new(&under).get("old").unwrap().unwrap().expose(),
            "kept"
        );
    }

    #[test]
    fn a_refused_item_from_before_is_asked_for_once_and_stays_where_it_is() {
        let under = Counting::default();
        under.items.set("old", &Secret::new("kept")).unwrap();
        let vault = Vault::new(&under);
        assert_eq!(vault.get("other").unwrap(), None);
        under.refuse(true);
        for _ in 0..5 {
            assert!(vault.get("old").is_err());
        }
        assert_eq!(under.reads(), [ITEM, "old"]);
        under.refuse(false);
        assert!((&under).has("old").unwrap());
        // A new password for it replaces the old item.
        vault.set("old", &Secret::new("new")).unwrap();
        assert_eq!(vault.get("old").unwrap().unwrap().expose(), "new");
        assert!(!(&under).has("old").unwrap());
    }

    #[test]
    fn unreadable_contents_are_an_error_and_are_not_overwritten() {
        let under = Counting::default();
        under.items.set(ITEM, &Secret::new("not json")).unwrap();
        let vault = Vault::new(&under);
        assert!(vault.get("a").is_err());
        assert!(vault.set("a", &Secret::new("one")).is_err());
        assert_eq!(under.items.get(ITEM).unwrap().unwrap().expose(), "not json");
    }

    /// The vault on the real macOS keychain, without a user to ask.
    #[cfg(target_os = "macos")]
    #[test]
    fn vault_meets_the_contract_on_the_macos_keychain() {
        use security_framework::os::macos::keychain::SecKeychain;
        let _quiet = SecKeychain::disable_user_interaction().unwrap();
        let service = format!("bmcview-selftest-vault-{}", std::process::id());
        let vault = Vault::new(KeyringStore::with_service(&service));
        exercise(&vault, "selftest-entry");
        vault.set("a", &Secret::new("one")).unwrap();
        let later = Vault::new(KeyringStore::with_service(&service));
        assert!(later.has("a").unwrap());
        assert_eq!(later.get("a").unwrap().unwrap().expose(), "one");
        KeyringStore::with_service(&service).delete(ITEM).unwrap();
    }

    /// The real OS keychain. Skipped where there is none (CI, headless
    /// servers): run with `BMCVIEW_TEST_KEYRING=1 cargo test -- --ignored`.
    #[test]
    #[ignore = "needs an unlocked OS keychain"]
    fn os_keychain_meets_the_contract() {
        let store = KeyringStore::with_service("bmcview-selftest");
        exercise(&store, "selftest-entry");
    }

    /// A password another program stored: reading it would ask the user
    /// (here it fails, because asking is switched off), finding out that it
    /// is there does not.
    #[cfg(target_os = "macos")]
    #[test]
    fn knowing_that_a_password_is_stored_asks_the_user_nothing() {
        use security_framework::os::macos::keychain::SecKeychain;
        use std::process::Command;

        let service = "bmcview-selftest-foreign";
        let account = format!("entry-{}", std::process::id());
        let security = |args: &[&str]| {
            Command::new("/usr/bin/security")
                .args(args)
                .output()
                .expect("the security tool")
        };
        // Stored by the `security` tool, which lets only itself read it.
        let added = security(&[
            "add-generic-password",
            "-s",
            service,
            "-a",
            &account,
            "-w",
            "not-a-real-password",
        ]);
        assert!(added.status.success(), "{added:?}");
        let store = KeyringStore::with_service(service);
        let result = {
            let _quiet = SecKeychain::disable_user_interaction().unwrap();
            (
                store.has(&account),
                store.get(&account).map(|p| p.is_some()),
                store.has("no-such-entry"),
            )
        };
        security(&["delete-generic-password", "-s", service, "-a", &account]);
        let (has, read, other) = result;
        assert!(has.unwrap(), "the entry is there");
        assert!(!other.unwrap());
        // The control: this entry is one whose password is guarded.
        assert!(
            read.is_err(),
            "reading it was expected to need the user: {read:?}"
        );
    }
}
