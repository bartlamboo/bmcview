//! A scripted SSH server for tests. It listens on 127.0.0.1 only, never
//! connects anywhere but 127.0.0.1, and records everything a client asks of
//! it, so tests assert on what arrived instead of on what the client says.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKey};
use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelId, MethodKind, MethodSet, Preferred};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

/// What the server does with a `tcpip-forward` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardMode {
    /// Request failure (a bastion that does not allow remote forwards).
    Refuse,
    /// Listens (on 127.0.0.1) and hands connections to the client.
    Accept,
    /// Answers success with a port, but nothing reachable listens there (a
    /// bastion that binds the forward to an address the BMC cannot reach).
    AcceptUnreachable,
}

/// The BMC command line the server plays on a shell channel.
#[derive(Debug, Clone)]
pub struct SerialScript {
    /// Sent when the shell starts, before the prompt.
    pub banner: Vec<u8>,
    pub prompt: Vec<u8>,
    /// The line that starts the serial console.
    pub command: String,
    /// Sent when the console starts: what the host "prints".
    pub live_output: Vec<u8>,
    /// Echo console input back, as a host's getty would.
    pub echo: bool,
    pub exit_sequence: Vec<u8>,
    /// false = the exit sequence is recorded but changes nothing.
    pub honour_exit: bool,
    /// Never show the prompt (a BMC whose command line does not come up).
    pub no_prompt: bool,
}

#[derive(Clone)]
pub struct Script {
    pub user: String,
    pub password: Option<String>,
    pub authorized_keys: Vec<PublicKey>,
    /// What a refused password is told it may try next.
    pub methods_after_reject: Vec<MethodKind>,
    pub forward: ForwardMode,
    /// Names the server "resolves" for direct-tcpip, each to 127.0.0.1.
    /// Anything else is refused (and still recorded).
    pub known_hosts: Vec<String>,
    pub serial: Option<SerialScript>,
    /// Offer only what old BMC firmware offers: SHA-1 key exchange, CBC,
    /// SHA-1 MAC.
    pub legacy_only: bool,
}

impl Default for Script {
    fn default() -> Self {
        Self {
            user: "operator".into(),
            password: Some("test-ssh-secret".into()),
            authorized_keys: Vec::new(),
            methods_after_reject: vec![MethodKind::Password, MethodKind::PublicKey],
            forward: ForwardMode::Accept,
            known_hosts: Vec::new(),
            serial: None,
            legacy_only: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthAttempt {
    pub user: String,
    /// "none", "password", "publickey", "keyboard-interactive".
    pub method: &'static str,
    /// The password that was tried (test data only).
    pub password: Option<String>,
    pub accepted: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Record {
    /// TCP connections accepted.
    pub connections: usize,
    pub auth: Vec<AuthAttempt>,
    /// Public keys offered before signing (not counted in `auth`).
    pub keys_offered: usize,
    /// direct-tcpip channels asked for: (host, port, opened).
    pub direct: Vec<(String, u32, bool)>,
    /// tcpip-forward requests: (address, requested port, port answered).
    pub forwards: Vec<(String, u32, Option<u32>)>,
    pub cancelled_forwards: Vec<(String, u32)>,
    /// Connections the server handed to the client over a forward.
    pub forwarded_connections: usize,
    /// pty requests: (terminal type, columns, rows).
    pub ptys: Vec<(String, u32, u32)>,
    pub shells: usize,
    pub execs: Vec<String>,
    pub window_changes: Vec<(u32, u32)>,
    /// Lines typed at the BMC prompt.
    pub commands: Vec<String>,
    /// Bytes typed into the serial console.
    pub console_input: Vec<u8>,
    /// How often the exit sequence arrived while the console was live.
    pub exits: usize,
    /// Session channels closed by the client.
    pub channels_closed: usize,
}

struct Shared {
    script: Mutex<Script>,
    key: Mutex<PrivateKey>,
    record: Mutex<Record>,
}

/// The running server. Dropping it stops it.
pub struct TestSshServer {
    pub addr: SocketAddr,
    shared: Arc<Shared>,
    task: JoinHandle<()>,
}

impl Drop for TestSshServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn new_key() -> PrivateKey {
    PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).expect("ed25519 key")
}

impl TestSshServer {
    pub async fn start(script: Script) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind 127.0.0.1");
        let addr = listener.local_addr().expect("local addr");
        let shared = Arc::new(Shared {
            script: Mutex::new(script),
            key: Mutex::new(new_key()),
            record: Mutex::new(Record::default()),
        });
        let task = tokio::spawn(accept_loop(listener, shared.clone()));
        Self { addr, shared, task }
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// The fingerprint of the current host key, as a client reports it.
    pub fn fingerprint(&self) -> String {
        let key = self.shared.key.lock().unwrap();
        key.public_key().fingerprint(HashAlg::Sha256).to_string()
    }

    /// New connections get a different host key from now on.
    pub fn replace_host_key(&self) {
        *self.shared.key.lock().unwrap() = new_key();
    }

    pub fn record(&self) -> Record {
        self.shared.record.lock().unwrap().clone()
    }

    /// Changes the script for connections and requests from now on.
    pub fn rescript(&self, change: impl FnOnce(&mut Script)) {
        change(&mut self.shared.script.lock().unwrap());
    }
}

/// A fresh key pair for public-key tests.
pub fn generate_key() -> PrivateKey {
    new_key()
}

/// The private key as the text of an unencrypted key file.
pub fn key_file_text(key: &PrivateKey) -> String {
    key.to_openssh(russh::keys::ssh_key::LineEnding::LF)
        .expect("key file text")
        .to_string()
}

fn config(shared: &Shared) -> Arc<server::Config> {
    let legacy = shared.script.lock().unwrap().legacy_only;
    let mut preferred = Preferred::DEFAULT;
    if legacy {
        preferred.kex = vec![russh::kex::DH_G14_SHA1].into();
        preferred.cipher = vec![russh::cipher::AES_128_CBC].into();
        preferred.mac = vec![russh::mac::HMAC_SHA1].into();
    }
    Arc::new(server::Config {
        keys: vec![shared.key.lock().unwrap().clone()],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        methods: MethodSet::server_supported(),
        preferred,
        ..Default::default()
    })
}

async fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
        shared.record.lock().unwrap().connections += 1;
        let config = config(&shared);
        let handler = Handler {
            shared: shared.clone(),
            shells: HashMap::new(),
            listeners: Vec::new(),
        };
        tokio::spawn(async move {
            if let Ok(session) = server::run_stream(config, stream, handler).await {
                let _ = session.await;
            }
        });
    }
}

enum Shell {
    Prompt { line: Vec<u8> },
    Live { tail: Vec<u8> },
}

struct Handler {
    shared: Arc<Shared>,
    shells: HashMap<ChannelId, Shell>,
    listeners: Vec<JoinHandle<()>>,
}

impl Drop for Handler {
    fn drop(&mut self) {
        for l in &self.listeners {
            l.abort();
        }
    }
}

impl Handler {
    fn attempt(&self, user: &str, method: &'static str, password: Option<&str>, accepted: bool) {
        self.shared.record.lock().unwrap().auth.push(AuthAttempt {
            user: user.to_owned(),
            method,
            password: password.map(str::to_owned),
            accepted,
        });
    }

    fn reject(&self) -> Auth {
        let mut methods = MethodSet::empty();
        for m in &self.shared.script.lock().unwrap().methods_after_reject {
            methods.push(*m);
        }
        Auth::Reject {
            proceed_with_methods: Some(methods),
            partial_success: false,
        }
    }
}

impl server::Handler for Handler {
    type Error = russh::Error;

    async fn auth_none(&mut self, user: &str) -> Result<Auth, Self::Error> {
        self.attempt(user, "none", None, false);
        Ok(self.reject())
    }

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let ok = {
            let script = self.shared.script.lock().unwrap();
            script.user == user && script.password.as_deref() == Some(password)
        };
        self.attempt(user, "password", Some(password), ok);
        Ok(if ok { Auth::Accept } else { self.reject() })
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        _offer: server::PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        self.shared.record.lock().unwrap().keys_offered += 1;
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let ok = {
            let script = self.shared.script.lock().unwrap();
            script.user == user
                && script
                    .authorized_keys
                    .iter()
                    .any(|k| k.key_data() == key.public_key.key_data())
        };
        self.attempt(user, "publickey", None, ok);
        Ok(if ok { Auth::Accept } else { self.reject() })
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        _response: Option<server::Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        self.attempt(user, "keyboard-interactive", None, false);
        Ok(self.reject())
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let known = {
            let script = self.shared.script.lock().unwrap();
            host_to_connect == "127.0.0.1"
                || script.known_hosts.iter().any(|h| h == host_to_connect)
        };
        // Only ever 127.0.0.1, whatever name was asked for.
        let tcp = match u16::try_from(port_to_connect) {
            Ok(port) if known => TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.ok(),
            _ => None,
        };
        self.shared.record.lock().unwrap().direct.push((
            host_to_connect.to_owned(),
            port_to_connect,
            tcp.is_some(),
        ));
        let Some(mut tcp) = tcp else {
            reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            let mut stream = channel.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut tcp).await;
        });
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let mode = self.shared.script.lock().unwrap().forward;
        let requested = *port;
        let answered = match mode {
            ForwardMode::Refuse => None,
            ForwardMode::Accept | ForwardMode::AcceptUnreachable => {
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let bound = u32::from(listener.local_addr()?.port());
                if mode == ForwardMode::Accept {
                    let handle = session.handle();
                    let shared = self.shared.clone();
                    let address = address.to_owned();
                    self.listeners.push(tokio::spawn(async move {
                        while let Ok((mut tcp, peer)) = listener.accept().await {
                            shared.record.lock().unwrap().forwarded_connections += 1;
                            let Ok(channel) = handle
                                .channel_open_forwarded_tcpip(
                                    address.clone(),
                                    bound,
                                    peer.ip().to_string(),
                                    u32::from(peer.port()),
                                )
                                .await
                            else {
                                continue;
                            };
                            tokio::spawn(async move {
                                let mut stream = channel.into_stream();
                                let _ = tokio::io::copy_bidirectional(&mut stream, &mut tcp).await;
                            });
                        }
                    }));
                }
                // AcceptUnreachable: the listener is dropped here, the port
                // answers nobody.
                Some(bound)
            }
        };
        self.shared
            .record
            .lock()
            .unwrap()
            .forwards
            .push((address.to_owned(), requested, answered));
        match answered {
            Some(bound) => {
                *port = bound;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.shared
            .record
            .lock()
            .unwrap()
            .cancelled_forwards
            .push((address.to_owned(), port));
        Ok(true)
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shared
            .record
            .lock()
            .unwrap()
            .ptys
            .push((term.to_owned(), col_width, row_height));
        session.channel_success(channel)
    }

    async fn window_change_request(
        &mut self,
        _channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shared
            .record
            .lock()
            .unwrap()
            .window_changes
            .push((col_width, row_height));
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shared
            .record
            .lock()
            .unwrap()
            .execs
            .push(String::from_utf8_lossy(data).into_owned());
        session.channel_success(channel)
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.shared.record.lock().unwrap().shells += 1;
        session.channel_success(channel)?;
        let serial = self.shared.script.lock().unwrap().serial.clone();
        if let Some(serial) = serial {
            let mut hello = serial.banner.clone();
            if !serial.no_prompt {
                hello.extend_from_slice(&serial.prompt);
            }
            session.data(channel, hello)?;
            self.shells
                .insert(channel, Shell::Prompt { line: Vec::new() });
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(serial) = self.shared.script.lock().unwrap().serial.clone() else {
            return Ok(());
        };
        let Some(shell) = self.shells.get_mut(&channel) else {
            return Ok(());
        };
        for &byte in data {
            match shell {
                Shell::Prompt { line } => {
                    if byte != b'\r' && byte != b'\n' {
                        line.push(byte);
                        continue;
                    }
                    if line.is_empty() {
                        continue;
                    }
                    let typed = String::from_utf8_lossy(line).into_owned();
                    self.shared
                        .record
                        .lock()
                        .unwrap()
                        .commands
                        .push(typed.clone());
                    if typed == serial.command {
                        session.data(channel, serial.live_output.clone())?;
                        *shell = Shell::Live { tail: Vec::new() };
                    } else {
                        let mut answer = b"\r\nunknown command\r\n".to_vec();
                        answer.extend_from_slice(&serial.prompt);
                        session.data(channel, answer)?;
                        line.clear();
                    }
                }
                Shell::Live { tail } => {
                    self.shared.record.lock().unwrap().console_input.push(byte);
                    tail.push(byte);
                    let exit = &serial.exit_sequence;
                    if !exit.is_empty() && tail.ends_with(exit) {
                        self.shared.record.lock().unwrap().exits += 1;
                        tail.clear();
                        if serial.honour_exit {
                            let mut answer = b"\r\n".to_vec();
                            answer.extend_from_slice(&serial.prompt);
                            session.data(channel, answer)?;
                            *shell = Shell::Prompt { line: Vec::new() };
                        }
                    } else if serial.echo {
                        session.data(channel, vec![byte])?;
                    }
                    if let Shell::Live { tail } = shell
                        && tail.len() > 64
                    {
                        tail.drain(..32);
                    }
                }
            }
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.shells.remove(&channel).is_some() {
            self.shared.record.lock().unwrap().channels_closed += 1;
        }
        Ok(())
    }
}
