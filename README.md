# bmcview

bmcview is a native desktop application for the remote consoles of server
BMCs. It keeps a list of BMCs, opens their KVM console (video, keyboard,
pointer) without a browser or a vendor Java/HTML5 viewer, mounts a local ISO
file as a virtual CD, and shows and controls what the BMC offers through its
management interface (system information, power, next boot, identify LED,
event log, sessions). Each BMC family is a driver behind one interface, so a
mixed fleet is handled from one window. It is written in Rust with
[egui](https://github.com/emilk/egui) and runs on Linux, macOS and Windows.

Status: version 0.1.12. Ready-made programs for Linux, macOS and Windows are
on the [releases page](https://github.com/bartlamboo/bmcview/releases); see
[Installing](#installing). Read
[What is verified](#what-is-verified) before relying on it.

## Screenshots

The pictures below are rendered from the application itself by a test (see
[Regenerating the screenshots](#regenerating-the-screenshots)). The BMCs in
them are demo entries with made-up names, addresses and serial numbers.

| | |
|---|---|
| ![Main window, grid view](docs/screenshots/main-window.png) Main window, grid view | ![List view with a filter](docs/screenshots/list-filter.png) List view with a tag and a firmware filter |
| ![Go to a BMC](docs/screenshots/go-to.png) "Go to a BMC" (Ctrl+K) | ![Add BMC dialog](docs/screenshots/add-bmc.png) Adding a BMC |
| ![Certificate prompt](docs/screenshots/certificate-prompt.png) First connection: the certificate is shown, not accepted silently | ![Console window](docs/screenshots/console.png) Console window |
| ![Console settings](docs/screenshots/console-settings.png) Settings, page Console: idle time, typing pause, macros, secrets | ![Mount ISO dialog](docs/screenshots/mount-iso.png) Mounting an ISO |
| ![Mounted ISO images](docs/screenshots/media.png) A mounted image with its read counters | ![Manage view](docs/screenshots/manage.png) Manage: system information, power, health, next boot, event log, sessions |

## Features

Only what is in the tree is listed.

**List of BMCs**
- Grid and list view, sort, search, filters (type, tag, firmware below a
  version), saved filters, favourites, "Go to a BMC" (Ctrl+K) over name, host,
  serial number, MAC address, asset tag, model and notes.
- Per BMC: name, host, type (or auto-detect), user, site, rack, unit, tags,
  notes, proxy.
- Credential profiles: one user name and password shared by many BMCs.
- Import from CSV or JSON (with a column mapping, including a NetBox preset)
  and export as CSV or JSON. Passwords are never exported.
- Last-known system information is cached, so the list is useful offline.

**Console**
- KVM video, keyboard (as USB HID usages) and absolute pointer, several
  consoles at once: on the card of the BMC, each in its own window, or as
  tabs of the main window (File → Settings… → General, "Open consoles in
  tabs"); a "wall" of all
  open consoles.
- A menu for key combinations the local operating system swallows, macros,
  paste from the clipboard as keystrokes (after a confirmation), typed
  secrets from the keychain.
- Fit / 1:1, view-only mode, leave after an idle time, reconnect.
- Each key typed by hand shows briefly on the picture once it was sent to
  the BMC (can be switched off).
- Screenshot to a file or the clipboard, copy text from a text-mode screen,
  recording to a file and a player for recordings.
- Answers a BMC's "share this session?" request (full access, read-only,
  deny) where the BMC has that concept.

**Virtual media**
- Mount a local ISO file as a virtual CD; live read counters; eject, also
  offered when quitting. The route depends on the family: Redfish
  `InsertMedia` with a small HTTP server inside bmcview, or the vendor's own
  media channel (see the table below).

**Management**
- System information, health sensors, event log, session list.
- Power actions, boot-once target, identify LED, BMC restart, ending a
  session. Each is offered only when the driver supports it, asks for a
  confirmation that names the BMC, is read back afterwards and is written to
  the audit log.

**Command line and links**
- The same functions without the window; see [Command line](#command-line).
- `bmcview://open/<name>` links that point at a BMC of your own list.

**Fleet**
- Scan an address range you type for BMCs (no credentials are ever tried in
  a scan; every scan is in the audit log).
- Status dots per BMC (reachable, certificate state, and power/health after
  an explicit refresh), a diagnostics window that shows where a connection
  fails, and "watch" (tell me when this BMC is back / powered on).
- Bulk actions over several BMCs: refresh, identify LED, power, boot once,
  mount from URL, eject. Disruptive ones ask for the typed count, stop at the
  first failure and export a CSV of what happened.
- Install wizard: mount media, set boot-once to the CD, restart, with an
  undo of what was applied when a step fails.
- Mount an ISO from a URL where the BMC can fetch one itself.
- A ledger of the sessions bmcview opened, to end the ones a crash left
  behind without touching anyone else's.

**Network**
- Named SOCKS proxies and SSH jump hosts, per BMC or per server; host keys
  and certificates are asked once and pinned.
- A CA bundle for BMCs with certificates from your own authority; bulk
  re-pin after a certificate rollout.
- Optional: trust the first certificate of a BMC without asking (File →
  Settings… → Network, off by default). A certificate that differs from the
  remembered one is always asked about.
- A BMC whose console listens on another port with a certificate of its
  own is asked about by that address, once, and pinned by it.
- "Open web interface" in your browser (through a local forward when the
  BMC is behind a proxy), and launchers for your own tools.
- A serial console over SSH.

**Inventory from a Carlo server**
- Sign in to a [Carlo](docs/spec/carlo-source.md) burn-in server over HTTPS
  and see the BMCs your account may see next to your own list. The address
  and login of a BMC are fetched from the server at the moment you connect
  and held in memory only for that session; nothing of it is written to
  disk. The server address is a setting.
- A server behind a single sign-on page: tick "Sign in on the server's own
  page" and the page opens in a browser window of its own; bmcview never
  sees that account's password. The window is one of your default browser
  when that is Firefox, Chrome, Edge, Chromium, Brave or Vivaldi, with a
  profile of its own (not your own browser profile); with another default
  browser (Safari, for one) it is the first of those that is installed.
  `BMCVIEW_BROWSER` names another program. In Firefox the window shows that
  the browser is under remote control: that is bmcview waiting for the
  sign-in to complete.
- Tested from the window against a real Carlo server on the three test
  BMCs: console, refresh, identify light, ISO mount and eject, serial
  console. Needs a Carlo with `GET /api/hosts/{id}/bmc-access`; the BMC
  type in the list needs the `bmc_flavor` field (without it the type is
  learned on first connect).

**Not present**
Firmware flashing, BIOS/BMC configuration, monitoring, IPMI (including
serial-over-LAN), thumbnails on the cards (the cards say "no picture yet"),
a native file picker (paths are typed), any language other than English.

## Supported BMCs

Drivers are tried in this order when a type is auto-detected.

| Driver id | Covers | Variants | Console | ISO mount | System information |
|---|---|---|---|---|---|
| `supermicro-aten` | Supermicro boards with an ATEN BMC | `x10` | RFB with ATEN extensions, AST2100 video | native, TCP 623 | BMC web interface |
| `dell-idrac8` | Dell iDRAC8 | `idrac8` | APCP/AVSP with DVC video | Redfish | Redfish |
| `dell-idrac` | Dell iDRAC9 and iDRAC10 | `idrac9`, `idrac10` | RFB over websocket | Redfish `InsertMedia` | Redfish |
| `ami-megarac` | AMI MegaRAC (ASUS, Gigabyte, ASRock Rack) | `megarac-spx` (MegaRAC-branded web interface), `asrock-rack` (same stack without the branding) | IVTP over websocket, ASPEED video | native, `/cd-server` | Redfish |
| `redfish` | any BMC with a standard Redfish service | - | none, by design | Redfish, where offered | Redfish |

The video decoders are written in Rust from a protocol specification
([`docs/SPEC.md`](docs/SPEC.md)); no vendor code is shipped.

### What is verified

"Live" means shown on a real BMC (the captures and logs of those runs are
not part of this repository). "Simulator"
means proven only against a fake BMC in the test suite.

| Variant | System information | ISO mount | Console video | Console input |
|---|---|---|---|---|
| Dell iDRAC10 (one PowerEdge R7725) | live | live | live | keyboard live, pointer simulator |
| Dell iDRAC9 (one PowerEdge R740) | live | simulator | live | simulator |
| Dell iDRAC8 (PowerEdge R730xd, firmware 2.86) | live | simulator | live | simulator |
| AMI `asrock-rack` (one ASUS board) | live | live, into a running OS | live | keyboard live, pointer simulator |
| AMI `megarac-spx` (Gigabyte) | simulator | simulator | simulator | simulator |
| Supermicro ATEN X10 (one X10DRi) | live (web interface; its Redfish is licence-locked) | live | live | keyboard live, pointer simulator |
| Generic Redfish | live, reads only | simulator | - | - |

Limits that apply to every row:

- **Power, boot-once and identify LED were run live on some of the three
  test BMCs only** (power: Dell, Supermicro; boot-once and LED: Dell, ASUS).
  BMC restart and ending someone else's session have never been executed on
  real hardware.
- **The Carlo server source**: keyboard and pointer, "Mount from URL" and
  the install flow were not run through a Carlo entry on real hardware;
  the rest was.
- "Open web interface" through a local forward shows your browser the
  forward's own certificate (expect a warning) and only works for a BMC
  whose certificate bmcview already trusts — connect to it once first.
- The live checks were made with the drivers through test programs. The
  window itself has only been run headless (rendered in tests); it has not
  been used on a real screen against a real BMC.
- Storing passwords was tested with a mock keychain, and on macOS by CI
  against the real keychain; those of Windows and Linux were not exercised.
- Paste as keystrokes assumes a US keyboard layout on the server.
- On an AMI BMC whose virtual media mode is "Auto Attach", a mounted CD is
  absent during POST and so cannot be booted from. bmcview reports this and
  does not change the BMC setting.
- The ISO server used for Redfish mounts speaks plain HTTP.

## Installing

Nothing has to be compiled. Download the archive for your system from the
[releases page](https://github.com/bartlamboo/bmcview/releases), unpack it
and start `bmcview` (on macOS: open the disk image and drag bmcview onto
Applications):

| system | download |
|---|---|
| macOS, Apple silicon | `bmcview-<version>-macos-arm64.dmg` |
| macOS, Intel | `bmcview-<version>-macos-x86_64.dmg` |
| Windows | `bmcview-<version>-windows-x86_64.zip` |
| Linux (Rocky/RHEL 8 and 9, and anything with C library 2.28 or newer) | `bmcview-<version>-linux-x86_64.tar.gz` |

The macOS build is an application in a disk image (after 0.1.12; up to
that a zip), both signed with an Apple Developer ID and
notarised by Apple (from version 0.1.12 on; older ones are not, and need
right-click → Open the first time). For the command line, the program is
inside it: `bmcview.app/Contents/MacOS/bmcview`. How to check a download
against its signature is under [Releases](#releases).

## Building from source

Only needed to work on bmcview itself. Requirements:

- A current stable Rust toolchain. The workspace uses edition 2024; it is
  developed with Rust 1.100 and CI uses `stable`. No minimum version is
  declared in `Cargo.toml`.
- A C compiler (some dependencies build C code). No OpenSSL and no D-Bus
  development packages are needed: TLS is rustls and the Linux keychain
  access is pure Rust.

```
cargo build --release
./target/release/bmcview
```

At run time:

- Linux: Vulkan or OpenGL drivers. Without a graphics card, a software
  renderer such as Mesa lavapipe (`mesa-vulkan-drivers` on Debian/Ubuntu)
  and `bmcview --software`. On a minimal Rocky/RHEL installation without a
  desktop: `dnf install mesa-dri-drivers mesa-libGL mesa-libEGL
  libxkbcommon-x11 libX11 libXcursor libXi libXrandr`. A Secret Service provider (GNOME Keyring,
  KWallet) for passwords.
- macOS and Windows: the system keychain / credential manager.

## Quick start

1. Start `bmcview`. The window opens with an empty list.
2. "Add BMC": give a name, the host, a user name and the password. Leave the
   type on auto-detect or choose one.
3. Open the "…" menu of the entry and choose "Connect". On the first
   connection the BMC's certificate fingerprint is shown; compare it and
   choose "Trust this certificate".
4. The console shows on the card of the entry; a double click opens it in a
   window of its own. "Mount ISO…" and "Manage…" are in the same menu.

## Command line

Without a verb the window opens. This is the program's own `--help`:

```
  bmcview list [--tag TAG] [--json]
  bmcview info <bmc> | --tag TAG [--json]
  bmcview logs <bmc> | --tag TAG [--pages N] [--json]
  bmcview led <bmc> | --tag TAG on|off
  bmcview export [--format csv|json|inventory] [-o FILE] [--tag TAG]
  bmcview screenshot <bmc> -o FILE [--timeout SECONDS]
  bmcview open <bmc>
  bmcview power <bmc> <action> --confirm <name>
  bmcview boot-once <bmc> <target> --confirm <name>
  bmcview mount <bmc> <iso-file> --confirm <name> [--bind ADDRESS]
  bmcview eject <bmc> --confirm <name>
  bmcview link-registration [linux|windows|macos]

Everywhere:
  --config-dir DIR   keep every file of bmcview below DIR
                     (also: the BMCVIEW_CONFIG_DIR variable)
  --software         draw the window without a graphics card
  --help, --version
```

- `<bmc>` is the id or the exact name of an entry of your list.
- `power`, `boot-once`, `mount` and `eject` act on exactly one BMC and need
  `--confirm` with that BMC's exact name; they do not accept `--tag`.
- `mount` holds the image until Ctrl-C or `bmcview eject` from another
  terminal.
- An unknown or changed certificate is never accepted on the command line;
  check it in the window.
- Exit codes distinguish the kinds of failure (unreachable, certificate,
  login refused, busy, ...); `bmcview --help` lists them.

### Links

`bmcview://open/<id, name or serial number>` selects a BMC of your own list;
the window then asks whether to connect. A link can do nothing else: there
is no link that powers, mounts, pastes or changes anything, and a link that
names no entry or more than one is refused. bmcview does not register the
scheme by itself; `bmcview link-registration` prints what to add on your
operating system.

## Files and passwords

| | Linux | macOS | Windows |
|---|---|---|---|
| Configuration | `~/.config/bmcview` | `~/Library/Application Support/bmcview` | `%APPDATA%\bmcview\config` |

The configuration directory holds `config.toml` (the list and settings),
`known_hosts.toml` (pinned certificates) and `audit.jsonl` (the audit log).
A separate cache directory (the platform's cache location) holds the log
file and last-known system information and is safe to delete.
`--config-dir DIR` or `BMCVIEW_CONFIG_DIR` puts everything below one
directory instead.

Passwords are stored only in the operating system's keychain. They are not
in the configuration, the cache, the log, an export or the audit log, and
there is no fallback file when no keychain is available. A credential
profile can alternatively ask for its password once per run (kept in memory)
or obtain it from a command you configure.

On macOS all passwords are kept in one keychain item and read once per run,
so the system asks at most once per new version of the program whether
bmcview may read it ("Always Allow" answers it for that version).

## Security model

- **Certificates: trust on first use.** BMCs present self-signed
  certificates, so the SHA-256 fingerprint of the certificate is pinned per
  host and port. An unknown certificate is shown to the user and the
  connection is refused until it is trusted; a changed certificate is
  refused. The handshake signature is still verified. You can also supply
  your own certificate authorities; a certificate that validates against
  them, with a matching name, needs no pin.
  ([D-003](docs/DECISIONS.md), weak RSA keys: D-012.)
- **TLS.** 1.3 and 1.2, AES-GCM or ChaCha20, key exchange by ECDHE. For
  older BMCs without elliptic curves, TLS 1.2 with DHE is offered as the
  last choice, in the standard groups of RFC 3526 and RFC 7919 of 2048
  bits or more only. A BMC that refuses all of that gets one more try:
  TLS 1.2 with RSA key exchange and AES-256-GCM, same certificate pin, key
  of 2048 bits or more. That has no forward secrecy; a warning is logged.
  No CBC, nothing below TLS 1.2. (D-049, D-057.)
- **One place opens connections.** Drivers do not open sockets themselves;
  they use a connector supplied by the application, so pinning, proxies and
  timeouts cannot be bypassed by a driver.
- **No telemetry, no phone-home; one update check you can switch off.**
  bmcview contacts the BMCs, proxies and servers you configure, and one
  address you did not type: when the program starts and once a day after
  that, it asks `api.github.com` for the version number of the newest
  release (one `GET` of `/repos/bartlamboo/bmcview/releases/latest`). GitHub
  sees what any web server sees, your IP address, plus the program's
  version in the `User-Agent`; no identifier, nothing about you or your
  BMCs. The connection is direct (none of your proxies is used) and checked
  against the certificate authorities of the operating system. A newer
  version puts one line above the list with a link to the release page;
  nothing is downloaded or installed. A failed check says nothing. Switch
  it off under File → Settings… → General, "Check for a new version", or
  with `update_check_off = true` under `[settings]` in `config.toml`; then
  that address is never contacted. A test
  (`crates/bmcview-core/tests/it/no_phone_home.rs`) scans the source for
  connections made outside the one place that opens them and the lockfile
  for telemetry, crash-reporting and self-update crates. (D-059.)
- **Logins are rationed.** One login attempt per user action; a credential
  profile stops at its first refused login, for every BMC that uses it, so
  a wrong password cannot lock out a fleet.
- **Audit log.** State-changing actions are appended to `audit.jsonl` as
  one JSON object per line. It is a local record, not tamper-proof. Pasted
  text and typed secrets are recorded by length only.
- **Leaving cleanly.** Closing a console or quitting sends the vendor's
  leave message and logs the web session out, so no session slot is left
  occupied on the BMC.

## Project layout

```
crates/bmcview-driver-api   the driver interface: descriptor, probe, console, media, manage
crates/bmcview-core         storage, certificate pinning, keychain, audit log, login guard,
                            import/export, search; names no vendor
crates/bmcview-kit          parts drivers share: HTTP, websocket, Redfish, ISO server,
                            SCSI CD-ROM target, keyboard layouts
crates/bmcview-ssh          SSH client code (jump host, serial console)
crates/bmcview-carlo        the Carlo server connector (inventory + login hand-out)
crates/bmcview-drivers      the one list of drivers compiled into the build
crates/bmcview              the application: window, command line, links
drivers/dell-idrac          iDRAC9/10
drivers/dell-idrac8         iDRAC8
drivers/ami-megarac         AMI MegaRAC
drivers/supermicro-aten     Supermicro ATEN
drivers/generic-redfish     any Redfish service
docs/                       specification, decisions, release procedure
```

### Adding a driver

1. Create a crate under `drivers/` that implements the traits of
   `bmcview-driver-api`.
2. Add it as an optional dependency and a feature in
   `crates/bmcview-drivers/Cargo.toml`.
3. Add one `register` line in `crates/bmcview-drivers/src/lib.rs`. The order
   there is the probe order; the generic Redfish driver stays last.

The core and the application need no change: they do not name any vendor,
and a test (`no_vendor_names`) enforces that. Drivers are compiled in; there
is no run-time plugin loader ([D-011](docs/DECISIONS.md)).

## Testing

```
cargo test --workspace
```

The test files of a crate are one test program: `tests/it/<file>.rs` is a
module of `tests/it/main.rs`. One file's tests:
`cargo test -p bmcview-core --test it tofu_handshake::`.

The tests contact nothing but 127.0.0.1: drivers are tested against fake
BMCs, decoders against recorded frames, the window headless with
`egui_kittest`. Some window tests render pictures and need a graphics
adapter or a software Vulkan renderer; without one they are skipped unless
`BMCVIEW_UI_SNAPSHOTS=1` is set, which makes a missing picture a failure.

CI (GitHub Actions, `.github/workflows/ci.yml`) runs on Ubuntu, macOS and
Windows with warnings as errors: `cargo build` and `cargo test` on all
three, `cargo fmt --check` and `cargo clippy` on Linux.

### Regenerating the screenshots

```
cargo test -p bmcview --test screenshots -- --ignored
```

This writes `docs/screenshots/*.png`. It needs a graphics adapter or a
software Vulkan renderer (Mesa lavapipe). The test drives the real window
code with a stand-in driver and demo data; it opens sockets on 127.0.0.1
only. Two things differ from a desktop session: console windows are
separate operating-system windows in the real program but are drawn inside
the one test surface here, and the picture in the console window is a frame
captured earlier from a real BMC (`tests/fixtures/console-frames/`), handed to the window by
the stand-in driver.

## Releases

The procedure is in [`docs/RELEASE.md`](docs/RELEASE.md): a workflow builds
a Linux x86_64 and a Windows x86_64 archive and a macOS disk image for
arm64 and for x86_64, writes
`SHA256SUMS` and signs it with
[minisign](https://jedisct1.github.io/minisign/). The project's public key
is [`release/minisign.pub`](release/minisign.pub). Verify a download with:

```
minisign -V -p release/minisign.pub -m SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

The Linux archive is built on Rocky Linux 8 and runs on Rocky/RHEL 8 and 9
and on any distribution with C library 2.28 or newer; the release workflow
starts the built binary, window included, on Rocky 8 and 9.

Known limits of those builds (no installer, Windows console output only when redirected) are listed in the same file.

## Licence

MIT, see [`LICENSE`](LICENSE).

## Further reading

- [`docs/SPEC.md`](docs/SPEC.md) and [`docs/spec/`](docs/spec/): the
  protocols per BMC family.
- [`docs/DECISIONS.md`](docs/DECISIONS.md): design decisions and their
  reasons.
- [`docs/RELEASE.md`](docs/RELEASE.md): cutting and verifying a release.
