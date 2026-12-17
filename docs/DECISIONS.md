# Decisions

Each entry: context → decision → consequence. Newest at the bottom.

This log was written while the repository was private. It mentions files
that are not part of the public repository: `REPORT.md`, `docs/BRIEF.md`,
`docs/research/`, `docs/evidence/`, `docs/spec/redfish-survey.md` and
`docs/spec/carlo-baseline.md`. They held measurements and captures from the
test hardware. Addresses of the test BMCs are replaced by example addresses.

## D-001 Repository and layout (2026-11-24)
- Own git repo; carlo (commit `7182cd9`) is read-only reference.
- Cargo workspace with two crates:
  - `bmcview-core` — everything without a GUI: config, credential store,
    TOFU, Redfish, per-family KVM sessions, video decoders, input encoders,
    virtual media (embedded ISO HTTP server + native transports). All
    `cargo test` coverage (incl. the pixel-identity decoder tests) lives here
    so it runs headless on Linux, macOS and Windows CI.
  - `bmcview` — the `eframe` app; thin.
- `tools/` holds the Python fixture recorder (Phase 4). It imports carlo's
  modules read-only and is not part of the Rust build.

## D-002 TLS stack (2026-11-24)
- `rustls` 0.23 with the **ring** provider, everywhere (reqwest 0.13 with
  `rustls-no-provider`, `tokio-rustls` with `ring`). Reason: aws-lc-rs (reqwest's
  default) needs cmake (+NASM on some Windows setups); ring builds with just a C
  compiler on all three OSes. Verified: one rustls version in `cargo tree`.
- Websockets: `tokio-tungstenite` with only `handshake`, run via `client_async`
  over **our own** `tokio-rustls` stream. That way HTTP and websocket traffic go
  through the same certificate verifier (TOFU, D-003) and we control SNI/ALPN.

## D-003 Certificates: trust on first use (2026-11-24)
- BMCs use self-signed certs. A custom `rustls::client::danger::ServerCertVerifier`
  pins the SHA-256 of the leaf certificate DER per BMC (`host:port`).
  First contact: no pin → the connection is refused with a `NewCertificate`
  error carrying the fingerprint; the UI shows it and stores the pin on
  explicit acceptance. Pin mismatch → refused with `CertificateChanged`
  (old + new fingerprint); the UI offers "trust again".
- Signature checks of the handshake itself stay on (rustls' webpki helpers);
  only chain/hostname validation is replaced by the pin.

## D-004 Documentation language (2026-11-24)
- `docs/SPEC.md`, `docs/DECISIONS.md`, code comments: English (technical,
  same language as carlo's notes). `REPORT.md`: Dutch (written for the
  user, who wrote the brief in Dutch).

## D-005 Virtual media route per vendor (2026-11-24)
- Brief: Redfish `InsertMedia`/`EjectMedia` + embedded HTTP server; vendor
  routes from carlo where Redfish falls short. User, 2026-11-24 (translated): if Redfish
  InsertMedia is more convenient, that is fine too; the vendor protocols are a
  nice extra.
- Survey (`docs/spec/redfish-survey.md`) shows Redfish VM is usable only on
  the Dell. So:
  - Dell iDRAC10: Redfish `InsertMedia` (HTTP URL → embedded axum server).
  - AMI (ASUS): Redfish VM collection is empty (remote media disabled in the BMC
    — enabling it is a BMC setting change, forbidden). Phase 3 Redfish
    acceptance is therefore **skipped** for AMI and reported; the native AMI
    `/cd-server` transport is the extra route.
  - Supermicro X10: Redfish is license-gated (`OemLicenseNotPassed`, "SUM
    DCMS OOB") — Redfish phases cannot pass; native ATEN TCP :623 transport is
    the extra route.

## D-006 System info without Redfish (Supermicro) (2026-11-24)
- Phase 2 asks for a Redfish login + serial/model. On the X10 Redfish is
  unlicensed, so the Redfish row for Supermicro is reported as "failed"
  with the 403 as evidence. Model/serial/power for the UI come from the
  ATEN web CGI (the vendor UI's own source) — reported separately, never as a
  Redfish pass.

## D-007 Test BMCs and credentials (2026-11-24)
- Only these BMCs are ever contacted: Supermicro X10DRi `192.0.2.207`,
  Dell R7725 `192.0.2.188`, ASUS RS521A `192.0.2.88`. No Gigabyte test BMC
  was assigned; Gigabyte (also AMI MegaRAC, carlo flavor `megarac-spx`) is
  covered by the AMI code path but reported as untested.
- Credentials: carlo's fleet account (the code defaults in carlo
  `server/app/core/ipmi.py`; `/etc/carlo/server.json` has no `ipmi` block and
  none of the three hosts has a per-host DB password). Kept only in
  `~/.config/bmcview-test/creds.env` (0600, outside the repo); live tests read
  `BMCVIEW_TEST_USER` / `BMCVIEW_TEST_PASS` from the environment. Never in the
  repo, logs or fixtures.
- Dell iDRAC blocks the client IP after 3 failed logins in 60 s: live tests
  stop at the first 401 and never retry auth in a loop.

## D-008 UI style: modelled on Microsoft's "Windows App" (Remote Desktop) (2026-11-24)
- User, 2026-11-24, with a screenshot of the Windows App device list: (translated) an
  interface style similar to the Windows remote desktop app is what the user
  had in mind.
- Main window, dark by default (follows the system theme):
  - Left sidebar: **Favourites**, **BMCs** (all saved devices), **Media** (the
    local ISO list) — the screenshot's Favourites / Devices / Apps.
  - Top toolbar, right-aligned rounded icon buttons: **+** (add BMC),
    notifications bell (certificate prompts, connection errors, mount state),
    grid/list toggle, sort, filter (vendor, power state), and a search field.
  - Collapsible section header ("Saved BMCs"), then a grid of large rounded
    cards (≈16:10). Each card: the last console frame as thumbnail (vendor
    placeholder until the first connection), a translucent badge top-left with
    the family ("Dell iDRAC" / "AMI MegaRAC" / "Supermicro"), the name (or
    host) in large type bottom-left, and below it the credential state
    ("No credentials" / the user name), plus a small power-state dot.
  - List view: the same items as rows (thumbnail, name, host, vendor, user,
    power).
  - Double-click a card = open its console in its **own native window** (egui
    multi-viewport), like the Windows App opens each PC separately. Right-click /
    "…" menu: Connect, Mount ISO…, Edit, Favourite, Remove.
- Thumbnails are the only stored data beyond the brief's config (name, host,
  vendor, user name). They are console screenshots and can show sensitive
  screens, so they go in the platform **cache** dir (not the config), there is a
  setting to turn them off and a "clear thumbnails" action. Default on, because
  the requested look depends on them.

## D-009 Firmware generations are first-class variants (2026-11-24)
- User, 2026-11-24: (translated) keep in mind that there are several
  iDRAC versions, just as the AST2500 and AST2600 differ.
- A "vendor" is not one protocol. The stored BMC record keeps the user-chosen
  **family** (Dell / AMI / Supermicro); the concrete **variant** is detected at
  connect time and never assumed from the family:
  - Dell: iDRAC8 (legacy HTML UI; APCP/AVSP + DVC video on the KVM port, carlo
    `dell_capture.py`, vendor JS decoder) vs iDRAC9 (14G-16G) vs iDRAC10 (17G)
    (both RFB over `/vnc/vconsole`, carlo `dell_rfb_capture.py`). Detection as
    carlo does it: `/login.html` with `tmpDracGEN8` → iDRAC8; unauthenticated
    `/sysmgmt/2015/bmc/info` → 9/10, with `ServerGen` and the Redfish
    firmware version recorded. Redfish differs too (iDRAC10 hangs VirtualMedia
    off Systems, older ones off Managers) — endpoints are discovered by
    walking links, never hard-coded.
  - ASPEED video (AMI and ATEN): the SoC generation (AST2400/2500/2600) shows
    up as different stream parameters (YUV 4:2:0 vs 4:4:4, advance/dual-JPEG
    quant table selectors, the AST2100-block framing, max resolution). The
    decoder is driven by the per-frame header, not by a model assumption, and
    fixtures are labelled with the SoC/firmware they were recorded on.
- Code shape: a `Variant` enum per family behind one session trait; an unknown
  or unsupported variant yields a clear "not supported: <what was detected>"
  error instead of trying the nearest protocol.
- Honesty rule for REPORT.md: only what a test BMC proved is "geverifieerd".
  Test hardware = iDRAC10 1.30 (R7725), one AMI board, one ATEN X10. iDRAC9
  shares the iDRAC10 code path but is reported **untested**; iDRAC8 is
  specified from carlo's code but has no test BMC → reported as not
  verified (implemented only if time allows, behind its own variant). The
  final table gets a row per variant, not per vendor.

## D-010 Many consoles at once; active sessions on top (2026-11-24)
- User, 2026-11-24: (translated) several consoles must be able to
  be open at once from this interface; all active ones as much as possible on
  top and visible; the tool must not limit itself to one simultaneous
  session.
- No global session limit. Each BMC gets its own independent session task
  (own tokio task, sockets, decoder, framebuffer); nothing is shared between
  sessions except the TOFU store and config. One session per BMC (the BMC's
  KVM is single-slot anyway): opening a BMC that is already connected focuses
  its window instead of starting a second session.
- Main window: a pinned **"Active"** section above "Saved BMCs", always
  visible (not scrolled away, not hidden by search/filter). Its cards show the
  **live** console picture (downscaled from the session framebuffer, a few
  fps), plus state (connecting / live / read-only / mounted ISO / error) and
  quick actions (focus, Ctrl+Alt+Del, disconnect). Sidebar "BMCs" shows a count
  of active sessions.
- Each console still opens in its own native window (D-008); the Active
  section is the overview, so several consoles can be watched side by side
  from one place. An ISO mount is also a session and shows in Active even
  without a console window.
- Consequences: session state lives in `bmcview-core` behind a registry keyed
  by BMC id; the UI only renders snapshots. Closing a window or quitting the
  app runs every session's clean vendor leave (common-core: a dropped socket
  leaves a lingering BMC slot) — shutdown waits for those, with a bound.

## D-011 BMC types are drivers behind one plugin interface (2026-11-24)
- User, 2026-11-24: "Daarnaast moeten alle verschillende soorten BMC's als
  plugins of iets dergelijks geladen worden. Op deze manier kunnen er achteraf
  nieuwe BMC types toegevoegd worden."
- Every BMC type is a **driver**: its own crate (`drivers/bmcview-driver-dell`,
  `-ami`, `-aten`, and a generic `-redfish`) implementing the traits in a small
  `bmcview-driver-api` crate. The app and `bmcview-core` name no vendor; they
  only see the registry. Same shape as carlo's `FLAVORS` /
  `kvm_backend_for` / `transport_for_flavor`, but as one interface.
- The driver interface (all the host ever calls):
  - `descriptor()` — id, display name, badge text, variants it knows (D-009),
    capabilities (console / keyboard / mouse / virtual media / system info).
  - `probe(host) -> Option<Detected>` — unauthenticated detection with a
    confidence, so "Add BMC" can auto-detect and the registry can order
    drivers (carlo's ordering traps: iDRAC answers 401 on AMI paths).
  - `system_info`, `open_console -> ConsoleSession` (frames out as dirty RGBA
    rects, semantic key/pointer events in, access-state events, `leave()`),
    `open_media -> MediaSession`.
  - Drivers never open sockets themselves: they get a **host-provided**
    connector (HTTP client, TLS stream, websocket) so TOFU pinning, logging
    redaction and timeouts cannot be bypassed by a driver, and credentials are
    handed in per call, never stored by a driver.
- Loading: drivers are **compiled in and registered in one list** (one line
  per driver, each behind a cargo feature). Adding a BMC type afterwards = add
  a crate + one registry line + rebuild; no change to core or UI. The config
  stores the driver id as a string; a config naming a driver this build lacks
  shows the entry as "driver not installed" instead of failing to load.
- Why not runtime-loaded binaries now: Rust has no stable ABI, so `.so`/`.dll`
  plugins must be built with the exact same compiler + dependency versions
  (in practice: rebuilt anyway) and are unsigned native code handed BMC
  passwords. The sound runtime route is WASM components; because drivers
  already do all I/O through the host connector and exchange only plain data
  (bytes, rects, events), that loader can be added later **without changing
  the driver interface**. Not built in this project; recorded as open in
  REPORT.md.
- Vendor decoders (ASPEED, AST2100, DVC) are separate codec modules that
  drivers pick by name, as in carlo (`codec`), so a new AMI-like family reuses
  a codec without copying it.
- D-001 is amended: workspace = `bmcview-driver-api`, `bmcview-core`,
  `drivers/*`, `bmcview` (app). Decoder tests live with their codec.
- User confirmed, 2026-11-24: (translated) compiling everything in is no
  problem; what matters is that the core of the application need not change
  when a new BMC type is added. → compile-time registration
  stands; no runtime loader planned. The requirement to guard (with a test):
  `bmcview-core` and the app contain no vendor names and do not depend on any
  driver crate — only the one registry list does.

## D-012 RSA keys below 2048 bits: verify the handshake signature ourselves (2026-11-24)

- Found in Phase 1: the Supermicro X10 test BMC presents a certificate with an
  **RSA 1024** key (SHA-1 self-signature, expired in 2017). rustls (ring /
  webpki, and aws-lc-rs alike) only verifies RSA signatures for keys of 2048
  bits and up, so the handshake died with `BadSignature` after the pin
  matched. This was the open "rustls vs X10" risk from Phase 0.
- Choice: keep rustls, and when its verifier refuses a handshake signature
  *and* the certificate key is RSA of 1024..2047 bits, verify that signature
  with the pure-Rust `rsa` crate (PKCS#1 v1.5 and PSS, SHA-256/384/512).
  Larger keys and every other key type stay with rustls. Keys below 1024 bits
  are refused.
- Not chosen: skipping the handshake signature check for pinned certificates
  (a copied certificate without its private key would then pass — the pin
  would prove nothing); switching to OpenSSL/native-tls (three different TLS
  stacks to test, and macOS/Windows system stacks refuse such keys too).
- What this does and does not give: the peer provably holds the private key of
  the pinned certificate. A 1024-bit key is weak by today's standards; that is
  the BMC's property and bmcview cannot fix it. A warning is logged per
  handshake; showing it in the certificate dialog is open.
- Validity dates and the certificate's own signature are not checked (TOFU,
  D-003): the pin is the identity.

## D-013 CI from Phase 1 on (GitHub Actions), not only in Phase 6 (2026-11-24)

- User asked (2026-11-24) to use GitHub's test facilities for builds and GUI.
  The workflow `.github/workflows/ci.yml` therefore exists from Phase 1:
  build + all tests on ubuntu / macos / windows, fmt + clippy on ubuntu.
- GUI is checked two ways, both headless: (1) interaction tests through the
  accessibility tree (`egui_kittest`: click, type, read labels) — these assert
  behaviour and need no GPU; (2) the window rendered to PNG and uploaded as a
  build artefact, for a person to look at. On ubuntu a software Vulkan
  (lavapipe) is installed and a missing picture fails the build; on macOS and
  Windows rendering depends on the runner and may be skipped (logged).
- Screenshots are artefacts, not golden-image comparisons: font rasterisation
  differs per platform, and a pixel diff that is routinely "approved" is a
  false pass in the making. Behaviour is asserted by (1).
- Not covered by CI: anything that needs a BMC, and the real OS keychain
  (runners have none unlocked on Linux). Phase 6 adds release builds.

## D-014 Everything in the repository is English (2026-11-24)

- User: all docs and everything on GitHub must be English. `REPORT.md` and
  `docs/BRIEF.md` (the original Dutch brief) were translated; user quotes in
  this file are given in translation. Commit messages, code, comments and CI
  were already English.

## D-015 The app is translatable; English is the only language for now (2026-11-24)

- User: the app must support multiple languages; add only English initially.
- Every text the user sees goes through a message catalogue keyed by id
  (`crates/bmcview/locales/en.toml`, embedded in the binary); the language is
  a setting (`language`, default: follow the system, falling back to English).
  Adding a language = adding one file and one registry line.
- Drivers do not carry UI text: they report typed states and error kinds; the
  app turns those into sentences. Free-form text that comes from a BMC (an
  error message it returned) is shown as is.
- Guards: a test fails on a catalogue key that is used but missing, and on a
  key that no code uses; a second catalogue (a pseudo-locale used only in
  tests) proves that switching the language actually changes the window.
- Not chosen: gettext/Fluent. Plural and gender rules are not needed for this
  UI's handful of short labels; a flat catalogue with `{name}` placeholders is
  enough and has no build-time tooling. Can be swapped behind the same
  `tr()` call if a language needs more.

## D-016 Every BMC implementation carlo has, tested or not (2026-11-24)

- User: implement all BMC implementations carlo has, whether or not they can
  be tested against a real BMC — explicitly including Gigabyte.
- carlo's set (`bmc_flavors.FLAVORS`, `kvm_backend_for`,
  `transport_for_flavor`): `megarac-spx` (Gigabyte, ASUS), `asrock-rack`,
  `aten`, `dell-idrac8`, `dell-idrac`. bmcview gets all five: the AMI driver
  carries both AMI variants, and iDRAC8 becomes its own driver
  (`drivers/dell-idrac8`) because its console (APCP/AVSP + DVC video on a
  separate port) shares nothing with the iDRAC9/10 RFB console.
- What "untested" means is stated per variant in the final table. For a
  variant without hardware the evidence is at most: decoder equal to the
  vendor reference decoder on synthetic or carlo-recorded data, and protocol
  code exercised against a scripted fake server built from carlo's code. That
  proves agreement with carlo, not that a real BMC accepts it — and it is
  reported as such, never as "verified".
- Still excluded: carlo's write of the Gigabyte single-port setting (SPEC §4
  deviation 1). A Gigabyte BMC with single-port off is detected and reported
  to the user instead.

## D-017 Paste and power control are in scope (2026-11-24)

- User: pasting from the local clipboard into the console is an important
  feature and must be added; so must power on / off / reset / reboot etc.
  This overrides the brief's "no power management".
- Paste: the clipboard text is typed as key presses. A BMC keyboard carries
  key positions, not characters, so the result depends on the keyboard layout
  the *remote* OS has; the layout used for typing is a per-BMC setting
  (US first, more layouts are data). Characters the layout cannot type are
  reported, not silently dropped. Typing is paced and can be cancelled.
- Power: actions offered are those the BMC itself advertises (Redfish
  `ResetType` allowable values, or the vendor's own web API where Redfish is
  absent). Destructive actions (off, reset, power cycle, NMI) ask for
  confirmation, naming the BMC.
- The brief's hard limit "no power actions on the test BMCs" has NOT been
  lifted by the user. Until it is, power control is exercised only against
  fake servers and by reading what the test BMCs advertise; it is reported as
  not verified live.

## D-018 Feature set from the four-model research (2026-11-24)

- User: have ALL models research which further functions administrators and
  engineers in large environments need, let Fable analyse the answers and
  decide, then implement everything that comes out.
- Done: haiku, sonnet, opus and fable answered the same brief
  (`docs/research/features-brief.md`, answers next to it, unedited). A Fable
  analyst compared them and ruled: `docs/research/features-analysis.md`.
  Of 53 distinct features: 43 build, 5 defer, 5 reject. That file is the
  implementation list; its work packages WP0..WP10 are built in that order.
- The rulings that bind the design:
  - One login attempt per user action, never a second password, and a
    credential profile stops at its first authentication failure, fleet-wide
    (`AuthGuard`). All multi-BMC work goes through one job runner.
  - Every state-changing call is confirmed, read back, and written to a local
    audit log. A test with a fake that answers 2xx but does not change
    anything must fail the operation.
  - Bulk power exists, with rails (frozen list, typed count, one at a time,
    canary per profile, halt on first failure, no NMI). Broadcast input to
    several consoles does not exist.
  - Scan: only a range the user typed, unauthenticated probe only, rate
    limited, nothing pinned. Never run against the lab subnets.
  - Serial console over SSH only; IPMI serial-over-LAN deferred (UDP cannot
    go through the single dial function).
  - No keychain fallback file; `prompt` (memory only) and `command`
    credential sources instead.
  - No firmware flashing, no BMC/BIOS configuration, no monitoring, no
    server, no telemetry or update check. (The update check: reversed by
    D-059.)
- Verification limit, unchanged: on the test BMCs only connect, read, media
  and console input are allowed. Power, boot override, identify LED, BMC
  reset and ending sessions are proven against fakes only and reported as not
  verified live.
- The analyst's five open questions are taken at their stated defaults until
  the user says otherwise (analysis §5).

## D-019 Findings from wiring the remaining drivers (2026-11-24)

- **Native media for AMI and ATEN.** Their Redfish offers no virtual media,
  so the drivers serve the image over the vendor's own channel (AMI
  `/cd-server`, ATEN TCP 623). The Phase 3 criteria assume Redfish + HTTP;
  for these two they are restated in REPORT.md (read counters, the BMC's own
  redirection status before / during / after).
- **AMI Auto Attach is reported, not changed.** The ASUS test BMC has
  `vmedia_attach = 1`; a mounted CD is then absent at POST. The driver only
  warns. Changing it is a BMC setting and outside the hard limits.
- **ATEN websocket: no subprotocol offered.** carlo offers `binary`; the real
  X10 BMC answers without naming one, which a strict client must refuse.
  The driver follows the BMC, not carlo.
- **Variant name `asrock-rack` is kept** for "AMI stack without MegaRAC
  branding" although the ASUS RS521A lands in it: it is carlo's name and the
  spec refers to it. The UI shows the board model, not the variant id.
- **iDRAC generation decides the Dell driver.** `dell-idrac8` and
  `dell-idrac` probe mutually exclusively on the server generation, so the
  registry order between them does not matter.
- **iDRAC8 claims all capabilities although nothing was seen live.** There
  is no hardware; hiding the functions would make the driver useless to the
  first person who has one. REPORT.md marks every cell as fake-only.
- **Generic Redfish driver, registered last** (id `redfish`, no console), so
  any BMC with standard Redfish gets inventory, health, logs, power and —
  where offered — ISO mount. The shared Redfish code in the kit was widened
  for it (ETag-required PATCH, Basic-auth fallback, paging, media under the
  manager, `ForceOn` fallback); the Dell live run was repeated afterwards.
- **An empty list of allowed boot targets means "unknown", not "none".**
  The UI then offers the standard targets and lets the BMC refuse.
- **Drivers carry their own live examples** (`examples/` per driver) next to
  the app's `livecheck`; both go through the same driver interface.

## D-020 Live tests may change host state, never the BMC (2026-11-25)

The owner widened the limit: every non-destructive action on the three test
BMCs is allowed. Read as: power, boot-once, LED, mount/eject, install flow up
to the boot menu, bulk over the three, serial. Still never: firmware,
anything that writes a disk, BMC credentials or network settings. The state
is read first and restored; a host somebody is visibly using is left alone
(the ASUS had an installer open, so no power action there).

## D-021 A Carlo server as an inventory source (2026-11-25)

- https only; the server URL is configurable (the public one sits behind a
  reverse proxy), validated against the system roots, no pinning.
- The list comes from Carlo; address and BMC login are fetched **per
  connection** from a dedicated read-only endpoint
  (`GET /api/hosts/{id}/bmc-access`) and live in memory only — never in the
  keychain, config or audit log. The audit log records that a fetch happened.
- A new endpoint rather than reusing `bmc-proxy`, which opens a forward as a
  side effect.
- Core knows only a generic "remote source" (`remote.rs`); the word Carlo
  lives in its own crate and the locale file.
- The first release ships this **untested against a real server**; REPORT.md
  and README say so.

## D-022 Releases are signed with minisign (2026-11-25)

`SHA256SUMS` is signed in the release workflow; the public key is
`release/minisign.pub`. The secret key and its password are GitHub secrets;
the only other copy is on the build host under
`~/.config/bmcview-release/` (mode 600) and must be backed up by the owner.
rsign2 is used locally because it is a cargo install; it is
minisign-compatible.

## D-023 Smaller choices of the second round (2026-11-25)

- The command-line screenshot waits for a drawn picture, not for a screen
  size (it produced a false pass on the iDRAC).
- Subnet scan never tries credentials and is never run against the lab
  subnets.
- Bulk acts on the filtered list; at most a fixed number of power watches
  run at once (`MAX_WATCHES`).
- A status monitor is a driver capability (`open_monitor`); a driver without
  one is simply not polled in the background.
- The leftover-session ledger is a window feature only for now.
- Licence: MIT.

## D-024 The web-interface forward is an HTTP relay (2026-11-25)

- Was: a byte pipe (TLS not ended, the browser saw the BMC's certificate).
  A BMC that checks `Host` against its own address answers 400 to it, and
  nothing inside TLS can be changed by a pipe.
- Now: TLS ends at the forward with a certificate made for that forward (in
  memory, gone with it); the application makes the connection to the BMC
  under the usual trust policy and rewrites `Host`, `Origin`, `Referer`
  (in), `Location` and a cookie's `Domain` (out). Bodies and upgraded
  connections are not touched. For every BMC, not per driver: no vendor
  switch in core, and one behaviour to test.
- Cost, accepted: the browser warns about the forward's certificate instead
  of the BMC's, and the forward refuses a BMC whose certificate is not
  pinned (it would otherwise accept an unknown BMC on the user's behalf).
- No session is injected; the user logs in by hand. Page bodies with
  absolute links to the BMC's address are not rewritten.

## D-025 A boot override names UEFI when the host boots UEFI (2026-11-25)

- A BMC whose boot override mirrors the IPMI boot flags fills in "Legacy"
  when a target is written without a mode. bmcview writes mode "UEFI" with
  the target when the resource offers it, is not on it, and every
  `BootOrder` entry is a UEFI boot-option reference. Otherwise the mode is
  not touched; clearing an override never writes a mode.

## D-026 A flow that restarts a host asks whether the image will be there (2026-11-25)

- Live on the AMI test BMC: in the "auto attach" media mode every step of
  the install flow succeeded and the host restarted into its network boot;
  the virtual drive is absent while the host powers on.
- `Driver::boot_media_ready` (default: yes) is asked in the flow's check
  step, before the mount. Only a KNOWN obstacle fails it; a setting that
  cannot be read does not. A plain mount is not affected.
- bmcview does not change the setting; the error names it.

## D-027 The Linux release is built on Rocky Linux 8 (2026-11-25)

- One archive for Rocky/RHEL 8 and 9 and everything with C library 2.28 or
  newer, instead of one per distribution. The workflow checks the newest
  symbol the binary asks for and starts the binary, window included, in
  Rocky 8 and 9 containers.
- No RPM: the program is one file with no install-time work.

## D-028 An identify light is read again before it counts (2026-11-25)

- Live on the iDRAC10: the system resource accepts the write, shows the
  light on once and drops it within a second; the chassis resource holds.
- After a write the light is read at once and again after 3 s. A light
  that did not hold is tried in the next place that offers one; if none
  holds the action fails. A false pass is worse than a 3 s wait.
- No duration option: the standard field has none. The Dell attribute that
  carries one is not used.

## D-029 A server's list carries the BMC type; logins are lent (2026-11-25)

- The row menu of a server entry must be right without fetching a login,
  so the type comes with the list. Without it, it is learned on connect.
- Every path that needs a login (connect, refresh, bulk, mount, serial,
  install) fetches it at its start and gives it back 20 s after the last
  use, so one action is one hand-out, not one per request.

## D-030 Every connection to a server's BMC is made by that server (2026-11-25)

- The BMC network is a private VLAN only the inventory server is on. The
  earlier rule (dial the listed address directly or through a proxy named
  for the server) assumed a way in that does not exist and must not.
- All BMC traffic of a server entry goes through the server's tunnel
  endpoint as websocket streams over https: console, media, management,
  certificate read, reachability, web forward. No direct attempt, no
  fallback; a server without the endpoint is reported as too old.
- The tunnel wins over a proxy named for the server.
- Deviation from "a fixed list of ports": any port of the BMC is allowed,
  because one console port is handed out per session. The server limits
  the host (visible to the caller), logs every tunnel and caps them per
  user.
- Images on this computer are refused for BMC types that fetch the image
  themselves; no publishing through the server was added (not asked).

## D-031 A sent key is shown when the driver wrote it (2026-11-25)

- Asked: show briefly at the top of the console which key was pressed, to
  know it was passed on; on by default, can be switched off.
- The mark says "sent", not "pressed": a driver reports a key press after
  it wrote it to the BMC's connection, and only then is it shown (1.6 s, at
  most 20, top left of the picture). A key the driver left out (read-only,
  no code for it) shows nothing. No console protocol here acknowledges a
  key, so the mark does not say the host acted on it.
- Keys typed for pasted text, a secret or a macro are not shown: a stored
  secret must not appear on screen, and those have their own progress line.
- Switch "Show sent keys" in the console bar, kept in the console settings
  (`sent_keys_off`, absent = on).

## D-032 Console settings and the player are windows of their own (2026-11-26)

- Reported: console settings opened behind the console window. They were
  panels of the main window, and a console is a window of its own.
- Both are separate windows now and are brought to the front on every
  request, also when already open.

## D-033 A lost console connection takes the same session up again (2026-11-26)

- Reported: after a connection that broke, the next console was read-only
  with no way to full access. Measured: the BMC keeps the session whose
  connection broke (AMI about a minute, iDRAC minutes) and treats the next
  console as a second user. The vendors' own viewers take the same session
  up again; so do the drivers now, where the BMC has a way to.
- AMI: resume message with the session's index. iDRAC9/10: the same first
  key with the second key the BMC gave last. ATEN: nothing kept by the
  BMC, a new console has full access at once; the session just ends.
  iDRAC8: unchanged, no test BMC to measure on.
- New phase `Reconnecting`; the picture stays, with a line over it. A
  bounded window (AMI 45 s, iDRAC 30 s), then the session ends as before.
  A BMC that answers that it no longer knows the session ends it at once.
- Leaving while the connection is gone: one short try to get a connection
  back, only to say goodbye on it. Without it the BMC keeps the session
  and the next console is refused or read-only.
- Where the BMC still holds full access for a lost session (AMI, a new
  console after a crash of the program), the console says so
  (`AccessReserved`) and asks for full access again by itself when the BMC
  lets go. No bypass: nothing is forced on the BMC.

## D-034 A host without a picture shows none (2026-11-26)

- Reported: the last screen stayed after the host was switched off. The
  BMC sends no picture then, so none is shown: the picture is made black
  and a line says there is no video signal. The first picture afterwards
  is asked for whole.
- Only on the BMC's own word for it (AMI: blank-screen message or power
  status off; ATEN: its empty rectangle with a negative size), never on
  silence — an unchanged screen is silent too.
- iDRAC draws "System is powered off" itself; that is its picture and is
  shown as it is.

## D-035 A double click on an entry opens its console (2026-11-26)

- Asked. In the grid and in the list; a single click selects as before.

## D-036 A console window keeps the shape of its picture (2026-11-26)

- Asked: no bars beside or under the picture, and the shape held WHILE an
  edge is dragged, not put right afterwards.
- The window toolkit has no lock on a window's proportions that works on
  every platform. So the window's size is corrected at every size it is
  given, in the same frame: the side that was dragged stays, the other
  follows (only the height dragged → the width follows; otherwise the
  height follows the width). A size that was asked for and not given is
  asked for again every 200 ms, five times, and then once a second for a
  minute (see D-039): some window systems take no size from the program
  while an edge is held.
- What this cannot be: a lock inside the window system. While an edge is
  held the window system and the program both set the size, so the edge can
  be seen to move between the two. A real lock needs code per platform
  (size hints on X11, the sizing message on Windows, the content ratio on
  macOS); not built, because none of it can be tried here.
- Not kept in shape: a maximised or full-screen window (its size is the
  screen's), and "1:1" (the picture has its own size there). A screen too
  small for the size wanted gets the other side, once.

## D-037 A console can run without its window (2026-11-26)

- Asked: a button in the console that closes the window while the session
  goes on, with the picture on the entry in the main window.
- "Close window, keep connected" next to Disconnect. The session, its
  recording and its notices go on; nothing is typed into it meanwhile.
  The entry's card shows the live picture. Connect or a double click
  brings the window back at its old place — the same session, no new
  login. The entry's menu has "Disconnect" while a session runs, so that
  one without a window can be ended. A session that ended gets its window
  back, so that the reason is seen.
- The card shows the picture of any running console, also with its window
  open; it only uploads pictures itself when there is no window.

## D-038 A card shows name, address and a type mark (2026-11-26)

- Asked: the login line, the certificate line and the type line off the
  card; the type as a small mark left of the menu button.
- The mark is the first three letters or digits of the type's badge; the
  full name is its hover text and its name for a screen reader. The login
  and the certificate remain columns of the list layout and are in the
  entry's dialogs.

## D-039 The console bar is one row at every width (2026-11-26)

- Seen in use, on macOS, in a console window made small: the bar broke
  into five rows and took half the window, and the picture stood between
  black bars after all.
- Two causes. The bar was a row that wraps, so its height grew as the
  window got narrower. And D-036 stopped asking for the right size after
  one second (5 × 200 ms): an edge held for longer than that left the
  window in the wrong shape until it was dragged again.
- The bar is one row. Shown whole when the window has the room; else
  "Disconnect", "Send keys" and a menu "More" with the rest (close the
  window and keep connected, macros, paste, tools, fit / 1:1, the two
  switches). The state text takes what is left of the row and is cut
  short; pointing at it shows it whole. What the whole row needs is
  measured when it is shown, so it holds for another font or language.
- A console window is no smaller than 380 × 320, and new ones open at
  1120 × 900: the whole bar needs about 1090.
- A size that is not given is asked for five times at 200 ms and then once
  a second for a minute. Not for ever: a window system that never gives a
  size (a tiling one) is left alone after that.
- Not chosen: the bar drawn over the picture and hidden until the pointer
  is near. It would give the picture the whole window, and was not asked
  for.

## D-040 An ISO file is chosen in the system's file window (2026-11-27)

- Asked: choosing the ISO in a graphical window, not only typing its path.
- A button "Browse…" beside the path field, in the mount dialog and in
  the install flow. It opens the file window of the system itself (crate
  `rfd`: the portal on Linux, with `zenity` as its fallback; the native
  panel on macOS and Windows), filtered on `.iso`, opened in the folder of
  the path that is in the field. Closing it without a choice changes
  nothing. The field stays, so a path can still be typed or pasted.
- Not a file browser drawn by the program: the system's own window has
  the user's bookmarks, network drives and recent folders.
- A Linux desktop with neither a portal nor `zenity` shows no window; the
  button then does nothing and the path is typed as before.

## D-041 A window of its own paints its own background (2026-11-27)

- Seen on macOS: the console settings as a black window without margins,
  its labels unreadable.
- Cause: a window of its own is handed an empty, unpainted surface, where
  a panel in the main window brings a background and margins. The settings
  window and the recording player drew straight on it; the console window
  too (less visible there: the picture covers most of it).
- Now such a window first fills itself with the theme's panel colour and
  lays its content in the margins of a panel. Drawn inside the main window
  (the fallback where the system gives no second window) nothing changes.
- The window tests could not see this and still cannot: there every window
  is drawn inside the main one. It is checked in a real window on a
  virtual X display (`docs/evidence/real-window.sh`).

## D-042 Menus in a bar at the top; on macOS in the system's menu bar (2026-11-27)

- Asked: no menu on the left; a normal bar at the top as most programs
  have, and on a Mac in the Mac's own menu bar.
- The left panel is gone. What it held is in four menus: File (console
  settings, Quit), View (theme, wall, the two switches), Go (the
  sections), Window (open consoles and mounted images, to bring forward).
  The window title names the section shown. What is open is also listed in
  a narrow bar at the bottom, only while something is open.
- The menus are described once, as data. Outside macOS they are drawn as a
  bar at the top of the window. On macOS they are put in the menu bar of
  the system (`muda`, only built there); the window then draws no bar.
  Quit sits in the program's own menu there, with Cmd+Q, and goes through
  the same orderly shutdown as closing the window. Should the system's bar
  not be available, the bar in the window is used.
- macOS adds entries of its own to a menu called View (tab bar, full
  screen). They are left alone.
- The system flips the mark of a chosen entry by itself; the bar is
  rebuilt after every choice so that it shows what the program decided.
- Checked on macOS by starting the real program on a macOS runner and
  reading and using its menu bar through the accessibility interface
  (`scripts/macos-menu-check.sh`, workflow "macOS menu bar").

## D-043 "Connect" shows the console on its entry; a double click opens the window (2026-11-27)

- Asked: the Connect button opens the system in the small overview; only a
  double click really opens the new window.
- In the cards, "Connect" starts the console and shows its live picture on
  the card. No window appears. A double click on the card, or the menu
  entry "Open console window", shows the same session in its window; no
  second sign-in.
- Keys and mouse reach the machine only from the console window, as
  before. The card says so when the pointer rests on its picture.
- Where there is no picture to show it in, the window opens at once: the
  table layout, "Connect" in an inventory, a link or the command line, and
  "Reconnect".
- A console on its card gets its window by itself when it needs an answer
  or has something to say: someone asks to join, or the session ended
  (the idle limit included).
- A question that interrupts connecting (certificate, password) keeps the
  place that was asked for when the attempt is repeated.

## D-044 One bar above the list; the rest in the menus (2026-11-27)

- Asked: bring the two bars under the menu back to one; options may go
  into the menu instead of standing in the bar.
- The bar keeps what is used all the time: Add BMC, cards or table, the
  status filter, the type filter, "Refresh status (n)" with how the last
  refresh went, and the search field.
- In the File menu: Add BMC…, Scan a range…, Act on several…, Refresh
  status (n). In the View menu: Sort by name / by host, Worst first.
- These entries are greyed where they mean nothing (no list on screen;
  nothing listed or a refresh running, for the refresh).
- The notes at the end of the bar are cut off, not wrapped, when the
  window is narrow: the bar stays one row.

## D-045 Setting: consoles as tabs of the main window (2026-11-27)

- Asked: a setting that opens all BMCs in tabs instead of new windows.
- View (since D-048: File → Settings… → General) → "Open consoles in
  tabs", off by default, kept in the settings
  (`console_tabs`). With it on, the main window gets a row of tabs as soon
  as a console has left its card: "BMCs" (the list and everything else of
  the main window) and one tab per console, by name. No console open in a
  tab: no row.
- A tab is the console window drawn in the room of the main window: the
  same session, bar, banners and keys. Only what belongs to a window is
  left out: the window does not take the shape of the picture and no place
  is remembered. "Close window, keep connected" reads "Close tab, keep
  connected" and puts the picture back on the card.
- What brought a console window forward (double click on the card, "Open
  console window", the Window menu, a click on the wall, a request to join)
  now chooses its tab. A session that ended on its card gets a tab but
  does not take the user away from where they are. Choosing a place in the
  Go menu goes back to the "BMCs" tab.
- A console behind another tab gets no keys; a secret being typed into it
  stops, as it does when a console window loses the keyboard.
- Switching the setting with consoles open moves them at once: windows
  become tabs and tabs become windows, the sessions go on.
- Not done: tabs for the serial console, the console settings and the
  player; dragging a tab out into a window.

## D-046 Setting: trust the first certificate of a BMC without asking (2026-11-27)

- Asked: an option to accept certificates automatically, as they are
  nearly always self-signed.
- Go → Network (since D-048: File → Settings… → Network) → "Trust the
  first certificate of a BMC without asking",
  off by default, kept in the settings (`accept_first_certificate`).
- With it on, a BMC that has no pin yet gets its certificate pinned
  without the question and the request goes on. It sits in the one check
  every request to a BMC passes (`certificate()` in `ui/work.rs`), so it
  holds for a single action, an action on several, the status refresh and
  the wall alike. Each such pin is a line in the log with the BMC, the
  address and the fingerprint.
- A certificate that DIFFERS from the pinned one is asked about as ever,
  setting or not. Chosen without asking: a self-signed certificate says
  nothing on first sight, so the question adds little there; a changed one
  is the only sign of an impostor pinning can give, and accepting that too
  would leave no check at all. Whoever replaces certificates on purpose has
  the bulk re-pin.
- Not covered by the setting: the certificate of a relaying server (not a
  BMC, and it usually has a real one), SSH host keys of jump hosts and
  serial consoles, and the command line, which never accepts an unknown
  certificate. "Check certificate" still shows a first certificate with its
  fingerprint, because there the user asked to see it.

## D-047 A certificate on another port of a BMC (2026-12-01)

- Reported: opening the console of a BMC failed with "The certificate is
  not trusted" although its certificate had been accepted. Cause: pins are
  kept per address and port, a driver may dial the console on another port
  than the web interface, and that port may show a certificate of its own.
  The question was only ever asked about the web port, so the console port
  could never be trusted.
- A connection to another port of the same BMC is trusted without a
  question when it shows exactly the certificate pinned for the web port:
  the same key vouches for it. No pin is written for it.
- A different certificate there is asked about like any other, under the
  address and port it was shown on, and pinned under that address. After
  the answer the request runs again.
- "Trust the first certificate without asking" (D-046) covers such a port
  too: its first certificate is pinned unasked and logged; a changed one is
  asked about as ever.
- Considered and not done: trusting whatever another port of a BMC with a
  pinned web port shows. That would let anyone who can answer on that port
  read the console and its keystrokes.
- Open: whether a console port of this kind keeps its certificate over a
  restart of the BMC is not known. If it does not, the "certificate has
  changed" question comes back after each restart.

## D-048 What is set up once lives in the settings window (2026-12-01)

- Asked: Network, Import and export, Credential profiles and Servers are
  set up once and do not belong in the Go menu; only signing in to a server
  is daily use and may stand in the bar above the list. Then: go through
  everything and move what else is a setting.
- File → Settings… opens one window with the pages General, Console,
  Network, Credential profiles, Import and export, Servers. It opens on the
  page it showed last, the first time on General. "Settings…" in the Tools
  menu of a console opens it on Console.
- General holds what stood in the View menu and is a setting: the theme,
  the background reachability check, keeping thumbnails, consoles as tabs.
  Each is saved when it is chosen.
- The Go menu keeps what is looked at: Favourites, BMCs, Media, Audit log.
  The View menu keeps what belongs to the list on screen at that moment:
  the sort order, worst first, the wall. The bar above the list is as in
  D-044.
- Looked at and left where they are: the mounted images (Media) and the
  audit log are what is happening and what happened, not settings; cards or
  table, the filters and the search are used all the time.
- The bar above the list of BMCs shows "Sign in to <name>" (or "Sign in
  again to <name>") for every server that is not signed in, and nothing for
  one that is. Signing out, refreshing and editing a server stay on the
  Servers page.
- A dialog of a settings page (add a proxy, edit a profile, a server's
  form) is drawn in the window it was asked for in, so it cannot open
  behind the settings window.

## D-049 DHE key exchange for BMCs without elliptic curves (2026-12-03)

- Reported: a BMC answered every connection with the TLS alert
  `handshake_failure`. Measured by the user with OpenSSL and nmap: it
  refuses TLS 1.3 and every ECDHE suite, and accepts TLS 1.2 with
  `DHE_RSA` + AES-GCM (and with RSA key exchange, and TLS 1.1). Its
  ServerKeyExchange carries the 2048-bit group of RFC 3526 (group 14),
  generator 2, a fresh public value each time, no extended master secret.
- bmcview now also offers `TLS_DHE_RSA_WITH_AES_256_GCM_SHA384` and
  `TLS_DHE_RSA_WITH_AES_128_GCM_SHA256`, in TLS 1.2 only, **after** every
  stock choice: a peer that has elliptic curves still gets them.
- Only six fixed groups are accepted: RFC 3526 2048/3072/4096 and RFC 7919
  ffdhe2048/3072/4096. The server's prime and generator must be exactly
  one of them. Nothing below 2048 bits, no parameters taken from the
  server on trust, no probing. Reason: all six are safe primes, so
  checking that the peer's value lies in 2..=p-2 is a complete check
  against small-subgroup values; for an arbitrary prime it is not.
- Not added, although that BMC accepts them: RSA key exchange (no forward
  secrecy), CBC suites, TLS 1.1 and lower.
- No setting. It is on for every BMC connection, because it only ever
  comes into play when the peer has nothing better, and the certificate
  rules (pin, change, signature of the parameters) are the same.
- The arithmetic is `crypto-bigint` (already in the tree through `rsa`),
  Montgomery form, constant-time for the exponent; private exponent 384
  random bits, wiped after use. The TLS library has no DHE of its own in
  this provider; it does have the hook for it (`SupportedKxGroup` with
  `ffdhe_group`), which is what `bmcview_core::dhe` fills in.
- A handshake the peer ends with `handshake_failure`,
  `protocol_version` or `insufficient_security` is now reported as
  "cannot do that" with what bmcview offers, instead of "answered in an
  unexpected way".
- Open: the console of that BMC generation runs on a port and protocol of
  its own (see the driver's notes); whether that port has the same limits
  is not known.

## D-050 Web login per generation on the Dell driver (2026-12-03)

- Reported: on a ninth-generation BMC the console failed with "Wrong user
  name or password" while the same credentials worked in its web interface.
- Measured on that BMC (PowerEdge R740, fw 7.00.00.173): the login the
  driver sent, `Authorization: Basic` + `X-OAuth-Flow: 0` on
  `POST /sysmgmt/2015/bmc/session`, is answered with 401. The BMC's own web
  interface sends the name and the password as two headers, `user` and
  `password`, each value in double quotes; that is answered with 201 and
  the token. The Basic form was only ever verified on the tenth generation.
- The driver now sends Basic to the tenth generation, unchanged, and the
  two headers to everything older. The generation is the variant the probe
  stored; without one the unauthenticated info document is read first.
- Still exactly one login request per attempt. Trying one form and then the
  other was rejected: the first would be a failed login on every BMC of the
  other generation, and three of those block the address.
- A name or password with a line break or control character cannot be a
  header value; that is refused before anything is sent.
- `authResult` in the answer is not read: the session is judged by what
  follows (the console keys), as before.

## D-051 What the older Dell generation showed live (2026-12-03)

- A login answered with HTTP 400 and no Redfish message id is a wrong
  password (`AuthFailed`), not a protocol error. Measured on an iDRAC8,
  firmware 2.50: a wrong password on `POST /redfish/v1/Sessions` is answered
  with an HTML page "Access Error: 400 -- Bad Request". A 400 that carries
  message ids keeps its meaning.
- The console port of firmware 2.50 offers only RSA key exchange
  (no ECDHE, no DHE). rustls has none; adding one was rejected (no forward
  secrecy, and a hand-written key exchange for one old firmware). The message
  already says that the firmware is probably too old. Firmware 2.86 on the
  same hardware offers ECDHE.
  **Reversed by D-057**: the console was within reach and was not made to
  work; that is an open problem, not a design.
- The `dell-idrac8` driver is no longer "not verified live" for login,
  video and system information. Keyboard and pointer stay unverified: the
  machines that were reachable ran a disk-erase program, so nothing was typed.

## D-052 Popups, detect by default, close keeps the session, type names (2026-12-03)

Asked for by the user, four points.

- What a console has to tell or ask (it ended, another user asks for access,
  it is about to be left for idleness) is a popup over the console's window,
  not a line above the picture. Exception: a console in a tab of the main
  window keeps the panel, because a popup there would lock the list and the
  other tabs.
- A new BMC has no type: "Detect when connecting" is the default and the
  first entry of the list. Before, the first registered driver was preselected.
- Closing a console's window closes the window and keeps the session, on its
  entry in the main window. "Disconnect" leaves. Settings → General has
  "Closing a console window also disconnects" for the old behaviour. A
  console that has ended is closed for good either way.
- The entry in the list shows the driver's badge in full, not its first
  three letters ("IDR", "DEL"); a long name is cut short instead. The driver
  for the ninth and tenth generation is named "Dell iDRAC9 / iDRAC10"
  (badge "iDRAC9/10"); its id is unchanged. Which of the two a BMC is, is
  not on the entry: the variant is not stored with it.

## D-053 Signing in on the server's own page, in a browser window (2026-12-03)

The Carlo server the user works with was put behind a sign-in page of an
identity provider; the password sign-in no longer works from outside. The
user chose a window of bmcview's own over pasting a token.

- A server can be set to "sign in on the server's own page". bmcview then
  asks the server for that page (`GET /api/auth/options`), shows it in a
  browser window and, once the window is back on the server, asks the server
  there for a token (`POST /api/auth/sso`, with the browser's session). No
  user name or password of that account is typed into, seen or kept by
  bmcview. The token is held in memory, as before.
- The window is a browser already installed on the computer (Chrome, Edge,
  Chromium or Brave; `BMCVIEW_BROWSER` names another), started as an
  application window with a profile directory of its own and driven over a
  pipe. Not an embedded web view: on Linux that needs a system library the
  build and test machines do not have, so it could not have been verified.
  Consequence: without such a browser this way of signing in does not work,
  and the message says so.
- No debugging port is opened; the pipe belongs to the two processes.
- Script is run only on a page whose origin is exactly the server's, checked
  from outside and again inside the page. Pages of the identity provider are
  shown and never touched.
- The certificate of the pages in the window is judged by the browser, with
  the system's authorities. A certificate bmcview trusts only by its own pin
  is not enough there; the server's own certificate is still checked by
  bmcview first, before the window opens.
- The profile directory (cache directory, `sign-in/<server>`, mode 0700) is
  kept, so the identity provider can remember the session. "Sign out" and
  "Remove" delete it.
- One window per press of "Sign in". A closed window, a refusal or the
  limit of ten minutes ends the attempt; nothing opens again by itself.
- A server changed to this way of signing in loses its stored password.

## D-054 Shorter test runs: one program per crate, a steerable clock (2026-12-03)

The whole test run took 423 s on the development machine and 14 to 26
minutes per system in CI; a release took 38 minutes. Most of it was not
work: 100 test programs run one after another, each as long as its slowest
test, and the slowest tests were waiting for a limit of the product to pass.

- The test files of a crate are modules of one test program
  (`tests/it/main.rs`, run with `cargo test -p <crate> --test it`). Kept
  apart: tests that must be alone in their process (the window screenshots,
  the live test against a real server) and crates with one test file.
  Consequence: tests of different files now run at the same time in one
  process. What a file used to have to itself, it shares: the program log
  of the app's tests is one file for all of them, and a port "nothing
  listens on" must be one no fake server can be given
  (`testkit::vacant_port`: numbers below the range a system hands out for
  port 0, nothing bound — keeping the port bound without listening is
  refused at once on Linux only; macOS lets the attempt wait).
  A fake BMC listens on `127.0.0.1` and `::1`: `localhost` names both, and
  on Windows a client that finds nothing on the first loses over a second.
- A test that waits for a limit of the product runs on a clock that goes
  ten times as fast (`testkit::fast_clock`). The limits keep their value;
  the test measures them on the same clock. Tokio's own paused clock was
  not usable: it jumps to the next timer whenever the program is idle,
  also while an answer is on its way over a real socket, so every limit
  passes at once. Not converted: the test with a real browser (it needs
  real time) and tests that start a runtime of their own.
- The three picture decoders and what the tests unpack and hash with are
  optimised in the test profile; overflow checks and debug assertions stay
  on. Their tests were bound by the processor, not by waiting.
- The release workflow's verify job reads the dependency cache the CI
  workflow's Linux job saves, and builds with the same settings (no debug
  information). It never saves one: a cache saved by a run for a tag can be
  read by no later run, which is why that job had always built from
  nothing.

## D-055 macOS: every password in one keychain item, read once per run (2026-12-03)

Reported from a Mac after an update: the keychain question ("bmcview wants
to access key "bmcview"", with the login password) came again and again at
start, "Always Allow" seemed not to help, and "Refresh status" brought a
pile of them.

What the program did: one keychain item per entry (per BMC, profile, server,
proxy), all with the same name in the dialog. macOS decides per ITEM which
program may read it, and a program signed ad hoc (as the releases are) is a
new program to the keychain with every build. So after an update there was
one question per stored password, each looking the same as the one before,
and "Always Allow" answered it for that one item only. On top of that the
list read every password when it was first drawn, only to show "password
saved", and a check of many entries read them again; a question answered
with "Deny" came back at the next read.

- On macOS the passwords are kept in one item (`Vault`, account
  `bmcview-vault`), read the first time a password or its presence is
  needed and held in memory for the run. One item is one question per
  build; after it nothing reads the keychain again, whatever is clicked.
- A refusal is remembered for the run too. Only saving a password asks
  anew.
- The old items are moved into the vault the first time each is asked for,
  and removed from their old place once the vault is written. Each of them
  costs its own question that one time (the keychain guards them one by
  one; there is no way around that), "Allow" is enough.
- Showing "password saved" no longer reads a password on any system
  (`SecretStore::has`); on macOS the old items are looked up by their
  attributes, which the keychain does not guard.
- Linux and Windows keep one item per entry: they do not ask per program,
  and the Windows credential manager limits an item to about 2.5 kB.
- Known limit: the copy in memory is the truth during a run, so two copies
  of the program saving passwords at the same time overwrite each other's
  change.
- Not changed: the ad hoc signature. With a developer identity the question
  would not come back after an update at all; a question once per build was
  accepted by the user. (Changed later: D-058.)


## D-056 The sign-in window is the user's default browser; one driver per family (2026-12-03)

Reported from a Mac with Firefox as the default browser: the sign-in window
opened in Chrome. Asked for: find out the default browser and drive each
browser its own way. Explicitly not wanted: the server sending the session
back to a listener of bmcview (that needs a change to the server).

- Which browser: `BMCVIEW_BROWSER` when set; else the default browser of
  the computer when it is of a family bmcview can drive; else the first
  installed Chromium-family browser, then Firefox. The default is asked
  from the system: on macOS the application that opens an `https` address
  (LaunchServices), on Windows the `https` association of the user
  (registry), on Linux `xdg-settings`, or the `mimeapps.list` files when
  that tool is not there.
- Two families, each with its own driver behind one interface (list the
  pages; ask the exchange from inside a page of the server's origin;
  leave): Chromium over its debugging pipe, as before (D-053), and Firefox
  over WebDriver BiDi. The rules of D-053 hold for both: a profile of its
  own, script only on the server's exact origin, nothing retried. The check
  "is this page still on the origin" and the request are now ONE script, so
  a page that moves on in between is asked nothing.
- Firefox has no pipe: its control channel is a websocket on the loopback
  address, which D-053 ruled out for Chromium because every local user can
  reach it. Accepted for Firefox on these measured grounds (Firefox 140):
  it allows one control session; a second connection gets "session not
  created", can do nothing without a session, and cannot join without the
  session's random id. bmcview takes the session right after the start,
  before the user can have typed anything; when it cannot (somebody else
  was first) it stops the browser and the sign-in fails. The port is chosen
  by the system and read from a file in the profile directory, which is the
  user's only. What is left: a local user can see that the port is open.
- The Firefox profile is a directory inside the window's directory, so the
  two families keep their files apart; signing out removes both. Someone
  who signed in through Chrome before signs in once more in Firefox.
- Safari is not driven. It can only be automated through `safaridriver`,
  after the user switches on "Allow Remote Automation" in Safari's
  developer settings, and then in a window that is marked as automated and
  cannot keep a profile of its own. With Safari as the default browser the
  window is another installed browser, as before.
- Not driven either: a browser the desktop starts through another program
  (a Flatpak, a command line with `env`): it cannot be handed a profile
  directory. Then the next installed browser is used.

## D-057 RSA key exchange as the last resort, with our own handshake (2026-12-03)

Asked by the user: was the console of the BMC with firmware 2.50 fixed and
tested against the real device. It was not. D-051 had filed a console that
does not open as "by design" while the device was reachable. This reverses
that part of D-049 and D-051.

- Measured again on the real console port, suite by suite: it refuses ECDHE
  and DHE and accepts RSA key exchange with AES-GCM (and with CBC), TLS 1.2
  and 1.1, a 2048-bit RSA key, no extended master secret. The earlier
  remark that it offers "only AES128-SHA" was wrong. So neither CBC nor
  TLS 1.1 is needed, only the key exchange.
- The TLS library has no RSA key exchange and no way to add one. `rsa_kx`
  in the kit is a TLS 1.2 client for exactly one suite,
  `TLS_RSA_WITH_AES_256_GCM_SHA384`. Taken from the library: the record
  protection (AES-GCM), the PRF, the hash and the certificate verifier.
  Written here: the handshake messages, the transcript, the key derivation
  (with and without extended master secret), and the PKCS#1 v1.5 padding of
  the premaster secret around the `rsa` crate's raw operation.
- It is used only after the library's handshake was answered with a refusal
  alert, on a fresh connection. A peer that can do better never gets it.
  The reverse order was not chosen: a peer must not be able to steer a
  connection to the weaker exchange unless it refuses everything else, and
  the Finished messages cover the whole exchange.
- The certificate goes through the same check as any other connection: the
  pin of the entry (`Trust::verifier`, new, default none). A trust that has
  no verifier gets no fallback. A key under 2048 bits is refused.
- No session resumption, no renegotiation (a HelloRequest is ignored), no
  client certificate, no compression.
- What it costs: no forward secrecy. Whoever records the traffic and later
  gets the BMC's private key can read it, the password of the console
  session included. A warning is logged each time it is used. The
  alternative was no console at all on that firmware; a firmware update
  remains the better answer and the message for a peer that refuses this
  too still says so.
- Timing side channels: the client side of this exchange holds no
  long-term secret (the padding oracle is a server-side problem); the
  premaster and master secrets are wiped after use.

## D-058 macOS: signed with a Developer ID and notarised; the application only (2026-12-16)

Reported from a Mac, after D-055: still a stream of keychain questions, and
removing a password failed with "Invalid attempt to change the owner of this
item". Both follow from the ad hoc signature: every build is another program
to the keychain, which may then neither read without asking nor remove what
an earlier build stored.

- The release workflow signs the macOS bundle with a Developer ID
  certificate (hardened runtime, timestamp), has Apple notarise it and
  staples the answer. The keychain then knows every release as the same
  program (identifier `io.github.bmcview` and the team), and Gatekeeper
  opens it without the right-click detour.
- A tag is not built without the certificate, and a bundle Apple does not
  accept fails the run. A dry run without the secrets still signs ad hoc.
- What this does not undo: items stored by the ad hoc builds stay theirs.
  The first signed version asks for them once more.
- An old item the keychain will not let this version remove is written down
  in the vault as retired and never looked at again. Before, the failure was
  ignored when a password was moved, and a password the user removed came
  back from the old item (with a new question). Removing says once what
  stays behind and under which name, so it can be removed by hand.
- An old item whose move into the vault cannot be written is kept in memory
  for the run instead of being read (and asked for) at every use.
- The refusal was reported as "the system keychain is not available"; on
  macOS it is now reported as what it is, a refusal.
- The separate `-macos-<arch>.tar.gz` with the bare program is gone. Two
  downloads per Mac were confusing, and the program in the bundle is the
  same one and runs from a terminal as well.
- Not checked here: no Mac is at hand. The workflow proves the signature and
  the notarisation; that the questions are gone has to be seen on a Mac.

## D-059 An update check, on by default, that can be switched off (2026-12-17)

Asked by the user: a check for a new version against the published releases,
on by default, with a switch in the settings. Offered as well and not wanted:
the program replacing itself. This reverses "no update check" of D-018 and of
the README; "no telemetry" stands.

- It is the one address in the program the user did not type:
  `api.github.com`, one `GET` of `/repos/bartlamboo/bmcview/releases/latest`,
  when the window starts and once a day while it is open (an hour after a
  check that failed). Sent: the request, with the program version in the
  `User-Agent` every request of bmcview carries. No identifier, no count, no
  cookie; a test compares the headers the server received with that list.
- Made where every connection is made (`bmcview_kit::http`), so the scan of
  `no_phone_home.rs` needs no exception. Trust: the certificate authorities
  of the operating system and an empty pin store, so no pin can stand in for
  an authority. Direct: the proxies of the user are for their BMCs. No
  redirect is followed, and an answer over a megabyte is refused.
- Read from the answer: `tag_name`, and only when it is `v` plus three
  numbers. A draft or pre-release is not what that address returns, and a
  tag of another shape is never offered. The link to the release page is
  built from the three numbers; no text of the answer is shown or opened.
- Shown: one line above the list (new version, this version, a link, a
  button to send it away for this run). No dialog, no badge, and nothing at
  all when the check fails: a laptop without network is not a problem to
  report.
- Nothing is downloaded or installed. The release has to be fetched by the
  person, who can then also check its signature (RELEASE.md).
- Off: `update_check_off = true`, the checkbox "Check for a new version" on
  the General page. Written as an absence when on, like the background
  check. Off means the address is never contacted; a test counts zero
  requests, also after a day.
- The window asks nobody until the program tells it whom (`main.rs`), so no
  test of the window can reach the real address.
- `rustls-native-certs` moved from the inventory connector to the core
  (`CaBundle::system`); both use the one loader.
- Not checked here: the real address. Nothing is published yet (0.1.12 is a
  draft), so today it answers 404, which the check treats as a failure and
  keeps quiet about. The first published release is the first real answer.

## D-060 macOS: the download is a disk image (2026-12-17)

Asked by the user: the image most macOS programs come as, to drag the
application onto Applications, instead of the zip.

- `bmcview-<version>-macos-<arch>.dmg` replaces `-app.zip`. In it: the
  application and a link to `/Applications`. Made by `release/macos-dmg.sh`
  with the tools of the system; no background picture, no icon layout.
- The bundle is signed, notarised and stapled first, as before; then the
  image is signed, notarised and stapled itself. Either one is accepted on
  a Mac without a network.
- The workflow opens the image it made: the link points where it should,
  the bundle in it still verifies, and the program in it starts and reports
  the version.
- Not checked here: no Mac is at hand. How the window of the image looks in
  Finder has to be seen on a Mac.

## D-061 The program has an icon of its own (2026-12-17)

Until now the windows showed the icon of the window library, and the macOS
bundle had none. The user chose a drawing out of six: a chip with a screen
in it, which is what a management controller with a console is.

- The drawing is `crates/bmcview/assets/icon.svg`. `icon.png` (256) and
  `icon-1024.png` beside it are that file rendered by a browser; they are
  made again by hand when the drawing changes.
- Every window gets it (`app_icon`): the main window, the side windows and
  the console windows.
- macOS: the workflow makes `bmcview.icns` from the 1024 picture
  (`release/macos-icns.sh`, with `sips` and `iconutil`), puts it in the
  bundle and names it in `CFBundleIconFile`. The disk image carries the
  same file as its volume icon; for that the image is made writable first,
  marked, and then packed.
- No icon in the Windows program file: that needs a resource compiler in
  the build, and was not asked.
- Not checked here: how Finder, the Dock and the Windows task bar draw it.
  The workflow checks that the files and the mark are there, not the
  picture on a screen.

## D-062 The dot follows every connection that worked (2026-12-17)

Seen by the user: a red dot beside a console that had just connected, and
"1 ok, 6 not" from a refresh that minutes later was all green. The dot knew
only what its own check had found, kept a failure for five minutes, and
gave each step 5 s where the console gives 10 s.

- A connection that worked says the BMC answers (`Fleet::seen`): a console
  that came up, a mounted image, a diagnosis that got through the TLS
  handshake, a refresh that got its answer. The dot turns to reachable and
  the next check is five minutes later, as after a check that passed. An
  open console says so on every frame, so no check runs beside it; a
  console that is reconnecting does not.
- A check that was under way and fails after such a connection is dropped,
  and does not count as a failure.
- A connection that failed does NOT turn the dot red. Only the check does:
  a refused login or a busy console slot says nothing about reachability.
- A failed check is tried again after 30 s, then 60, 120, 240 s, and from
  then on every five minutes (`wait_after`). Not every 30 s for ever: an
  entry of a machine that is switched off or gone would be dialled ten
  times as often for no gain, and through a proxy or a Carlo server each
  attempt is a connection there too.
- Each step of the check (connect, handshake) gets 10 s, like the console.
- The program log names a failed check: host, port, through a proxy or
  not, the step, the milliseconds and the error. A check that passed but
  took 5 s or more in one step is logged as slow. Nothing else of a check
  is logged; no credential is involved in one.
- Not explained: why the refresh failed for six of seven on the user's
  network. The log line is there to show it the next time.
