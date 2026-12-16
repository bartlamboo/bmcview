# Carlo as a remote inventory source

bmcview can sign in to a Carlo server (the burn-in controller that already
knows every BMC in a fleet) over https, list the BMCs that account may see,
and connect to them the way it connects to a local entry. Address and login
of a BMC are fetched from Carlo at connect time and held in memory for that
session only.

This document fixes the contract bmcview relies on: the calls it makes, the
answers it expects and what it does with them.

Code: `crates/bmcview-carlo` (the only crate that knows Carlo),
`crates/bmcview-core/src/remote.rs` (the vendor-neutral "remote inventory
source" traits), `crates/bmcview/src/ui/remote.rs` (the Servers page and the
connect-time hook).

## 1. Calls bmcview makes

| Purpose | Call | When |
|---|---|---|
| Sign in | `POST /api/auth/login` | once per sign-in |
| The list | `GET /api/hosts?include_hidden=false&light=true` | sign-in, Refresh |
| Reachability | `GET /api/ipmi/status` | with every list |
| One BMC's address + login | `GET /api/hosts/{id}/bmc-access` | once per connect |
| Every connection to a BMC | `GET /ws/bmc-tunnel/{id}?port=N` (websocket) | one per TCP connection |

Nothing else is called. In particular `POST /api/hosts/{id}/bmc-proxy` is
never called (section 4).

### 1.1 Sign-in

Body `{"username": str, "password": str}`, answer
`{"access_token": str, "token_type": "bearer"}`. A wrong user name or password is `401` with
`{"detail": "Invalid credentials"}`; Carlo does not tell the two apart.

The token is valid for a period the server sets (default 168 h). There is no
refresh token and no logout call; the token simply expires. bmcview treats
it as an opaque string.

Every other call sends `Authorization: Bearer <token>`. A missing, malformed
or expired token is `401 {"detail": "Not authenticated"}`.

bmcview behaviour:

- the token lives in memory only; it is never written to the config, the
  keyring, the audit log or a log line;
- a failed sign-in is not retried (one `POST` per press of "Sign in");
- a `401` on any later call puts the server in the "sign in again" state and
  drops the token. bmcview does not sign in again by itself and sends nothing
  further to that server until the user presses "Sign in".

### 1.1a Sign-in on the server's own page

A Carlo behind an authenticating reverse proxy does not take the password
sign-in from outside. Three calls, the first and the last unauthenticated
as far as Carlo's own token goes:

- `GET /api/auth/options` → `{"sso_login_url": "https://<server>/sso-login"}`.
  `404`/`405` or no such field = this server has no sign-in page.
- `GET <sso_login_url>` in a browser: the proxy sends the browser to the
  identity provider and back, and sets an `HttpOnly` session cookie.
- `POST /api/auth/sso`, no body, with that cookie →
  `{"access_token": str, ...}`, the same token as in 1.1. Without a session:
  `401 {"detail": "No sign-in identity received from the proxy."}`.
  `403`/`409` with a `detail`: signed in at the provider, refused by Carlo
  (for example no Carlo account); the detail is shown to the user.

bmcview behaviour (D-053):

- the page is shown in a window of an installed browser; bmcview sends the
  `POST` from inside that window, only on a page of the server's exact
  origin, and reads nothing else from it;
- a `sso_login_url` on another origin than the server is refused;
- the answer `401` means "not signed in yet": the window stays; any other
  answer ends it;
- no password of the account reaches bmcview; the token is treated as in
  1.1;
- not verified: the step after the provider's page on the real server
  (needs a real account). Verified live up to the provider's page, and end
  to end against a fake server and provider with a real browser.

### 1.2 The list

Returns a JSON array of host rows. The server decides which hosts the
account may see; bmcview shows what it gets. `include_hidden=false` leaves
out rows an operator has hidden.

`light=true` drops the large `hardware` blob. Fields bmcview reads:

| Field | Use |
|---|---|
| `id` | handle for the `bmc-access` call; never shown, never the key |
| `bmc_mac` | the key of the entry (`remote.<server>.<mac>`) |
| `bmc_ip` | address shown in the list (may be null) |
| `hostname` | name shown; falls back to the MAC |
| `chassis_product` | model shown |
| `bmc_flavor` | the BMC type, so the row's menu is right before a login is fetched; absent on an older server, then the type is learned on connect |

Rows without `bmc_mac` are skipped: there is nothing to key them on and
nothing to connect to. Unknown fields are ignored, so a newer Carlo with more
columns keeps working.

### 1.3 Reachability

Returns Carlo's BMC monitor table: a map
`bmc_mac -> {ip, pingable, power, status, ...}`. `status` is one of `no_lease`, `offline`,
`unknown`, `pingable`, `no_ipmi`, `on`, `off`.

bmcview maps `offline` and `no_lease` to "not reachable", a missing row or an
empty status to "unknown", everything else to "reachable". The "reachable
only" filter (default on) hides only the rows Carlo calls not reachable;
"unknown" stays visible, because hiding a BMC that Carlo simply has not
polled yet would be a false negative.

bmcview uses the table only to look up the MACs the list returned and keeps
nothing else. "Reachable" means reachable **from the Carlo controller**, not
from the machine bmcview runs on.

If this call fails for a reason other than `401`, the list is shown with
reachability "unknown" rather than not at all.

### 1.4 Address and login of one BMC

`GET /api/hosts/{host_id}/bmc-access`.

```json
{"bmc_ip": "…", "bmc_mac": "…" | null, "username": "…", "password": "…", "flavor": "…" | null}
```

- Pure read on Carlo: no listener is opened, no BMC is contacted, nothing is
  stored. Carlo logs each hand-out with the caller's user name and the BMC,
  never the secret.
- `404` when the host does not exist or is not visible to the caller (404,
  not 403, so ids do not leak).
- `400 {"detail": "No BMC IP found for this host …"}` when Carlo knows no
  address.
- `password` is the password Carlo has on record for that BMC, or its
  default when it has none; the default may be wrong. bmcview tries it once
  and reports the BMC's refusal as it is.
- `flavor` is the BMC type Carlo stored at discovery, or null.

bmcview behaviour:

- called exactly once per connect, never while listing or refreshing;
- the answer is lent to the credential resolver for that entry and taken
  back when the session ends; it is never written to the keyring, the
  config, the audit log or a log line. A login that was fetched but not yet
  used (the BMC certificate question is open) is kept for at most five
  minutes so that answering the question does not fetch a second time;
- one audit line per fetch (`credential-fetch`: local user, server name,
  Carlo account, BMC MAC; no secret, no address of the login);
- the BMC is dialled at `bmc_ip` from this answer, not at the address from
  the list;
- `flavor` picks the driver when it maps to one, otherwise the normal
  detection runs:

  | Carlo flavor | driver |
  |---|---|
  | `megarac-spx`, `asrock-rack` | `ami-megarac` |
  | `aten` | `supermicro-aten` |
  | `dell-idrac` | `dell-idrac` |
  | `unknown`, null, anything else | detection |

  The hint is only a starting point: a stored flavor can be wrong, so a
  driver whose probe
  does not recognise the BMC still falls through to detection.
- a Carlo without this endpoint answers `404` (or `405`) for a host that is
  in the list. bmcview reports "this server is too old for bmcview (no
  bmc-access endpoint)" and stops. It does **not** fall back to `bmc-proxy`.
  A `404` cannot be told apart from "the host was removed or reassigned
  since the list was fetched"; the message names that possibility.

## 2. Trust and transport

- The server address must be `https://`. An `http://` address is refused
  before any socket is opened, in the form and again in the connector; a
  config file that contains one fails validation, so no such server exists
  to sign in to.
- The certificate is checked against the system roots. A certificate no
  root vouches for — a lab Carlo with a self-signed one — goes through the normal trust-on-first-use
  question and pin store; no API request is sent before the user accepts.
- The URL is a per-server setting.
- The password of the Carlo account is stored in the OS keyring through the
  existing secrets layer, under the server's name.
- The BMC's own certificate goes through the usual first-use question and
  pin store, exactly as for a local entry.

## 3. Reaching the BMCs

The BMC network is normally a private network that only the Carlo server
itself is on. So **every**
connection bmcview makes to a BMC of a Carlo server is made by Carlo:
console, media, management, the certificate read, the reachability check and
the web-interface forward. There is no direct attempt and no fallback to one.

### 3.1 The tunnel endpoint

`GET /ws/bmc-tunnel/{host_id}?port=N`, a websocket (`wss`), `Authorization:
Bearer <token>`. Carlo
opens ONE TCP connection to that host's BMC on port N and relays it.

- The caller names a host id and a port, never an address. The host must be
  visible to the caller (same company scoping as the REST API).
- The websocket is always accepted first. Then either TEXT
  `{"connected": true}` followed by BINARY messages both ways (the byte
  stream), or a close:

  | code | meaning | shown as |
  |---|---|---|
  | 4401 | no or invalid token | signed out |
  | 4404 | no such host for this caller | not found |
  | 4400 | port missing or not 1-65535 | protocol error |
  | 4409 | the host's BMC has no address | unreachable |
  | 4429 | more than 256 tunnels open for this user | busy |
  | 4502 | the BMC did not accept within 10 s | unreachable |

- A server without the endpoint refuses the upgrade with plain HTTP 403;
  bmcview then says the server is too old ("no bmc-tunnel endpoint") and
  connects to nothing.
- Any port is allowed, not a fixed list: the Dell console port is handed
  out per session, and the Supermicro media transport uses TCP 623. What
  limits a caller is the host, not the port.
- Carlo logs every tunnel: who, BMC MAC, address, port, duration and byte
  counts both ways.

### 3.2 Through the reverse proxy

Everything bmcview sends is ordinary https: REST calls and `wss` upgrades on
port 443, nothing else, so a Carlo behind a reverse proxy works as long as
the proxy passes websocket upgrades. Measured through an Apache reverse
proxy (`ProxyPass` plus a rewrite of websocket upgrades to `ws://`):

- the `Authorization` header of the upgrade reaches Carlo;
- all six close codes arrive unchanged; an unknown websocket path is 403;
- silence does not end a tunnel: one that carried nothing was still open
  after 150 s without client pings (the server pings every 20 s by itself)
  and after 95 s with them, and bytes sent after that reached the BMC.
  bmcview pings every 20 s as well, so it does not depend on the server's
  setting.

### 3.3 In bmcview

For each server entry bmcview opens a loopback SOCKS5 endpoint
(`bmcview-core::relay`); a CONNECT to it becomes one tunnel. The existing
proxy path of every driver is pointed at that endpoint, so no driver knows
about the tunnel. A proxy named in the server's settings does not apply to
its BMCs any more: the tunnel wins.

What cannot go through a TCP tunnel, and what bmcview does instead:

- UDP (IPMI on 623/udp): not used for server entries.
- An image on this computer for a BMC type that fetches the image itself
  (Redfish `InsertMedia`: Dell, generic): the BMC cannot reach this
  computer, so the mount is refused with an explanation. "Mount from URL"
  with an address the BMC can reach works. Types that are fed over their own
  connection (Supermicro, AMI) mount a local image through the tunnel.
- A user-defined launcher gets an address it cannot reach.

## 4. Why not `bmc-proxy`

`POST /api/hosts/{id}/bmc-proxy` also returns an address and a login. bmcview
never calls it, because it is not a read: it opens a listener on the
controller for a browser and logs in to the BMC's web interface server-side,
which costs one of the few web sessions a BMC has. A native console client
has no use for either.

## 5. What Carlo does not offer

- No way to end a token early, and no token scoped to "read BMC logins".
  bmcview keeps the token in memory only for that reason.
- No version or capability call; "too old" is inferred from the `404`/`405`
  on `bmc-access`.
- The list's `bmc_ip` is the host row's column and can be null while
  `bmc-access` still resolves an address from the lease; such a row shows no
  address until it is connected to.
