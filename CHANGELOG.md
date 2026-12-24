# Changelog

## [Unreleased]

## 0.5.0 - 2026-12-24 (experimental)

### Security

- **Windows computers on the whole-device gateway went past Tor while the gateway was off** (0.4.0 and 0.4.1). About 10 seconds
  after the gateway stops answering, Windows marks its routes as dead and uses the router's normal route, which was still there.
  This happened in real use during a planned stop, and also applies while the gateway is being updated or restarted.
  `GhostGate-Device.ps1` now makes Windows remember the gateway's hardware address for good, so traffic stops instead. **If you use the
  gateway: download the script again and run it with `-On` on each computer.** `-Status` now checks this; if it still says FAIL,
  run `-Off` and then `-On`. Until then, disconnect the computer before you stop or update the gateway.

### Added

- Optional [leak watch](README.md#leak-watch-optional-opnsense): a small container asks an OPNsense router once a minute whether a
  computer on the whole-device gateway sent anything to the internet past Tor, and the dashboard shows it. Counts only, no alerts.
- The gateway's status report has the number of packets it got from its computers (all together).

## 0.4.1 - 2026-12-24 - first public release (experimental)

### Security

Found in two independent reviews before publishing. None was seen in use.
- The proxy and dashboard refuse to start when `GG_BIND_IP` is empty or `0.0.0.0`. Before, only `update.sh` checked this,
  so a plain `docker compose up` could have listened on every network of the server.
- `GhostGate-Device.ps1`: a settings file that another user of the computer put there, or one with values that aren't
  addresses, is refused. Its folder is taken over from whoever made it with all its rights replaced, and a folder that is a
  link is refused.
- `GhostGate-Device.ps1` also notices a VPN that takes over with two half routes (`/1`) instead of a default route.
- Dashboard: a request with a chunked body, two lengths, or a body on a GET can't pass as a second request. Except for sign-in
  and sign-out, a request's body is only read for somebody who is signed in.
- Launcher `-RemoveProfile` deletes exactly GhostGate's own profile folder, also when a path with `..` is given.
- The certificate key is made unreadable for others from the first moment, `.release/` is private, and `rollback.sh` reads its
  record as text instead of running it.

### Fixed

- `GhostGate-Device.ps1 -Off` checks that the routes and DNS server are really gone. If not, it says what is left, keeps the
  saved settings and ends with an error. Before, it always said the computer was back to normal.
- `-Off` no longer removes a home network route (`-LanRoutes`) that was already there before `-On`.
- `-LanRoutes` refuses addresses that don't exist and networks wider than a home range.
- Launcher `-Uninstall` keeps your earlier shortcut when it can't put it back. A wrong saved port is refused.
- The certificate warning compares whole addresses and names (`192.0.2.10` no longer counts for `192.0.2.1`).
- `-Off` switches IPv6 on before it puts back fixed IPv6 DNS servers.
- A newly downloaded launcher uses its own server address with `-Install`, not the one saved earlier.
- Address lists: a space inside an address or a second line is refused. Before, `192.0.2.2 0` was read as `192.0.2.20`.

### Docs

- README: experimental notice and what has not been tested. Two promises are exact now: when a new certificate is made, and
  what the dashboard's network does and does not stop.
- MIT license, CI (lint, unit tests, Docker builds, secret scan), guide for AI agents.

## 0.4.0 - 2026-12-23 - whole-device gateway, longer sign-in, forget when closed

### Added

- **Whole-device gateway** (optional container with its own home network address): all internet traffic of the computers
  you choose goes through Tor or nowhere. `docker-compose.gateway.example.yml`, dashboard status and a Windows script,
  `GhostGate-Device.ps1` (`-On`, `-Off`, `-Status`), downloaded from Tools. See the README for what it does not do.
- **Forget when closed**: launcher option `-Forget` adds a second shortcut whose profile is deleted when Chrome closes.

### Changed

- **You stay signed in longer**: 8 hours without activity (was 30 minutes), 12 hours in all, also after a restart of the
  dashboard. A page that only refreshes itself does not count as activity. Notice with "Stay signed in" before the end.
  Only hashes are stored (`sessions.json`), never in backups or rollback copies.
- **Fewer false "NOT ready"**: a test circuit that fails is tried once more on another path before it counts.

### Fixed

- `-Uninstall -RemoveProfile` can no longer follow a folder link inside the profile.
- `update.sh`: when the base image can't be resolved, `.env` is put back, so a later rollback can't pick the wrong version.

### Tests

- Gateway tests with traffic capture (faults, restarts, and a control that must be detected), Windows VM tests for both
  scripts. The stack tests sign in from the dashboard's internal address, because 127.0.0.1 can't be allowed since 0.3.7.

## 0.3.7 - 2026-12-23 - exit operator view, home ranges only

0.3.6 is skipped: that number belongs to a parked version that was never released.

### Changed

- **Dashboard access** takes home networks only (10.x, 172.16-31.x, 192.168.x), like the proxy. Before, ranges such as 169.254.x were
  accepted too. A file saved by an older version still opens;
  saving it again, or restoring an old backup, then asks to correct such a range first.

### Fixed

- **Show largest exit operators**: with one address of a block excluded, the whole block was shown as "Excluded" (no button)
  and left out of the largest remaining share, or the other way round. A block now counts as excluded only when all its
  exits are, and the remaining share counts exactly the exits that are left. Only this view was wrong: Tor itself always
  got the right exclusions.
- Removed a list in the code that nothing used.
- Unit tests: 79.

### Docs

- The promise about a damaged settings file is exact now: it can never open the proxy wider than private home networks (before:
  "only stricter").
- Plain-English code comments, section by section (no code changes).

## 0.3.5 - 2026-11-27 - excluded exits

Owner request: be able to keep traffic away from exit operators that carry an outsized share.
- Settings → **Excluded exits**: IPv4 blocks (/8 to /32, public only, max 50) that Tor must never use as the exit
  (`ExcludeExitNodes`). Applied as a confirmed transaction like the other exit settings (read back from Tor, undone on
  failure, watched by the drift monitor, written to tor-settings.conf and kept by the Tor start-up filter); a change
  requests new circuits. Status → Exit countries shows the exclusions and turns red if Tor's live value differs.
- **Show largest exit operators**: the top 10 /24 blocks for the saved exit choice, by consensus weight, from Tor's own
  relay list (no website is contacted), with an **Exclude** button per block, plus how many exits remain and the
  largest remaining share.
- verify.sh checks the exclusion too; settings without the new key read as "none" (older files and backups keep
  working). A rollback to 0.3.4 or older ignores the exclusion.
- Unit tests: 78.

## 0.3.4 - 2026-11-27 - maintenance: failures say why

Diagnostics only. The test and readiness rules are unchanged.
- A failed end-to-end test (Tools → Test exit) is now recorded: the Events log gets "Exit test FAILED … reason", and
  Status shows the failure with its reason until a later test succeeds. Before, a failed test left no record at all,
  so Status kept showing the last success (or "old") and the failure could not be investigated later.
- "Gateway NOT ready" events name the checks that are not OK and why (for example "Tor connectivity verified (warn:
  Last test failed (the test circuit failed), retrying …)"), instead of "see Status".
- Unit tests: 70.

## 0.3.3 - 2026-11-26 - maintenance: findings of an independent review

Fixes only (no new features). From an independent Codex source review of 0.3.2, reproduced and checked before fixing.
- Settings changes are confirmed in Tor. Before: if Tor accepted a change but asking for new circuits failed, the files
  were put back and the dashboard said "Nothing was changed" while Tor ran the new exit setting (until the monitor
  corrected it, ~15 s). Now the change is read back from Tor; a failed change is undone in Tor too and the undo is read
  back; "Nothing was changed" is only said when that is confirmed. Otherwise Status shows the settings as NOT
  confirmed and the gateway is not "ready" until Tor is read back equal to the saved settings.
- New circuits after an exit-country change are a separate step: if only that fails, the change stays (with a warning).
- The background monitor also notices a changed StrictNodes setting, and confirms its own corrections by reading back.
- Update and rollback run the same functional verification (`verify.sh`, also usable on its own): before, a rollback
  only checked container health.
- The verification works on a normal install, where the server itself is outside Dashboard access: there it checks
  that the dashboard refuses the server, and the sign-in check is done from the admin computer.
- Release manifest per verification (image IDs, pinned Debian base digest, package versions, config hashes); the base
  image is now pinned by digest at build time and recorded in an image label.
- If the disk is full while a failed change is being undone, the message says exactly which file could not be put
  back and what will happen (never "undone"); tor-settings.conf is rewritten to match the saved settings once possible.
- Tests: the fake Tor in the unit tests keeps state and can refuse, lose replies or ignore part of a change; 16 new tests
  for partial success, failed undo, full disk during undo and unconfirmed state. Unit tests: 66.

## 0.3.2 - 2026-11-25 - acceptance-test findings (stable baseline)

Accepted by the owner 2026-11-25: closes the browser-only milestone; stable production baseline (tag v0.3.2).

Small refinements from the owner's acceptance tests of 0.3.1 only (no new features).
- Taskbar: README and the Tools page explain pinning from the Start menu (right-click GhostGate Chrome -> Pin to
  taskbar), which pins the launcher itself, so Desktop, Start menu and taskbar start GhostGate Chrome the same way.
  GhostGate does not change taskbar settings itself.
- Removal: the launcher, the Tools page and the README remind you to unpin GhostGate Chrome from the taskbar.
- Launcher: when a GhostGate Chrome window without the privacy settings is open and you choose "Yes" to close it,
  the launcher now waits up to 30 s (was 15 s; it took about 14 s on the test VM). If Chrome still has not closed, the
  message says that nothing was started and what to do next.
- Chrome 158 shows a bar "unsupported command-line flag: --host-resolver-rules". Investigated on the Windows test VM
  with and without the setting (fresh profiles, DNS and firewall logging, Windows packet capture, Chrome's NetLog):
  without it Chrome 158 leaked a DNS lookup (a page's WebRTC STUN server name) to the home DNS server, with and
  without a working proxy; with it there were no local lookups. The setting stays; README and the Tools page now
  explain the bar as expected and that a future Chrome may change support for it. The bar is not suppressed.
- Tests: the two file-permission checks (0600 for the passphrase and other secret files) are now separate tests that
  are SKIPPED on Windows (no POSIX permissions) instead of failing there; on Linux they run and must pass (shown to
  fail when the mode is wrong). Unit tests: 50.

## 0.3.1 - 2026-11-25 - "Refined"

Product refinement after the 0.3.0 hardening (specialist review of every 0.3.0 screen; no new features for looks).

**Windows launcher** (`GhostGate Chrome`) - downloaded from the dashboard already set to your server, installed per
user without admin rights or a background service. It finds Chrome, always passes the tested settings, checks the
gateway (proxy handshake only), refuses to hand off to a GhostGate profile that is open without the settings, offers a
graceful close, restricts passed URLs to http(s), keeps and restores an existing shortcut (and an existing icon file
it uses), removes itself cleanly.
It prevents accidents; it is not network enforcement.

**Dashboard**
- Status leads with one sentence that says whether the gateway works; five health checks; one quiet "what GhostGate
  does - and does not do" box; technical details folded away; a short "Getting started" card until the first test.
- Tools: the launcher is the main path (download, one install command, file SHA-256); the manual shortcut is under
  "Advanced". Button and card wording made consistent.
- Recovery: each backup shows its file name and a Valid/Unusable badge; the .env option is set apart.
- Settings: the country list appears only when "Only these countries" is chosen, with a count.
- Events: the latest 100 first ("Show older events"); severity shown as a word; phones show the messages again
  (a CSS rule for the Backups table had hidden them).
- Accessibility: status marks are announced as words ("OK:", "Failed:"), stale checks turn "?", stronger error
  colour and form-field borders in the light theme, focus moves to the tabs after sign-in, dialogs fit small
  screens, header/tabs/content share one edge.
- Unsupported environments are detected: connections that arrive from Docker's own network (rootless Docker,
  Docker Desktop, Podman, a NAT) are refused with an explanation in the log, instead of weakening access control.

- Typography (owner decision): Montserrat for all functional text (body, settings, buttons, tables, help, status);
  Playfair Display for the tagline and prominent page headings, with the real italic face added. All fonts self-hosted.

**Operations and docs**
- `update.sh --check` and every update: refuse rootless Docker, Docker Desktop/non-Linux engines, Podman, and a
  `GG_BIND_IP` that is not on the server - before anything changes; after an update, verify that the dashboard
  cannot open connections to the router.
- One list of Chrome settings for the dashboard and the launcher (a test keeps them equal); adds
  `--disable-background-mode`.
- README: install for a stranger, supported environments, the launcher, the distinction between "Tor refuses private
  destinations" and container isolation, more troubleshooting. Windows privacy test with exact scope:
  `tests/windows/RESULTS.md`.
- Tests: unit 48, HTTP 50, stack 23 (all 121 re-run on the release build), Windows W1-W6 + launcher L1-L6 (scope and limits in tests/windows/RESULTS.md).
- README: the dashboard certificate documented end to end - how it is made, trusting it on Windows, using a host
  name (home-network DNS only), making a new one, using your own.
- Fonts: OFL 1.1 licence files and attribution for Montserrat and Playfair Display (`web/static/fonts/`, README
  Credits).

## 0.3.0 - 2026-11-25 - "Engineering reviewed and hardened"

Built from the H0m3Lab engineering review of 0.2.0 (findings GG-01..28) and the owner's decisions.

**Honest status**
- Status is built from one snapshot of Tor's own state every 15 s and is evaluated when read: anything older than
  60 s turns grey ("Status unknown"), never green.
- New check "Tor connectivity verified": GhostGate asks Tor to build a test circuit when Tor has not built one on its
  own recently (no website is contacted), closes it again, never runs two at once. Amber after one failure, red after
  two. (0.2.0 stayed green for minutes while Tor could not carry traffic.)
- The hard-coded "Kill switch" row and the "Protected" label are gone. Info rows say what the design does and does
  not do: "Proxy fails closed by design", "Client network enforcement not provided".
- The end-to-end test is shown with its age and labelled as GhostGate's own path, not the browser's.

**Sign-in and HTTPS**
- One admin passphrase (scrypt), set or reset only on the server: `docker exec -it ghostgate-web passphrase`.
- Sessions in memory only (30 min idle, 12 h max), `__Host-` cookie (Secure, HttpOnly, SameSite=Strict),
  sign-in limit per address and overall, sign-out, reset signs everyone out.
- HTTPS only, with GhostGate's own self-signed certificate (one leaf, never a CA, never replaced automatically) or your
  own (`GG_TLS_CERT`/`GG_TLS_KEY`).
- Dashboard access defaults to one address (`GG_MGMT_CIDRS`, now required); addresses outside it are dropped before
  TLS.

**Recovery and configuration**
- Damaged, missing or newer settings put the dashboard into recovery mode (no crash loop): the file is kept, Tor keeps
  its last configuration, you choose a backup or the `.env` values, and the result is verified.
- Settings format versioning; older files load (values an older version allowed are adjusted, with an event).
- The Tor container copies only GhostGate's own lines from the settings file and appends the fixed reject rules
  itself; malformed or foreign lines are logged and ignored.
- Scheduled backups count only when they succeed and retry every 10 minutes; at least 3 are kept.

**Network and robustness**
- The dashboard's network has no NAT: it cannot reach the internet or the LAN (verified on the target host).
- One persistent Tor control connection (the Tor log is no longer flooded); the proxy self-check no longer triggers
  "Denying socks" lines.
- HTTP: 15 s socket timeout, 20 s limit to receive a request, at most 16 connections, strict Content-Length, wrong
  input = 400, TLS handshake in worker threads.
- Memory and process limits; a stalled background task restarts the dashboard.

**Client**
- Chrome shortcut adds `--disable-features=MediaRouter` (stops direct Cast/Chromecast traffic on the LAN).

**Operations**
- `update.sh` (fresh Debian + Tor build, verify, automatic rollback, records the shipped versions) and `rollback.sh`.
- Tests: `tests/unit_test.py` (43), `tests/http_test.py` (47), `tests/stack_test.sh` (23).
- README rewritten: threat model, what green does and does not mean, DNS behaviour, troubleshooting.

**Shipped versions** (first build, 2026-11-25): Debian 13 (base-files 13.8+deb13u8), tor 0.4.9.15-0+deb13u1,
tor-geoipdb 0.4.9.15-0+deb13u1, curl 8.14.1-2+deb13u7, openssl 3.5.9-1~deb13u1, python3 3.13.5-1.

## 0.2.0 - 2026-11-24
Web dashboard (status, settings, exit-country picker, tools, backups, events).

## 0.1.1 - 2026-11-24
Optional exit countries.

## 0.1.0 - 2026-11-24
Tor SOCKS5 gateway.
