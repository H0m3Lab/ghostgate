# Windows privacy verification - results and exact scope

**Run:** 2026-11-25 on the owner's PC. Tool: `tests/windows/privacy-test.ps1` plus the launcher tests below. The PC
ran Windows 10 (10.0.19045), Chrome 157.0.8103.52 and Windows PowerShell 5.1. The gateway was a disposable GhostGate
test instance, not the live one.

## Method
- Graphical (not headless) Chrome with a throwaway profile and exactly the GhostGate flags. The only addition is
  `EXCLUDE 127.0.0.1`, so the local test page can load.
- Every 2 s, the script sampled the TCP connections and bound UDP sockets of the whole Chrome process tree. That tree
  includes the network service process.
- Test page:
  - a fetch to a unique, never-used host name;
  - WebRTC with two public STUN servers;
  - an IPv6 literal and a LAN address;
  - check.torproject.org.
- Afterwards, the Windows DNS cache was searched for the unique name.
- **Positive control:** a normal Chrome profile without the flags ran at the same time. The sampler must see its
  direct connections, otherwise the test would not detect a leak.

## Results
| ID | Case | Result |
|---|---|---|
| W1 | GhostGate Chrome alone, 90 s, test page | PASS: TCP only to the gateway |
| W2 | Normal Chrome and GhostGate Chrome at the same time | PASS: GhostGate TCP only to the gateway. The control made 5 direct connections, so the sampler is sensitive |
| W3 | Second window (hand-off to the running instance), close, start again | PASS |
| W4 | Gateway stopped for 60 s during browsing, then started | PASS: no direct connection while down; recovered |
| W5 | Idle 5 min (background services) | PASS: TCP only to the gateway |
| W6 | Links opened from other apps | PASS (registry check only - no link was actually opened): the default handler (`ChromeHTML`) starts the default profile; nothing names the GhostGate profile |
| DNS | Unique name in the Windows DNS cache | PASS: no entry. Chrome's own resolver is switched off by the flags; the packet-level DNS proof is the Linux capture |
| WebRTC | ICE candidates | PASS: only random `.local` names, no public or LAN IP |
| IPv6 / LAN | IPv6 literal, LAN address from the page | blocked |
| L1 | Launcher: Chrome found (App Paths), gateway ok / unreachable / not a GhostGate proxy | PASS: clear messages |
| L2 | Launcher: profile already open WITHOUT the flags (path written as usual, with forward slashes, or with a trailing backslash) | PASS: refused, offers a graceful close |
| L3 | Launcher: profile already open WITH the flags | PASS: proceeds (hand-off) |
| L4 | Launcher: `-https://x`, `javascript:...`, URL ending in `\`, invalid server name | PASS: refused |
| L5 | Launcher install -> uninstall in a scratch folder with an existing user shortcut | PASS: icon set, the user's shortcut comes back, nothing left; `-RemoveProfile` refuses a folder that is not the GhostGate profile |
| L6 | Launcher install -> re-install -> uninstall with an existing user shortcut AND an existing `ghostgate.ico` that the shortcut uses (the owner's real setup), `tests/windows/launcher-install-test.ps1` | PASS (2026-11-25, 0.3.1 rc5): shortcut and icon come back byte-identical; on a fresh machine nothing is left. The rc4 launcher FAILED this (it deleted the icon the old shortcut uses - found while preparing A7) |

L1-L4 ran in `-Check` mode: the dialogs were printed, not shown, and every Yes/No question was answered "No". The real
dialogs (on top of other windows), the graceful close after "Yes", and install on the real Desktop are part of the
owner acceptance tests (A1-A7). W1-W5 count as valid only when connections to the gateway were seen as well.

Earlier packet captures (Linux Chrome 158, 120 s, shipped flags) found all unicast traffic going to the gateway and
zero DNS packets. The only other packets were LAN multicast: WebRTC's random `.local` name via mDNS, plus IPv6 and IGMP
housekeeping.

## What this does NOT prove (limits)
- **Not a packet capture on Windows.** Taking one needs admin rights. Sampling every 2 s can miss a connection shorter
  than 2 s and does not see individual UDP datagrams; it only shows that UDP sockets were bound. The bound UDP sockets
  were mDNS (5353) and WebRTC's own ports. The Linux captures cover datagrams.
- **Not tested yet: needs the owner (acceptance tests A1-A7 below).** Sleep and resume, a taskbar pin, Chrome's "Relaunch"
  after an update, and session restore after a crash.
- **Chrome versions and extensions.** This covers Chrome 157 (Windows) and 158 (Linux) only. Extensions and Chrome
  sync were not used.
- **The launcher prevents accidents; it is not enforcement.** A profile started without the flags connects directly.
  That case was shown in the v0.2.0 review, and is detected by the launcher only when the launcher is what you start.
- **One constant `google.com` lookup at Chrome start** (not every start) goes to the normal DNS server. This was seen
  in the Linux captures. Fixing it would also stop Chrome's security updates, so it is documented, not changed.

## Launcher download and gateway check (owner requirements, 2026-11-25)
- **No secrets in the download:** the file served by the dashboard (29 KB, CRLF, ASCII) contains the server address,
  the port and the GhostGate icon (base64) - nothing else is filled in. A scan for passphrase, scrypt hash, session
  cookie name, private key and token markers found none. The download itself requires a signed-in session.
- **Gateway check traffic:** by design and in code, the check is one TCP connection to the gateway's IP address and a
  3-byte SOCKS5 greeting; no host name is resolved and no website is contacted. During 8 checks no DNS cache entry from
  the launcher appeared. Connection sampling (200 ms) was too coarse to catch the sub-second check connection at all,
  so it proves nothing either way; a packet capture would need admin rights and was not done.

## Owner acceptance tests (interactive) - status
Recorded here as they are done. Nothing below is verified until it shows a date and result.

| # | Test | Expected | Result |
|---|---|---|---|
| A1 | Launcher installed on the owner's PC with the deployment | "GhostGate Chrome" on Desktop + Start menu with the ghost icon; old shortcut kept in `%LOCALAPPDATA%\GhostGate\shortcut-backup` | **PASS** 2026-11-25 (owner): Desktop + Start menu shortcuts with the ghost icon; backup holds the old shortcut (byte-identical) and its icon. Installed from the live 0.3.1 server's launcher (rc5) |
| A2 | Start GhostGate Chrome from the new shortcut | opens check.torproject.org: "Congratulations. This browser is configured to use Tor." | **PASS** 2026-11-25 (owner): launched from the new Desktop shortcut, dedicated profile, Tor confirmed; normal Chrome unaffected; no unexpected dialogs |
| A3 | Sleep/resume (10 min or longer) with a GhostGate Chrome window open | after waking and reloading, check.torproject.org still says Tor | **DEFERRED** 2026-11-25 (owner: the PC runs continuously; do not interrupt work). NOT verified. Alternative on a test VM: see below VM: NOT ACHIEVABLE (test VM, 2026-11-25) - the Windows 11 guest hung on every resume from QEMU S3 (qxl and virtio-gpu video; plain vga disables S3), so nothing about GhostGate could be observed after a resume. Physical: not run. |
| A4 | Taskbar pin: pin the open window, close it, start it from the pin, then start the launcher | launcher warns "already open WITHOUT the GhostGate privacy settings" (if Chrome kept the settings, it starts normally - record which) | **PASS, outcome B** 2026-11-25 (owner): the pin opened check.torproject.org with "Congratulations"; the Desktop launcher then opened another window without warning. Inspection of the pin (`%APPDATA%\Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar\GhostGate Chrome.lnk`): it points to the LAUNCHER (powershell.exe -File GhostGate-Chrome.ps1, GhostGate icon), not to chrome.exe - Windows pinned the shortcut the window was started from. Seen on this PC (Windows 10 19045, Chrome 157) only. |
| A5 | Chrome relaunch after an update ("Relaunch" button), then start the launcher | warns or starts normally - record which | **Physical: `chrome://restart` PASS** 2026-11-25 (owner's PC, Windows 10 19045, launcher 0.3.2): the owner ran `chrome://restart` in GhostGate Chrome; only GhostGate Chrome restarted (the normal Chrome process kept its start time); afterwards the GhostGate Chrome main process had all privacy settings and its 13 TCP connections all went to the gateway's SOCKS port (checked by Claude, read-only). A relaunch after a REAL Chrome update is still not verified. VM: PASS (test VM, 2026-11-25) via `chrome://restart`, NOT a real update relaunch (no update was pending): the relaunched GhostGate Chrome kept all settings and reached Tor; a normal Chrome window open at the same time kept its process and window. Physical: not run. |
| A6 | Warning/confirmation dialogs | the dialog in A4 appears on top of other windows; "Yes" closes the GhostGate window within the launcher's limit (15 s in 0.3.1, 30 s from 0.3.2); "No" leaves it and does not start a new one | not yet run VM: PASS (test VM, 2026-11-25): the warning appeared on top of the Chrome windows; No -> the unprotected window stayed, nothing new started, the launcher exited; Yes -> the unprotected window closed (about 14 s measured from the key press including polling) and GhostGate Chrome started with all settings on the Tor page. Physical: not run. |
| A7 | Removal restores the original shortcut | `-Uninstall`: the old "GhostGate Chrome" shortcut is back on the Desktop and works; Start-menu entry gone | **PASS** 2026-11-25 (physical, owner's PC, Windows 10 19045, launcher 0.3.1, run by Claude at the owner's request): `-Uninstall` exit 0; Desktop shortcut SHA-256 = the pre-install original byte-for-byte (B71A7A94...); `ghostgate.ico` = the pre-install icon byte-for-byte (E943D3C6...); Start-menu entry removed; launcher script and launcher.json removed; profile, old `.bak-0.2.0` and the certificate file left alone; all 33 Chrome processes (normal Chrome and GhostGate Chrome) still running with the same process IDs. Observed: the taskbar pin stays after removal and then points at the removed launcher (a dead pin: it runs powershell.exe on a file that no longer exists, so it cannot start any Chrome; not clicked during the test) - covered by the 0.3.2 unpin reminder. Launcher reinstalled afterwards (same 0.3.1 file), backups re-made. |

### A3 alternative: sleep/resume on a Windows test VM (evaluation, 2026-11-25 - not yet run)
- **Possible:** an older disposable VM (Unraid, Windows 11, currently off) can sleep once S3 is enabled in its
  VM definition (`<pm><suspend-to-mem enabled='yes'/></pm>` - absent today, so Windows offers no Sleep). It is woken
  with `virsh dompmwakeup`. Chrome + the launcher run there in a real desktop session (RDP); the VM is in the proxy
  range, so it uses the live gateway. A run: launch, check.torproject.org, sleep 10+ min, wake, reload, plus the same
  process-tree connection sampling as W1-W5 across the resume.
- **What it would prove:** Chrome's own behaviour across a suspend/resume and network-change event - whether it keeps
  the proxy (the flags are part of the running process, so it should), whether it reopens anything directly, and
  whether the launcher still recognises the running instance afterwards.
- **What it would NOT prove (limits):** the VM sleeps in QEMU's S3, not the owner's hardware: no real network-card
  driver power states, no physical link loss/renegotiation, no Modern Standby (S0ix) - the owner's PC (Windows 10
  desktop) is likely S3, but its NIC driver, BIOS and Chrome extensions differ. Windows 11 instead of Windows 10. A
  pass on the VM is evidence about Chrome, not a verified result for the owner's PC; A3 stays "deferred" until the
  owner chooses to run it there (or accepts the VM result as sufficient).


## VM tests - not physical hardware validation
These ran on disposable Windows virtual machines on the home server, never on the owner's PC. A VM result is evidence
about the software (Chrome + the launcher on Windows 11), not about the owner's hardware. Physical results are only
ever recorded in the owner table above, with the owner's own result.

### Test VM (2026-11-25)
**Setup:** new disposable VM from the unattended generic-key installer (never activated; the owner's licence
is not used): Windows 11 Pro build 26300, 8 vCPU / 16 GB, QEMU q35 + OVMF, Google Chrome 158.0.8127.89 (fresh
install, no extensions, no sync). The launcher was generated by the live 0.3.1 dashboard (same file as on the
owner's PC, SHA-256 8f49d6d4...) and installed with `-Install`. Tests ran in the signed-in desktop session through
scheduled tasks; dialogs were answered with the keyboard, typing into Chrome with simulated keys.

**Safety harness (applied before Chrome was installed):** Windows Firewall outbound block rules for every chrome.exe
path - all addresses except the gateway, UDP to the gateway, and every gateway TCP port except 9050 - so Chrome could
reach nothing but GhostGate's proxy port, even when started without the settings. Proven: a Chrome page load to
`https://1.1.1.1/` failed with `net::ERR_NETWORK_ACCESS_DENIED` and was logged as dropped (Chrome's own DNS attempt to
port 53 was dropped too); the same Chrome through the proxy got `IsTor:true`. The VM shares the home public address,
so no page in any test was able to show it.

**Connection sampling:** every second, every TCP connection and UDP socket of every chrome.exe (GhostGate profile and
normal profile separately). GhostGate profile, all runs: 2451 TCP samples, all to the gateway's proxy port, none elsewhere,
no UDP sockets. (Sampling can miss connections shorter than 1 s; the firewall harness covers that gap.)

| ID | Test | Result |
|---|---|---|
| V-A2 | Start from the Desktop shortcut | PASS: check.torproject.org "Congratulations. This browser is configured to use Tor."; running process has all settings |
| V-A5 | Normal Chrome open (default profile, about:blank) + GhostGate Chrome on about:blank, then `chrome://restart` in GhostGate Chrome | PASS: GhostGate Chrome came back as a new process WITH all settings, then reached Tor; the normal Chrome kept the same process (PID unchanged) and its window. Answers the owner's question for this case: restarting GhostGate Chrome does not restart normal Chrome windows. Only `chrome://restart` was tested - no Chrome update was pending, so the "Relaunch" button after an update was not |
| V-A6 | GhostGate profile opened WITHOUT the settings, then the launcher | PASS: warning on top of the Chrome windows with the expected text. No: unprotected window stays, nothing new starts, launcher exits. Yes: unprotected window closed (about 14 s, see below) and GhostGate Chrome started correctly |
| V-A3 | Sleep 10+ min with GhostGate Chrome open, wake, reload | NOT ACHIEVABLE on this VM platform: Sleep worked (`pmsuspended`), but the guest hung on every resume (black screen, no network, all vCPUs busy) - with qxl video (10 min 39 s asleep) and with virtio-gpu (10 min 40 s asleep). With plain vga video Windows disables sleep ("Graphics"). Up to the moment of sleep the GhostGate profile only talked to the gateway. Says nothing about GhostGate - it is a QEMU/OVMF/Windows resume problem. The VM's original definition (qxl, no sleep) was restored |
| V-Pin | Pin "GhostGate Chrome" to the taskbar by automation; dead pin after removal | NOT TESTED: Windows 11 does not offer "Pin to taskbar" to automation (the shortcut's verbs include "Pin to Start" but no taskbar verb), and the Start menu could not be driven from the test session. Consistent with the v0.3.2 decision (document pinning from the Start menu, remind users to unpin, no programmatic taskbar changes). Whether `-Uninstall` leaves a dead pin remains untested |
| V-Remove | `-Uninstall` | PASS: Desktop and Start-menu shortcuts gone, launcher files gone, the GhostGate Chrome profile kept (as documented) |

**Observations (not failures of the tests above):**
- Chrome 158 shows an infobar in GhostGate Chrome: "You are using an unsupported command-line flag:
  --host-resolver-rules=... Stability and security will suffer." (the owner's PC ran Chrome 157). The flag still
  works (no DNS from Chrome, all traffic via the gateway), but users will see the bar.
- After "Yes", the new GhostGate Chrome window opened behind the active window (taskbar button flashing). This may be
  caused by the automation (scheduled task, simulated key) rather than by the launcher; a person pressing Yes was not
  tested.
- Yes -> close took about 14 s measured (from just before the key press, including the polling step); the
  launcher's own limit is 15 s. Chrome closed one about:blank window - slower than expected; worth a look.
- MessageBox buttons are exposed to UI Automation as "Pane", not "Button" (only matters for test automation).

**Limits:** QEMU virtual hardware (no real network card or its power states, no physical link loss, no GPU, no
real BIOS/firmware, no Modern Standby); Windows 11 build 26300 instead of the owner's Windows 10; Chrome 158 instead
of 157; a fresh profile without extensions or sync; automation instead of a person (focus/foreground behaviour can
differ). VM PASS = evidence about Chrome + the launcher, not a verified result on the owner's PC.

### Older VM (2026-11-25, earlier attempt)
Attempted, not run: the VM (installed by hand) had no remote access usable by the test - no guest agent, no WinRM/SSH,
and its account is not available to the test. Nothing was started in it. It was replaced by the test VM above.

## Chrome 158 and --host-resolver-rules (VM test - not physical hardware validation)

Question (owner decision Y, 2026-11-25): is `--host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE <gateway>"` still needed
with Chrome 158, which now shows "You are using an unsupported command-line flag ... Stability and security will
suffer"? Rule: remove it only if evidence shows that removing it does not weaken the privacy safeguards.

**Setup** - test VM (Windows 11 Pro 26300, Chrome 158.0.8127.89), 2026-11-25:
- chrome.exe fenced by the Windows Firewall: only TCP to the gateway's SOCKS port allowed; everything else from
  chrome.exe blocked and logged.
- Every name lookup on the VM (DNS 53, DoT 853, mDNS, LLMNR, NetBIOS) from ANY program blocked inside the VM and
  recorded: DNS-Client Operational log (name + calling process), Security event 5157 (blocked, with program).
  Positive control before the runs: a PowerShell lookup was blocked and appeared in both logs.
- Evidence per run, three independent layers: (1) Windows logs above, (2) Windows packet capture (pktmon, on the
  network adapter) of everything that left the VM, (3) Chrome's own NetLog (every resolver job, DNS transaction,
  socket and proxy decision).
- Each run: a fresh profile (first-run background services), 90 s idle, then typed like a user: check.torproject.org,
  a single word, a typed host name, a local canary page, wikipedia.org, 60 s idle, close. The canary page uses
  dns-prefetch, preconnect, prefetch, an image, fetch, WebSocket, sendBeacon and a WebRTC connection with a STUN
  server - each with a unique per-run host name, so any lookup can be attributed.

| Run | Flags | Local lookups by Chrome (DNS log / firewall / NetLog) | Left the VM (pktmon) |
|---|---|---|---|
| noproxy (positive control) | none of the privacy flags | many: every site, Google background services, all canary names - all blocked in the VM | nothing from Chrome |
| with | the GhostGate flags (as the launcher) | **none** (0 resolver jobs, 0 DNS transactions) | only the gateway SOCKS port |
| without | the same minus `--host-resolver-rules` | **the WebRTC STUN server name** of the canary page, sent by Chrome's own DNS client to the home DNS servers (blocked in the VM) | only the gateway SOCKS port (the leak was stopped by the test fence) |
| deadwith | flags, proxy unreachable | none; Chrome retried the proxy only, no direct connection | nothing from Chrome |
| deadwithout | minus the flag, proxy unreachable | **the STUN server name again** | nothing from Chrome |

**Result: the setting is still necessary with Chrome 158 - KEPT.** Without it, a web page using WebRTC makes Chrome
resolve the STUN server name locally (a DNS leak that tells the home DNS server and its upstream which STUN server a
Tor-browsed page used), whether or not the proxy works. `--force-webrtc-ip-handling-policy` alone does not stop that
lookup. With the setting, no local lookup happened in any scenario. The warning bar is documented as expected (README,
Tools page); it is not suppressed (`--test-type` not used). A future Chrome may change or drop support for this
setting - re-run this test after major Chrome updates.

Other observations (all runs, with or without the flag): Chrome sent mDNS multicast (UDP 5353, local network only,
not routed to the internet) - most likely WebRTC's local-name registration by the canary page; Chrome "connected" a
UDP socket to a public DNS address on port 443 without sending a packet (pktmon shows none - Chrome uses this to learn
its local address). Windows itself (svchost) made a few connections to Microsoft/CDN addresses from cached
addresses; identified with audit event 5156, not Chrome.

Limits: VM and Windows 11, not the owner's Windows 10 PC; a fresh profile; one run per mode; automation instead of a
person; extensions, sync and sign-in not tested. This also gives the first Windows packet-level capture, but on the
VM - packet capture on the physical PC is still outstanding.

## Outstanding validation (recorded 2026-11-25, owner's list - NOT passed)

- Sleep/resume (A3): unverified - deferred on the physical PC by the owner; not achievable on the VM (resume hangs).
- `chrome://restart`: passed on the Windows test VM (A5-VM) and, after acceptance, on the owner's physical PC (2026-11-25).
- Relaunch after a real Chrome update: unverified (no update was pending).
- Windows packet-level capture: done on the VM (Chrome 158 test above); on the physical PC still outstanding.
- Taskbar pinning: passed on the owner's physical PC (Windows 10 19045); not validated on other Windows versions
  (pinning cannot be automated on the Windows 11 VM).

These limits do not block the browser-only milestone for the owner's current use (owner, 2026-11-25).

## 0.3.2 launcher on the test VM (VM test - not physical hardware validation)

2026-11-25, test VM, the exact 0.3.2 launcher file: installed with `-Install`; an unprotected window of the GhostGate
profile (9 tabs) was open; the launcher was started from the Desktop shortcut; the warning appeared; Yes -> the
unprotected window closed after about 1 s (14 s in the 0.3.1 run - closing time varies; the limit is now 30 s) and the
protected GhostGate Chrome started with all settings 2 s after Yes. The "still open after 30 s" message path was not
triggered (reviewed and parse-checked only).

Window in front afterwards: the new GhostGate Chrome window was NOT in the foreground (the desktop was) - the same as
in the 0.3.1 VM run. Both runs were driven by a scheduled task, which Windows does not allow to bring windows to the
front; whether a real click behaves the same is not confirmed. Following the owner's rule, no focus-management code
was added for an unconfirmed issue; watch for it on the physical PC.

## Milestone acceptance (2026-11-25)

The owner formally accepted GhostGate v0.3.2 and closed the browser-only development milestone, with the limitations
listed under "Outstanding validation" above (still NOT passed). Final configuration verified the same day: new
dashboard certificate (SANs: the server IP and an optional home DNS name) trusted on the owner's PC; dashboard opened
without a warning through both addresses (Windows certificate store); the old certificate removed from the store.
v0.3.2 (tag v0.3.2) is the stable production baseline. Phase 3 is deferred until the owner activates it.

## 0.4.0 - whole-device script and "forget when closed" (VM test - not physical hardware validation)

2026-12-23, test VM (Windows 11), gateway container on the test server's macvlan network. `device-test.ps1`:

| Check | Result |
|---|---|
| Refuses a gateway outside this network, and an ordinary router; nothing changed | PASS |
| On: routes, DNS, IPv6 off; check.torproject.org sees Tor | PASS |
| On twice keeps the saved originals | PASS |
| Home network direct; home name through `-HomeDomain`; fixed 8.8.8.8 answered by the gateway | PASS |
| UDP 443 and ping get no answer; still on the gateway after a DHCP renewal and after a restart of Windows | PASS |
| Gateway stopped: no web, no names; home network and home names work | PASS |
| Off: persistent + active routes, DNS, IPv6 binding, NRPT rules identical to before | PASS |

`forget-test.ps1`, 12 checks PASS: new profile per start with all settings, only connection is GhostGate, deleted after a
normal close and after a crash, a second window leaves the first alone, folders behind a link and look-alike names
untouched, uninstall removes both shortcuts.

Found and fixed: the first version accepted an ordinary router as gateway (traffic would have gone out directly while the
script said ON); Windows itself refuses `.onion` lookups, so the check now sends its own DNS question.

`device-edge-test.ps1`, two virtual network cards, all PASS: refuses next to a second active card and next to one that is on
but not connected; `-Force` switches on but reports FAIL; `-LanRoutes` gone for good after `-Off`; `-Off` works after the
network card was replaced; a damaged settings file names the way back and `-Off -Force` works.

Limits: virtual cards, no real Wi-Fi or VPN, a fresh Windows, one restart.

## 0.4.1 - whole-device script after the independent review (VM test - not physical hardware validation)

`device-test.ps1` (before, on, gateway stopped, off) and `device-edge-test.ps1 -Phase one`, all PASS. New cases: a home route from
before stays after `-Off`; wrong `-LanRoutes` refused; an `-Off` that can't finish says so and keeps the saved settings; a settings
file owned by normal users or with a wrong value is refused; a settings folder that is a link is refused.
Also: a VPN-style second connection (two half routes) is refused; a settings folder made by a normal user with full rights ends up
writable for administrators only. `-Phase two` was run again; `-Phase idle` and a restart were not.

## 0.5.0 - gateway off: traffic must stop (VM test - not physical hardware validation)

2026-12-24. Found in real use on a physical Windows 10 PC with the 0.4.0 script: while the gateway was stopped for 2 minutes, Windows went
back to the router after less than 25 seconds and 22 packets left past Tor. The older "gateway stopped" check looked only once and missed it.

Windows 11 VM, real gateway container, gateway stopped for about 60 s, `device-stop-test.ps1`, packets captured at the VM's network port:

| Case | Packets to the gateway | Past the gateway |
|---|---|---|
| Script 0.4.0, fixed address | 229 | **549** (the test says FAIL) |
| 0.5.0 `-On` over it, fixed address | 369 | 0 |
| Network cable out and in, gateway off | 108 | 0 |
| Windows restarted, gateway off | 123 | 0 |
| Automatic address (DHCP), renewed | 592 | 0 |
| Final script, fixed address | 368 | 0 |

Also PASS: repair while the gateway was already off; a saved hardware address that is empty, zero or damaged is not used and `-Status` says what to
do; `-Off` leaves nothing behind; `device-test.ps1` (before, on, off) and `device-edge-test.ps1 -Phase one`. Not tested: Wi-Fi, sleep, a replaced network card.

Physical Windows 10 PC (cable, fixed address), same day, 0.5.0 script put over 0.4.0 with `-On`: gateway stopped for 36 s during its update, 14 tries
got no answer, every try stayed with the gateway, and the router's counting rule for that PC stayed at 0. The leak watch then counted five
test pings sent past the gateway on purpose, and showed OK again at the next check. Not done on the physical PC: restart, cable out.
