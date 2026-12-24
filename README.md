<p align="center"><img src="assets/logo.svg" width="80" alt="GhostGate logo"></p>
<h1 align="center">GhostGate</h1>
<p align="center"><b>Browse privately. Leave less behind.</b><br><sub>A H0m3Lab project</sub></p>

GhostGate runs Tor on your home server and offers it to your network as a SOCKS5 proxy, with a small web dashboard.
Apps you point at it - typically a separate Chrome profile - reach the internet through Tor. Everything else keeps
its normal connection. An optional second container, the [whole-device gateway](#whole-device-gateway-optional), sends
**all** internet traffic of the computers you choose through Tor.

> **Experimental.** GhostGate runs in one home so far. Expect rough edges, and check it yourself before you rely on it.
> The [whole-device gateway](#whole-device-gateway-optional) is the newest part. See [what has not been tested](#what-has-not-been-tested).

GhostGate reduces tracking. **It is not an anonymity tool and does not make you anonymous.** Read the threat model
before relying on it.

- [Threat model](#threat-model) · [Not tested yet](#what-has-not-been-tested) · [What green means](#what-the-green-status-means---and-does-not)
- [Install](#install) · [First sign-in](#first-sign-in-and-the-certificate) · [Chrome](#chrome-windows)
- [Whole-device gateway](#whole-device-gateway-optional) · [Leak watch](#leak-watch-optional-opnsense)
- [DNS](#dns) · [Settings](#settings-and-access) · [Backups](#backups) · [Update and rollback](#update-and-rollback)
- [Troubleshooting](#troubleshooting) · [Uninstall](#uninstall) · [How it is built](#how-it-is-built)

## Threat model

**What it does.** Tor runs on your server. Apps on your network that you point at it send their traffic through
Tor. If Tor is down, those apps get no connection - **they never fall back to a direct connection**.

**What it helps with**
- Websites see a Tor exit address instead of your home address.
- Your internet provider sees that you use Tor, not which sites you visit.

**What it does not protect against**
- **Anything that does not use the proxy.** Other apps, your normal Chrome, and the GhostGate Chrome profile opened
  any other way than its shortcut connect directly and show your real address - unless that computer uses the
  whole-device gateway.
- **Browser fingerprinting.** Chrome through Tor is not Tor Browser. Sites can often recognise your browser.
- **Signing in.** If you log in to an account, that site knows who you are.
- **Plain HTTP.** Exit relays can read unencrypted traffic. Use HTTPS.
- **Linking your visits.** Circuits are not separated per website, and "new circuits" is not a new identity
  (cookies, logins and fingerprint stay).
- **Small, known exceptions** in Chrome - see [DNS](#dns).
- **Attackers on your network or server.** Whoever controls the dashboard controls Tor, including seeing its live
  connections. Whoever controls your PC or router sees your traffic before it reaches Tor.
- **Powerful observers** who can watch both ends of a connection may be able to link them.

**Who it is for:** a household that wants less casual tracking by websites and advertisers. If your safety depends on
anonymity, use Tor Browser or Tails instead.

## What has not been tested

Leak tests with traffic captures were done on virtual machines and in containers, and in one home with a cabled Windows PC.
Not tested yet, so please report what you find:
- Wi-Fi, a VPN program on the same computer, and laptops that change networks.
- The gateway's refusal to start on a real ipvlan network (tested only with a wrong hardware address).
- Long use of the whole-device gateway by several computers at once.
- The gateway with Linux, macOS or phones as clients.
- The leak watch with more than one router, or with a router other than OPNsense.

**Known issue:** after hours without use the status can say "NOT ready" because Tor's test circuit fails with error 551.
The cause is not known.

## What the green status means - and does not

**Gateway ready** means: Tor is running and bootstrapped, Tor built a circuit within the last few minutes (GhostGate
builds a test circuit itself when needed - no website is contacted), Tor's SOCKS port answers, and the live proxy
policy and exit setting match your saved settings.

It does **not** mean:
- **your browser is protected** - GhostGate cannot see how a browser was started;
- **every site will load** - some sites block Tor;
- **you are anonymous** - see the threat model;
- **other apps on your PC are covered** - only apps you point at the proxy are;
- **the end-to-end test describes your browser** - it tests GhostGate's own path; your browser uses other circuits
  (check it at check.torproject.org in that browser).

Status that cannot be verified right now turns grey ("Status unknown") - grey is never a pass. If Tor cannot build
circuits, the status turns amber after one failed test and red after two (about 1-4 minutes). One test is two tries on
different paths: a single relay that does not answer is normal for Tor.

## Install

**Supported:** Linux with Docker Engine (rootful) and Docker Compose v2, on the same home network as the devices that
will use it.

**Not supported:** Docker Desktop (Windows/macOS), rootless Docker, Podman, and anything else that puts a proxy or NAT
in front of the containers. GhostGate decides who may connect by the client's IP address. In those setups every device
appears to come from one Docker-internal address, so the access rules would block everyone - or, if widened, let in
more devices than you intend. GhostGate does not work around this. It detects it where it can: the dashboard refuses
connections that arrive from Docker's own network and says why in its log (`docker logs ghostgate-web`), and
`./update.sh` checks the Docker setup before changing anything.

```sh
git clone https://github.com/H0m3Lab/ghostgate.git && cd ghostgate          # or unpack the release archive
cp .env.example .env && cp docker-compose.example.yml docker-compose.yml
nano .env      # GG_BIND_IP       = this server's LAN address
               # GG_MGMT_CIDRS    = the computer you manage GhostGate from, e.g. 192.0.2.20/32
               # GG_ALLOWED_CIDRS = every device that will browse through it (the Windows PC too)
mkdir -p data/tor data/config data/backups
sudo chown 100:101 data/tor && sudo chmod 700 data/tor
sudo chown 1000:1000 data/config data/backups && sudo chmod 750 data/backups
docker compose up -d --build
docker exec -it ghostgate-web passphrase                   # set the admin passphrase (12+ characters)
docker logs ghostgate-web | grep fingerprint               # note the certificate fingerprint
```
A PC's address: `ipconfig` on Windows ("IPv4 Address"). Give it a fixed address (a reservation) in your router, so
the access lists stay right.

Then open `https://<GG_BIND_IP>:8097` from the computer in `GG_MGMT_CIDRS`.

Never forward the proxy or dashboard port on your router. Both listen only on `GG_BIND_IP`.

## First sign-in and the certificate

The dashboard only speaks HTTPS. Because it runs on your home network, there is no public certificate authority that
can vouch for it, so GhostGate makes its **own** certificate and you tell your PC to trust it, once.

### How the certificate is made
- On the **first start** of `ghostgate-web`, if `GG_CONFIG_DIR/tls/` has no certificate, GhostGate creates one with
  the `openssl` command inside the container: an EC P-256 key, valid for 825 days, `CA:FALSE` (it can only identify
  the dashboard; it cannot sign other certificates, so trusting it does not let anyone impersonate other websites).
- It is valid for exactly these names: `GG_BIND_IP` plus every name in `GG_WEB_HOSTNAMES` (comma-separated, e.g.
  `ghostgate.home.arpa`). The dashboard accepts requests only for those names, too.
- Files: `GG_CONFIG_DIR/tls/cert.pem` (public, safe to copy) and `key.pem` (private, stays on the server, never in
  backups or the repository).
- It is **never replaced automatically** while both files are there. (If one is missing or deleted, the next start makes a
  new pair and says so in the log and in Events.) A certificate that changes without you doing it is exactly what an attacker
  in the middle would look like, so GhostGate only ever makes a new one when you run the command below.
- Its fingerprint (SHA-256) is written to the dashboard log when it is made:
  `docker logs ghostgate-web | grep -i fingerprint` (or on the server:
  `openssl x509 -in <GG_CONFIG_DIR>/tls/cert.pem -noout -fingerprint -sha256`).

### Trusting it on Windows (current user only)
1. Copy the certificate from the server to the PC, for example:
   `scp root@<server>:<GG_CONFIG_DIR>/tls/cert.pem "$env:USERPROFILE\Downloads\ghostgate.crt"`
2. Check its fingerprint. It must match the one in the dashboard log **exactly** (PowerShell, same format):
   `$c = New-Object Security.Cryptography.X509Certificates.X509Certificate2 "$env:USERPROFILE\Downloads\ghostgate.crt"; [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData)) -replace '-',':'`
   (or `certutil -dump ghostgate.crt` → "Cert Hash(sha256)", same hex without colons; **not** `certutil -hashfile`,
   which hashes the file text and never matches).
3. Import: `Import-Certificate -FilePath "$env:USERPROFILE\Downloads\ghostgate.crt" -CertStoreLocation Cert:\CurrentUser\Root`,
   confirm the Windows security prompt (it shows the same fingerprint as "Thumbprint" in SHA-1 - that is normal),
   then close **every** Chrome window and start Chrome again.
4. Open `https://<GG_BIND_IP>:8097` (or `https://<name>:8097`). There must be no warning.

After that, **any certificate warning for the dashboard means stop** - do not click through it. Compare the
fingerprint with the server's; if it differs and you did not make a new certificate, something is in between.

### Using a host name instead of the IP address
1. Make the name resolve to `GG_BIND_IP` on your **home network only**: a local DNS entry in your router, Pi-hole,
   AdGuard Home or similar ("DNS rewrite" / "local DNS record"). Do not create a public DNS record for it. Names under
   `home.arpa` are reserved for home networks and never resolve on the internet; if you use a name under a public
   domain you own, check that no public wildcard record answers for it, or accept that the name (not the dashboard -
   the port is not forwarded) is visible from outside.
2. Add it to `.env`: `GG_WEB_HOSTNAMES=ghostgate.home.arpa`, then `docker compose up -d ghostgate-web`.
   The dashboard now warns that the certificate does not cover the new name.
3. Make a new certificate and trust it (below). The old one stops being used.

### Making a new certificate (expiry, new IP address, new host name)
The dashboard warns 30 days before expiry, and when `GG_BIND_IP` or `GG_WEB_HOSTNAMES` are no longer covered.
```sh
docker exec ghostgate-web new-certificate     # prints the new fingerprint
docker restart ghostgate-web
```
Then on the PC: remove the old one (`certmgr.msc` → Current User → Trusted Root Certification Authorities →
Certificates → "GhostGate dashboard" → Delete), and repeat **Trusting it on Windows** with the new file.

### Your own certificate
If you run your own certificate authority, put a certificate and key in the config folder and set
`GG_TLS_CERT` / `GG_TLS_KEY` (paths inside the container, e.g. `/config/my-cert.pem`). GhostGate then never makes or
changes a certificate; it only warns before expiry.

### Sign-in
- Passphrase forgotten or to change: `docker exec -it ghostgate-web passphrase` (signs out every session).
- You stay signed in for up to 12 hours, also after a restart of the dashboard. A session ends after 8 hours in which you
  did nothing (an open page that refreshes itself does not count; a notice with **Stay signed in** appears 10 minutes
  before), on sign-out, and for everyone with a new passphrase or a rollback.
- 5 wrong passphrases from one address block sign-in from it for 5 minutes.

## Chrome (Windows)

GhostGate Chrome is a **separate** Chrome profile that sends its traffic through GhostGate. It runs next to your
normal Chrome, which keeps its normal connection.

**The launcher (recommended).** Dashboard → **Tools → Start GhostGate Chrome → Download the launcher**. The download
already knows your server. In the folder where it was saved, run once:
```powershell
powershell -ExecutionPolicy Bypass -File .\GhostGate-Chrome.ps1 -Install
```
(from this repository instead: `web\static\GhostGate-Chrome.ps1 -Install -Gateway <GG_BIND_IP>`). That puts
**GhostGate Chrome** on the Desktop and in the Start menu, with the GhostGate icon. No admin rights, no background
service; an existing "GhostGate Chrome" shortcut is kept and comes back on removal. Each start:
- finds Chrome itself and always passes the tested settings below;
- checks that GhostGate answers (only a proxy handshake - no website is contacted) and explains what to do if not;
- **refuses** if that profile is already open without the settings (Chrome would otherwise hand the new window to the
  unprotected one) and offers to close it;
- opens check.torproject.org, which should say you are using Tor.

**Taskbar:** open the Start menu, right-click **GhostGate Chrome** → **Pin to taskbar** (on Windows 11 it may be under
**More** → **Pin to taskbar**). That pins the launcher itself, so the taskbar, Desktop and Start menu all start GhostGate Chrome
the same way, with the same checks. GhostGate never changes your taskbar by itself.

The launcher prevents accidental unprotected starts. **It is not network enforcement:** other apps, your normal
Chrome, and the same profile started some other way (for example a shortcut that points at chrome.exe instead of the
launcher) still connect directly. Links clicked in other apps open in your default browser, never in GhostGate Chrome.

**Forget when closed (optional).** Add `-Forget` to the install line for a second shortcut, **GhostGate Chrome (forget)**.
Each start gets a new, empty profile with the same privacy settings; when you close it, the profile (history, cookies,
sign-ins, cache) is deleted. Files you downloaded stay, and Windows keeps some traces of its own (for example recent
files). After a crash or power cut the leftover is deleted at the next start. The normal GhostGate profile is not touched.

Remove: `powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\GhostGate\GhostGate-Chrome.ps1" -Uninstall`
(add `-RemoveProfile` to also delete the profile's bookmarks, history and cookies). If you pinned GhostGate Chrome to
the taskbar, unpin it as well (right-click it → **Unpin from taskbar**) - removal does not touch the taskbar.

**Manual shortcut (advanced).** The Tools tab also shows a shortcut target that does the same without the checks:
```bat
"C:\Program Files\Google\Chrome\Application\chrome.exe" --user-data-dir="%LOCALAPPDATA%\GhostGate\Chrome" --proxy-server="socks5://SERVER_IP:9050" --host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE SERVER_IP" --force-webrtc-ip-handling-policy=disable_non_proxied_udp --disable-quic --disable-features=MediaRouter --disable-background-mode --no-first-run --no-default-browser-check
```

Every setting matters (tested with packet captures):
- `--proxy-server` sends web traffic and DNS lookups through Tor.
- `--host-resolver-rules` blocks any local DNS lookup, so nothing can resolve outside the proxy. Still needed with
  Chrome 158: without it, a web page that uses WebRTC made Chrome look up the page's STUN server name with the home
  DNS server (a DNS leak), with and without a working proxy; with it, Chrome made no local lookups at all
  (`tests/windows/RESULTS.md`, "Chrome 158 and --host-resolver-rules").
- `--force-webrtc-ip-handling-policy` - without it, WebRTC revealed the real public IP in our tests.
- `--disable-quic` - QUIC (UDP) cannot go through a SOCKS proxy.
- `--disable-features=MediaRouter` - without it, Chrome contacted Chromecast/Cast devices on the LAN directly.
- `--disable-background-mode` - Chrome does not keep running in the background after its last window closes, so a
  later start cannot be handed to an old, possibly unprotected copy.

**The yellow bar "You are using an unsupported command-line flag: --host-resolver-rules=... Stability and security
will suffer."** is expected from Chrome 158 on. Chrome shows it for this setting; the setting still works, and
GhostGate keeps it on purpose because it stops the DNS leak above. Close the bar with its X. GhostGate does not hide
the bar with tricks such as `--test-type`. A future Chrome release may change or drop support for this setting; the
end-to-end test (Tools) and the Windows tests are how a change would be noticed, and GhostGate would then document
what changed instead of silently running without it.

Storing the proxy in the profile's preferences instead was tested and does **not** cover WebRTC, QUIC and Chrome's
updater. The results of the Windows tests and their exact scope are in `tests/windows/RESULTS.md`.

## DNS

With the shortcut flags, Chrome sends website names to Tor inside the SOCKS5 request; Tor's exit resolves them. Your
router and your DNS servers never see the sites you visit (verified: a unique test name never appeared in any DNS
query or in the Windows DNS cache).

Known exceptions, all from Chrome itself:

| What | Where it goes | Why it is accepted |
|---|---|---|
| One `google.com` lookup at Chrome start (not every start) | your normal DNS server | constant name, reveals only that Chrome started; the flag that would stop it also stops Chrome's security updates |
| Chrome updates, Safe Browsing, component updates | through Tor, to Google | Google learns a Chrome is updating, not who |

The dashboard needs no DNS at all. GhostGate keeps no DNS or browsing history: Tor logs only notices with
`SafeLogging`, the dashboard keeps no access log.

## Settings and access

- **Who may open the dashboard** - keep it to the one computer you manage GhostGate from (`/32`). Other addresses
  cannot even reach the sign-in page. A warning appears if it overlaps the proxy range.
- **Who may use the proxy** - single devices (`/32`) or your home network (`/24`); private addresses only. A device
  that may use the proxy can hide its traffic behind Tor, so keep the list to devices you mean.
- **Exit countries** - *any country* gives the best privacy. Picking countries gives fewer foreign-language pages but a
  smaller, predictable set of exits, and does not stop CAPTCHAs.
- **Excluded exits** - IPv4 address blocks Tor must never use as the exit (Tor's `ExcludeExitNodes`). *Show largest
  exit operators* lists, from Tor's own relay list, which `/24` blocks carry most of the traffic for your exit choice
  (for example, with US-only exits one operator's block can carry about two-thirds), and **Exclude** adds a block to
  the list. It spreads your traffic over more operators; it does not avoid block lists or CAPTCHAs (all Tor exits are
  publicly listed). Excluding too much leaves no exit, and browsing then stops (it never falls back to an excluded
  exit). Versions before 0.3.5 ignore this setting after a rollback.

Saved settings live in `GG_CONFIG_DIR/settings.json` and are applied live to Tor. If the file is damaged, GhostGate
enters **recovery mode**: Tor keeps running with its last working configuration, the damaged file is kept, only the
`GG_MGMT_CIDRS` address can open the dashboard (sign-in still required), and you choose explicitly: restore a backup or
the `.env` values. The choice is verified before recovery mode ends.

**How a change is applied.** A settings change is checked against what Tor actually runs: GhostGate writes the files,
sends the change to Tor and reads Tor's live settings back. If any step fails, it puts both the files and Tor back and
reads Tor back again - only then does it say *nothing was changed*. If it cannot confirm what Tor runs (for example Tor
stopped answering in the middle), Status shows **Settings confirmed in Tor: NOT confirmed** and the gateway is not shown
as ready; GhostGate re-checks every 15 seconds and puts Tor back on the saved settings as soon as Tor answers. Asking
Tor for new circuits after an exit-country change is a separate step: if only that fails, the change stays and you are
told to use *New circuits* again.

## Backups

Scheduled (daily/weekly), manual, keep 3-365, checksum-verified, downloadable, restorable, importable. Backups hold
the dashboard settings only - **never** the passphrase, the certificate, Tor's state or anything about browsing. A
backup is made before every restore. A failed scheduled backup is retried every 10 minutes and shown in Events.

## Whole-device gateway (optional)

A separate container with **its own address** on your home network and its own Tor. A computer that uses it as gateway and
DNS server reaches the internet through Tor or not at all. It never forwards a packet: web connections end in Tor, names
are answered by Tor, and everything else (UDP, QUIC, ping, IPv6, other devices through the gateway) is refused. So when
Tor or the container is off, that computer has **no internet**. On Windows the script takes care of that. **Linux, macOS and phones don't
have this protection from us, and it was not tested there:** if your router is also set as a gateway, they may use it when GhostGate is
off, and then go past Tor. Remove the router's address there, so that the gateway is the only one.

**Before 0.5.0 this was not true on Windows:** about 10 seconds after the gateway stopped, Windows went back to the router. Download
the script again and run it with `-On`; `-Status` shows whether it is fixed.

**What it does not do**
- Devices on your own network, and names you keep at home with `-HomeDomain`, are reached directly, not through Tor.
- It protects a computer only while that computer uses it. Someone with administrator rights there can switch it off, and
  a second connection (Wi-Fi next to cable, phone hotspot, VPN) goes past it. The script
  refuses to switch on next to one, also when that card is on but not connected (disable it, or accept it with `-Force`).
  A connection added later is only reported by `-Status`.
- For computers that stay at home. Run `-Off` before you take a laptop to another network.
- No games, video calls, VPNs, ping, or time sync over the internet. Some sites block Tor. Everything is slower.
- Onion sites do not open in normal Windows programs: Windows and Chrome refuse those names themselves.
- All programs share Tor circuits, exits can read and change unencrypted (`http`) pages, and accounts you sign in to know
  you. It hides your address; it does not make you anonymous.

**Set up (server).** You need Linux with standard Docker and a **macvlan** network on your home LAN (on Unraid: `br0` with
Docker custom network type *macvlan*). Never ipvlan (the gateway refuses to start on it), and never the server's
own address: the server may route.
```sh
cp docker-compose.gateway.example.yml docker-compose.gateway.yml     # then fill in the GG_GW_ lines in .env
mkdir -p <GG_GW_DATA_DIR> && chown 100:101 <GG_GW_DATA_DIR> && chmod 700 <GG_GW_DATA_DIR>
docker compose -f docker-compose.gateway.yml up -d --build
```
Choose `GG_GW_IP` **outside** your router's automatic (DHCP) range, and give each computer in `GG_GW_CLIENTS` a fixed address in
the router. To see the gateway in the dashboard, uncomment the two `gggw` lines in `docker-compose.yml`. The server itself
cannot reach the gateway's address (a macvlan property) - test from another device.

**Set up (Windows).** Dashboard → **Tools → A whole Windows computer through Tor**, then in PowerShell as administrator:
```powershell
powershell -ExecutionPolicy Bypass -File .\GhostGate-Device.ps1 -On          # add -HomeDomain example.com for home names
powershell -ExecutionPolicy Bypass -File .\GhostGate-Device.ps1 -Status      # what really happens, with a real test
powershell -ExecutionPolicy Bypass -File .\GhostGate-Device.ps1 -Off         # back to your own settings; needs no network
```
It stays on after a restart. `-On` changes nothing when the address is not a GhostGate gateway, when the gateway does not
answer, or when another connection is active. Keep the file: `-Off` is the way back when the gateway is gone. On other systems
set gateway and DNS server to `GG_GW_IP` by hand, as the only gateway, and switch IPv6 off.

The computer remembers the gateway's hardware address (`GG_GW_MAC`). If you change that, run `-Off` and `-On` again on each computer.

**Update** it whenever you update the proxy, so its Tor stays current (a plain `--build` would keep the old Tor):
```sh
docker compose -f docker-compose.gateway.yml build --pull --no-cache && docker compose -f docker-compose.gateway.yml up -d
```
Computers that use it have no internet for about half a minute. `update.sh` and `rollback.sh` cover the proxy and
dashboard only. Its Tor folder needs no backup; an empty one is filled again. **Tests** (disposable server only):
`tests/gateway/run.sh` and `faults.sh`.

## Leak watch (optional, OPNsense)

Shows on the dashboard whether a computer on the [whole-device gateway](#whole-device-gateway-optional) sent anything past Tor.
Traffic to the gateway stays inside your home network, so whatever the **router** sees going from that computer to the internet
did not go through Tor. One router rule counts it, and a small container reads that counter once a minute. It blocks nothing,
changes nothing on the router, and sends no alerts.

**It can't see:**
- name lookups sent straight to a DNS server inside your home (they never pass the router);
- IPv6, a second network card, Wi-Fi with another address, or a phone hotspot;
- a connection that was already open when the router reloads its rules: the router no longer counts it for the new rule;
- addresses you add to the home alias: keep only home networks in it;
- which sites were visited. That is on purpose. For 90 days it keeps the times and packet counts of leaks, and per day from when to when
  the computer used the normal connection.

A leak while the router reloads its rules can be missed. The dashboard then shows the time that was not watched. OPNsense reloads
often (a new internet address, any saved rule), so this is normal. If you switch GhostGate off on the computer, its normal use shows as
"Normal connection used", or as a leak in the first 10 minutes. With several computers on the gateway, "in use" means any of them.

**Set it up** (OPNsense only for now; the router's reader is one class in `watch/watch.py`, others are welcome):
1. Give the computer a fixed address. Under *Firewall > Aliases*, have an alias with **all** your home networks
   (for example `HOME_NETS` with the three private IPv4 ranges).
2. Under *Firewall > Rules*, on your home network's interface, copy the rule that allows your computers to the internet. Place the
   copy **directly above** it, with source = the computer's address (one host) and destination = the alias with **invert** on.
   Leave everything else as it was, and logging off. The computer must not be in an alias that an earlier
   rule uses as its source: the watch can't look into those.
3. Find its ID: in *Firewall > Diagnostics > Statistics*, tab *rules*, it is the `label` of that rule.
4. Under *System > Access > Users*, add a user without shell, with only the privilege **Diagnostics: Firewall statistics**, and make
   an API key. That privilege reads counters and rule texts; it can't change anything.
5. On the server:
   ```bash
   mkdir -p watch-key data/watch
   cp ~/apikey.txt watch-key/router-key.txt     # the downloaded file: a key= and a secret= line
   cp ~/router-ca.pem watch-key/router-ca.pem   # the CA of the router's web page, or its own certificate
   chown -R 1000:1000 watch-key data/watch; chmod 700 watch-key data/watch; chmod 600 watch-key/*
   cp docker-compose.watch.example.yml docker-compose.watch.yml   # then fill in GG_WATCH_ in .env
   docker compose -f docker-compose.watch.yml up -d --build
   ```
   Then remove the `#` before the two `ggwatch` lines in `docker-compose.yml` and run `docker compose up -d`.
6. **Prove that it counts:** switch GhostGate off on the computer (`-Off`), open a website, and wait two minutes. The dashboard
   must show it. Switch GhostGate on again.

"Can't tell" means just that: the router did not answer, or the rule is gone, was changed or stands in the wrong place.

## Update and rollback

```sh
./update.sh      # rebuild with fresh Debian + Tor packages, recreate, verify, roll back automatically on failure
./rollback.sh    # back to the images and configuration from before the last update, then the same verification
./verify.sh      # the same verification on its own, at any time
```
Run `update.sh` monthly and whenever Tor publishes a security release. It keeps the previous images as `:prev` and
copies the configuration first.

**Verification** (`verify.sh`, identical after an update and after a rollback - container health alone is not proof):
the expected version runs; settings, passphrase and certificate are the ones from before; Tor's live proxy access
limit and exit setting equal the saved settings, with the reject-all rules last; the dashboard serves its page, refuses
the API without a sign-in and drops addresses outside *Dashboard access* before TLS; the dashboard network has no NAT
and cannot reach the LAN router; Tor refuses a connection into the LAN; the SOCKS port answers; and one real request
goes out through Tor. If a rollback does not pass, the state is `rollback-unverified` and `update.sh` refuses to run.
The server itself is normally outside *Dashboard access*, so there the check proves that the dashboard refuses it and
skips the sign-in check: after an update, open the dashboard from your admin computer once (sign-in page appears).

**What exactly is running.** Each successful verification writes `.release/manifest-<version>-<time>.txt`: image IDs,
the exact Debian base image digest (pinned at build time), the Tor/Python/OpenSSL package versions, the source hash and
hashes of the configuration files (never their contents). A git tag alone does not identify a build, because updates
fetch fresh packages; compare two manifests with `diff`.

**Upgrading from 0.3.0 or later:** `./update.sh`, then reload the dashboard.

**Upgrading from 0.2.0:**
```sh
mkdir -p .release && cp docker-compose.yml .release/compose.orig   # rollback.sh puts this back
cp docker-compose.example.yml docker-compose.yml                     # re-apply your own changes, if any
echo 'GG_MGMT_CIDRS=<your admin PC address>/32' >> .env
./update.sh
docker exec -it ghostgate-web passphrase                             # then trust the certificate (above)
```
The dashboard address changes from `http://` to `https://`.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| Browser: connection reset / closed at the dashboard address | your address is not in Dashboard access | use the computer in `GG_MGMT_CIDRS`; in recovery mode only that address works |
| Your admin PC got a new IP address | Dashboard access still lists the old one | on the server: add the new address to `settings.json` → `mgmt_cidrs` (or fix the router's address reservation), then `docker restart ghostgate-web` |
| "Too many attempts" although you typed correctly | sign-in limit (per address, and 20 failures from all addresses) | wait 5 minutes, or `docker restart ghostgate-web` (clears the limit) |
| "not allowed from this address or host name" | wrong host name in the address bar | use `https://GG_BIND_IP:8097` or add the name to `GG_WEB_HOSTNAMES` |
| Certificate warning after you trusted it | certificate replaced, or someone in between | compare the fingerprint with `docker logs ghostgate-web`; if it differs and you did not make a new one, stop |
| "Set an admin passphrase" page | no passphrase yet / `auth.json` damaged | `docker exec -it ghostgate-web passphrase` |
| Status amber/red "Tor connectivity" | Tor cannot build circuits (internet down, Tor blocked) | check the server's internet; Events shows when it started |
| Status grey "Status unknown" | the dashboard cannot read Tor | `docker ps`, `docker logs ghostgate` |
| "Recovery mode" | settings file damaged or from a newer GhostGate | download the damaged file, restore a backup or the `.env` values |
| Chrome: "No internet" / proxy errors | Tor down, or the PC is not in the proxy range | dashboard status; Settings → Who may use the proxy |
| Chrome shows your real address | the profile was not started from the shortcut | close all its windows, start it from the shortcut |
| `docker compose up` says "cannot assign requested address" | `GG_BIND_IP` is not an address of this server | set it to the server's LAN address |
| "port is already allocated" | 9050 or 8097 is used by something else | change `GG_SOCKS_PORT` or `GG_WEB_PORT` |
| Every device is refused; the dashboard log says connections "arrive from Docker's own network" | Docker Desktop, rootless Docker, Podman or a NAT in front | not supported - run GhostGate on Linux with standard Docker (see Install) |
| Launcher: "did not accept this PC as a proxy client" | the PC is not in the proxy range | Settings → Who may use the proxy |
| Launcher: "already open WITHOUT the GhostGate privacy settings" | the profile was started another way (taskbar pin, Chrome relaunch) | answer Yes to close it, then start from the GhostGate shortcut |
| A computer on the whole-device gateway has no internet | gateway or its Tor is off, or the computer's address is not in `GG_GW_CLIENTS` | dashboard → Whole-device gateway; to go back at once: `GhostGate-Device.ps1 -Off` |
| Gateway container keeps restarting | it refuses to run without its firewall or with a wrong setting | `docker logs ghostgate-gateway` names the reason |
| Tor container restarting, log says `GG_TOR_UID` | uid mismatch with the image | fix `GG_TOR_UID`/`GG_TOR_GID` and the owner of `GG_DATA_DIR` |

Helpers: `docker exec ghostgate gg status`, `gg health`, `gg newnym`, `gg exit-country`.

## Uninstall

On the server: `docker compose down` (and `docker compose -f docker-compose.gateway.yml down`), then delete the data
folders. First run `GhostGate-Device.ps1 -Off` on every computer that uses the gateway. On the PC:
`powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\GhostGate\GhostGate-Chrome.ps1" -Uninstall -RemoveProfile`
(or delete `%LOCALAPPDATA%\GhostGate` and the shortcut), unpin GhostGate Chrome from the taskbar if you pinned it,
and remove the certificate (`certmgr.msc` → Current User →
Trusted Root → "GhostGate dashboard").

## How it is built

- **`ghostgate`** - Debian + Tor, SOCKS5 on `GG_BIND_IP:9050`, `SocksPolicy` allows only your proxy range. The
  dashboard's settings file is never included as-is: the container copies only GhostGate's own lines and appends the
  fixed reject rules, so a damaged or tampered file can never open the proxy wider than private home networks.
- **`ghostgate-web`** - the dashboard, Python standard library only (plus `openssl` to make the certificate). Talks to
  Tor through a control socket on a RAM-only shared volume and to Tor's SOCKS over an internal network. Its own
  network has no NAT, so normally no answer from the internet or your LAN comes back to it (`verify.sh` checks this). That
  is not a firewall: a compromised dashboard could still send packets out.
- Both containers: non-root, read-only filesystem, all capabilities dropped, no Docker socket, memory/process limits.
- **Known limitation - the Tor container is not network-isolated.** It must reach the internet to talk to Tor
  relays, and Docker cannot allow "internet but not your home network" without firewall rules on the host, which
  GhostGate does not add. Two different things are true here, and only the first is a protection:
  - *Tor refuses private destinations for proxy clients (tested):* a device using the proxy cannot ask Tor to connect
    it to `192.168.x.x`, `10.x.x.x` or `172.16-31.x.x`, so proxy users cannot reach your LAN through GhostGate.
  - *There is no container-level isolation:* if the Tor process itself were compromised, it could open connections to
    devices on your LAN. GhostGate does not prevent that.
- **`ghostgate-gateway`** (optional) - Debian + Tor + nftables. Starts as root with five capabilities, loads its firewall
  in one step, reads it back, then starts Tor as a normal user without any capability: Tor cannot change the rules.
  Forwarding is off in its network. The health check compares the rules with what was loaded every 15 seconds. As with the
  proxy, a compromised Tor process could open connections to your LAN.
- Tests: `tests/unit_test.py` (logic), `tests/http_test.py` (sign-in and request rules against a test instance),
  `tests/stack_test.sh` (failure and recovery cases against a disposable instance).

Roadmap: isolated browser (later).

## Credits

Fonts: [Montserrat](https://github.com/JulietaUla/Montserrat) and
[Playfair Display](https://github.com/clauseggers/Playfair-Display), both under the SIL Open Font License 1.1,
bundled unmodified in `web/static/fonts/` with their licence files (see `web/static/fonts/README.md`).

## Releases and contributing

Versions follow [Semantic Versioning](https://semver.org/); see [CHANGELOG.md](CHANGELOG.md) and the GitHub releases.
Help is welcome, above all test reports from other home networks. Contributions follow the H0m3Lab
[contributing guide](https://github.com/H0m3Lab/.github/blob/main/CONTRIBUTING.md); report security issues privately
through GitHub's "Report a vulnerability". Leave real addresses and visited sites out of logs you post.

## License

[MIT](LICENSE). The bundled fonts keep their own licence (see Credits).
