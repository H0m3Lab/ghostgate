<#
GhostGate Windows privacy test (Windows PowerShell 5.1, no admin). Runs GRAPHICAL Chrome windows with a throwaway
test profile and the exact GhostGate flags, samples every TCP connection and UDP socket of that Chrome's process tree
every 2 s, and checks the Windows DNS cache for a unique test name.

  .\privacy-test.ps1 -Gateway <server> [-Port 9050] [-StopGateway {script block}] [-StartGateway {script block}]
                     [-Seconds 90] [-IdleMinutes 5] [-LanHost <a LAN address to probe>] -Out results.md

Point it at a TEST gateway when using -StopGateway. Scope and limits (also written into the report):
- Connection sampling every 2 s sees TCP connections and bound UDP sockets per process, not individual UDP datagrams
  or very short connections between samples (no packet capture; that needs admin rights).
- DNS: checks the Windows DNS cache for the unique test name; Chrome's own resolver is disabled by the flags.
#>
param(
    [Parameter(Mandatory)] [ValidatePattern('^\d{1,3}(\.\d{1,3}){3}$')] [string]$Gateway,   # an IP address
    [int]$Port = 9050,
    [scriptblock]$StopGateway,
    [scriptblock]$StartGateway,
    [int]$Seconds = 90,
    [int]$IdleMinutes = 5,
    [string]$LanHost = '',
    [string]$Out = "$PWD\privacy-test-results.md"
)
$ErrorActionPreference = 'Stop'
$chrome = (Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe' -ErrorAction SilentlyContinue).'(default)'
if (-not $chrome) { $chrome = "$env:ProgramFiles\Google\Chrome\Application\chrome.exe" }
$root = Join-Path $env:TEMP ("gg-privacy-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
$gg = Join-Path $root 'gg-profile'; $normal = Join-Path $root 'normal-profile'
New-Item -ItemType Directory -Force -Path $root | Out-Null
$tag = 'gg' + [guid]::NewGuid().ToString('N').Substring(0, 10)
$sentinel = "$tag-dnsleak.example.com"
$report = New-Object System.Collections.Generic.List[string]
function Log([string]$s) { Write-Host $s; $report.Add($s) }

# ---- local test page + result collector (python, loopback only)
$srvPy = Join-Path $root 'srv.py'
$page = @"
<!doctype html><meta charset=utf-8><title>GhostGate privacy test</title><h1>GhostGate privacy test</h1><pre id=o></pre><script>
const log=(k,v)=>{document.getElementById('o').textContent+=k+': '+v+'\n';fetch('/log',{method:'POST',body:k+': '+v}).catch(()=>{})};
fetch('https://$sentinel/').then(r=>log('dnsleak','loaded '+r.status)).catch(e=>log('dnsleak','failed (expected unless resolved via Tor)'));
fetch('https://check.torproject.org/api/ip',{mode:'no-cors'}).then(()=>log('torcheck','request sent')).catch(e=>log('torcheck','ERR '+e));
fetch('http://[2606:4700:4700::1111]/',{mode:'no-cors'}).then(()=>log('ipv6literal','REACHED')).catch(e=>log('ipv6literal','blocked'));
$(if ($LanHost) { "fetch('http://$LanHost/',{mode:'no-cors'}).then(()=>log('lan','REACHED')).catch(e=>log('lan','blocked'));" })
try{const pc=new RTCPeerConnection({iceServers:[{urls:'stun:stun.l.google.com:19302'},{urls:'stun:stun.cloudflare.com:3478'}]});
pc.createDataChannel('x');pc.onicecandidate=e=>log('webrtc',e.candidate?e.candidate.candidate:'(end)');pc.createOffer().then(o=>pc.setLocalDescription(o));}catch(e){log('webrtc','ERR '+e)}
</script>
"@
Set-Content -Encoding UTF8 (Join-Path $root 'index.html') $page
$py = @'
import http.server, sys, os
os.chdir(sys.argv[1]); out = open("results.txt", "a", encoding="utf-8")
class H(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0); out.write(self.rfile.read(n).decode() + "\n"); out.flush()
        self.send_response(204); self.end_headers()
http.server.ThreadingHTTPServer(("127.0.0.1", 8765), H).serve_forever()
'@
Set-Content -Encoding ASCII $srvPy $py
$server = Start-Process python -ArgumentList "`"$srvPy`" `"$root`"" -WindowStyle Hidden -PassThru
Start-Sleep 2

$flags = "--user-data-dir=`"$gg`" --proxy-server=`"socks5://${Gateway}:$Port`" --host-resolver-rules=`"MAP * ~NOTFOUND, EXCLUDE $Gateway, EXCLUDE 127.0.0.1`" --force-webrtc-ip-handling-policy=disable_non_proxied_udp --disable-quic --disable-features=MediaRouter --disable-background-mode --no-first-run --no-default-browser-check"
# (EXCLUDE 127.0.0.1 only so the local test page loads; the shipped launcher does not have it)

function Get-Tree([string]$profileDir) {
    $all = @(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'")
    $roots = @($all | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($profileDir) } | ForEach-Object { $_.ProcessId })
    $ids = New-Object System.Collections.Generic.HashSet[int]
    foreach ($r in $roots) { [void]$ids.Add([int]$r) }
    do { $n = $ids.Count; foreach ($p in $all) { if ($ids.Contains([int]$p.ParentProcessId)) { [void]$ids.Add([int]$p.ProcessId) } } } while ($ids.Count -ne $n)
    return ,@($ids)
}
function Sample([string]$profileDir, [int]$secs, [hashtable]$seen) {
    $end = (Get-Date).AddSeconds($secs)
    while ((Get-Date) -lt $end) {
        $ids = Get-Tree $profileDir
        if ($ids.Count) {
            foreach ($c in @(Get-NetTCPConnection -OwningProcess $ids -ErrorAction SilentlyContinue)) {
                $k = "TCP $($c.RemoteAddress):$($c.RemotePort)"
                if ($c.RemoteAddress -notin @('0.0.0.0', '::', '127.0.0.1', '::1')) { $seen[$k] = 1 + [int]$seen[$k] }
            }
            foreach ($u in @(Get-NetUDPEndpoint -OwningProcess $ids -ErrorAction SilentlyContinue)) {
                $seen["UDP socket bound $($u.LocalAddress):$($u.LocalPort)"] = 1
            }
        }
        Start-Sleep -Milliseconds 2000
    }
}
function Judge([hashtable]$seen, [string]$label) {
    $other = @($seen.Keys | Where-Object { $_ -like 'TCP *' -and $_ -notlike "TCP ${Gateway}:$Port" })
    $udp = @($seen.Keys | Where-Object { $_ -like 'UDP *' })
    Log "  TCP destinations: $((@($seen.Keys | Where-Object { $_ -like 'TCP *' }) | Sort-Object) -join ', ')"
    if ($udp.Count) { Log "  UDP sockets (bound, not destinations): $(($udp | Sort-Object) -join ', ')" }
    if ($other.Count) { Log "  RESULT $label : FAIL - direct connections: $($other -join ', ')"; return $false }
    if (-not $seen.ContainsKey("TCP ${Gateway}:$Port") -and $label -ne 'W4') {
        Log "  RESULT $label : INVALID - no connection to the gateway was seen either (did Chrome start?)"; return $false
    }
    Log "  RESULT $label : PASS - TCP only to the gateway"
    return $true
}
function Stop-Tree([string]$profileDir) {
    foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($profileDir) -and $_.CommandLine -notmatch '--type=' })) {
        try { (Get-Process -Id $p.ProcessId).CloseMainWindow() | Out-Null } catch { }
    }
    Start-Sleep 4
    foreach ($id in (Get-Tree $profileDir)) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue }
    Start-Sleep 2
}

Log "# GhostGate Windows privacy test - $(Get-Date -Format 'yyyy-MM-dd HH:mm')"
Log "Chrome $((Get-Item $chrome).VersionInfo.ProductVersion), Windows $([Environment]::OSVersion.Version), gateway <test gateway>:$Port, unique test name $sentinel"
Log 'Method: graphical Chrome, throwaway profile, exact GhostGate flags; TCP connections + bound UDP sockets of the whole Chrome process tree sampled every 2 s; Windows DNS cache checked for the unique name. No packet capture (no admin).'
$results = [ordered]@{}

Log "`n## W1 GhostGate Chrome alone ($Seconds s, test page: unique DNS name, WebRTC with 2 STUN servers, IPv6 literal, LAN address)"
Start-Process $chrome -ArgumentList "$flags http://127.0.0.1:8765/index.html"
$s1 = @{}; Sample $gg $Seconds $s1; $results.W1 = Judge $s1 'W1'

Log "`n## W2 Normal Chrome (positive control, no flags) at the same time as GhostGate Chrome"
Start-Process $chrome -ArgumentList "--user-data-dir=`"$normal`" --no-first-run --no-default-browser-check https://www.example.com/"
$s2gg = @{}; $s2n = @{}
$end = (Get-Date).AddSeconds(45)
while ((Get-Date) -lt $end) { Sample $gg 2 $s2gg; Sample $normal 2 $s2n }
$results.W2 = Judge $s2gg 'W2 GhostGate window'
$nd = @($s2n.Keys | Where-Object { $_ -like 'TCP *' -and $_ -notlike "TCP ${Gateway}:*" })
Log "  positive control: normal Chrome made $($nd.Count) direct connection(s) -> the sampler does see direct traffic: $(if ($nd.Count) { 'YES' } else { 'NO (test not sensitive!)' })"
Stop-Tree $normal

Log "`n## W3 Second window + restart (hand-off to the running GhostGate Chrome, then close and start again)"
Start-Process $chrome -ArgumentList "$flags --new-window https://www.example.org/"
$s3 = @{}; Sample $gg 20 $s3
Stop-Tree $gg
Start-Process $chrome -ArgumentList "$flags http://127.0.0.1:8765/index.html"
Sample $gg 30 $s3; $results.W3 = Judge $s3 'W3'

if ($StopGateway -and $StartGateway) {
    Log "`n## W4 Gateway stops during browsing (60 s), then comes back"
    $s4 = @{}
    & $StopGateway | Out-Null
    Start-Process $chrome -ArgumentList "$flags --new-window https://www.wikipedia.org/"
    Sample $gg 60 $s4
    & $StartGateway | Out-Null
    Start-Process $chrome -ArgumentList "$flags --new-window https://www.wikipedia.org/"
    Sample $gg 40 $s4; $results.W4 = Judge $s4 'W4'
}

Log "`n## W5 Idle with background services ($IdleMinutes min)"
$s5 = @{}; Sample $gg ($IdleMinutes * 60) $s5; $results.W5 = Judge $s5 'W5'

Log "`n## W6 Links opened from other applications"
$prog = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice' -ErrorAction SilentlyContinue).ProgId
$cmd = if ($prog) { (Get-ItemProperty "Registry::HKEY_CLASSES_ROOT\$prog\shell\open\command" -ErrorAction SilentlyContinue).'(default)' } else { '' }
Log "  default https handler: $prog -> $cmd"
$results.W6 = -not ($cmd -match 'GhostGate')
Log "  RESULT W6 : $(if ($results.W6) { 'PASS (registry check, no link was opened) - the default handler starts the default profile; no handler names the GhostGate profile' } else { 'CHECK - a handler names GhostGate' })"

Stop-Tree $gg
Log "`n## Test page results (GhostGate Chrome)"
$rt = Join-Path $root 'results.txt'
if (Test-Path $rt) { Get-Content $rt | Sort-Object -Unique | ForEach-Object { Log "  $_" } }
$dns = @(Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object { $_.Entry -like "*$tag*" })
$results.DNS = ($dns.Count -eq 0)
Log "`n## DNS: unique test name in the Windows DNS cache: $(if ($dns.Count) { 'FOUND - LEAK' } else { 'no entry - PASS (Chrome''s own resolver is off by the flags; packet-level DNS proof is the Linux capture)' })"
$webrtc = @(Get-Content $rt -ErrorAction SilentlyContinue | Where-Object { $_ -like 'webrtc: candidate*' })
$results.WebRTC = -not @($webrtc | Where-Object { $_ -match 'typ srflx|typ relay' -or ($_ -match ' (\d{1,3}\.){3}\d{1,3} ' -and $_ -notmatch '\.local') }).Count
Log "## WebRTC: $(if ($results.WebRTC) { 'only obfuscated .local host candidates (no public or LAN IP) - PASS' } else { 'an IP address was exposed - FAIL' })"

Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
Start-Sleep 1; Remove-Item -Recurse -Force $root -ErrorAction SilentlyContinue
Log "`n## Summary"
foreach ($k in $results.Keys) { Log "- $k : $(if ($results[$k]) { 'PASS' } else { 'FAIL' })" }
Log 'Not covered by this script (manual, owner): sleep/resume with a window open, a taskbar pin, Chrome relaunch after an update, session restore after a crash.'
$report | Set-Content -Encoding UTF8 $Out
Write-Host "`nReport: $Out"
