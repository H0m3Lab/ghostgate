<#
GhostGate for a whole Windows computer (Windows PowerShell 5.1+, run as administrator).

-On sends this computer's internet traffic to your GhostGate gateway, which passes it on through Tor or not at all.
-Off puts back exactly what was there before. -Status checks what really happens on this computer.

    powershell -ExecutionPolicy Bypass -File .\GhostGate-Device.ps1 -On  [-HomeDomain example.com]
    powershell -ExecutionPolicy Bypass -File .\GhostGate-Device.ps1 -Status
    powershell -ExecutionPolicy Bypass -File .\GhostGate-Device.ps1 -Off

Good to know
- It stays on after a restart. If the gateway is off, this computer has NO internet until the gateway is back or you
  run -Off. -Off needs no network. (Before 0.5.0 Windows then used your router instead. -On again fixes that.)
- Your home network (devices on the same network) is reached directly, NOT through Tor.
- -HomeDomain: names in that domain keep being looked up at your home DNS server, not through Tor.
- -LanRoutes 10.1.0.0/24,...: other home networks behind your normal router, reached directly.
- Onion sites do not open in normal Windows programs: Windows and Chrome refuse such names themselves. Use Tor Browser.
- Does not work through Tor: games, video calls, VPNs, ping, anything that needs UDP. Some sites block Tor.
- Tor hides your address, not who you are: accounts you sign in to still know you, and unencrypted (http) pages can be
  read and changed at the Tor exit.
#>
[CmdletBinding()]
param(
    [switch]$On, [switch]$Off, [switch]$Status,
    [string]$Gateway,
    [string]$HomeDomain,
    [string]$HomeDns,          # default: the DNS server this computer uses now
    [string[]]$LanRoutes = @(),
    [switch]$Force             # -On: go on although another network connection is active. -Off: without the saved file
)
$ErrorActionPreference = 'Stop'
$DefaultGateway = '__GG_DEVICE_GATEWAY__'      # filled in when downloaded from the dashboard
$Dir = Join-Path $env:ProgramData 'GhostGate'
$StateFile = Join-Path $Dir 'device.json'
$Halves = '0.0.0.0/1', '128.0.0.0/1'           # together: every address. More exact than the normal default route, so a
                                               # renewed router lease can't undo them
$Mark = 'GhostGate whole-device'
$Onion = '2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion'     # the Tor Project's own site
$script:Bad = 0

function Say([string]$Kind, [string]$Text) {
    if ($Kind -eq 'FAIL') { $script:Bad++ }
    $c = @{ PASS = 'Green'; FAIL = 'Red'; WARN = 'Yellow' }[$Kind]
    if ($c) { Write-Host "$Kind  $Text" -ForegroundColor $c } else { Write-Host "$Kind  $Text" }
}
# No leading zeros: Windows reads 010 as 8
function Test-V4([string]$a) { $a -match '^((0|[1-9]\d{0,2})\.){3}(0|[1-9]\d{0,2})$' -and -not ($a.Split('.') | Where-Object { [int]$_ -gt 255 }) }
# A home network such as 10.1.0.0/24: a real address, a prefix, and nothing wider than the private range itself
function Test-HomeNet([string]$n) {
    if ($n -notmatch '^([\d.]+)/([1-9]|[12]\d|3[0-2])$') { return $false }
    $ip = $Matches[1]; $len = [int]$Matches[2]
    if (-not (Test-V4 $ip)) { return $false }
    $o = @($ip.Split('.') | ForEach-Object { [int]$_ })
    $min = if ($o[0] -eq 10) { 8 } elseif ($o[0] -eq 172 -and $o[1] -ge 16 -and $o[1] -le 31) { 12 } elseif ($o[0] -eq 192 -and $o[1] -eq 168) { 16 }
           elseif ($o[0] -eq 100 -and $o[1] -ge 64 -and $o[1] -le 127) { 10 } else { 33 }
    return $len -ge $min
}
# Asks the server for an onion name with a hand-made DNS question: Windows itself refuses to look up .onion names
function Test-IsGhostGate([string]$server) {
    $q = New-Object Collections.Generic.List[byte]
    $q.AddRange([byte[]](0x47, 0x47, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0))
    foreach ($part in $Onion.Split('.')) { $q.Add([byte]$part.Length); $q.AddRange([Text.Encoding]::ASCII.GetBytes($part)) }
    $q.AddRange([byte[]](0, 0, 1, 0, 1))
    foreach ($try in 1..3) {
        $u = New-Object Net.Sockets.UdpClient
        try {
            $u.Client.ReceiveTimeout = 5000; $u.Connect($server, 53); [void]$u.Send($q.ToArray(), $q.Count)
            $from = New-Object Net.IPEndPoint 0, 0; $r = $u.Receive([ref]$from); $n = $r.Length
            # one address record: its last 4 bytes are the address (type A, length 4 just before it)
            if ($n -ge 16 + $q.Count -and $r[0] -eq 0x47 -and $r[1] -eq 0x47 -and $r[7] -ge 1 -and $r[$n - 5] -eq 4 -and
                $r[$n - 4] -eq 198 -and ($r[$n - 3] -band 254) -eq 18) { return $true }
            return $false
        } catch { } finally { $u.Close() }
    }
    return $false
}
function Read-State {
    if (-not (Test-Path $StateFile)) { return }
    $s = try { Get-Content $StateFile -Raw | ConvertFrom-Json } catch { $null }
    # Safety: -Off runs as administrator and applies these values, so a file that another user of this computer put here is
    # refused, and so is anything that isn't an address. Proven: tests/windows/device-edge-test.ps1
    $owner = try { (Get-Acl $StateFile).GetOwner([Security.Principal.SecurityIdentifier]).Value } catch { '' }
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $addresses = @($s.gateway) + @($s.dns | Where-Object { $_ }) + @($s.router | Where-Object { $_ })
    $wrong = @($addresses | Where-Object { -not (Test-V4 "$_") }).Count + @($s.lanRoutes | Where-Object { $_ -and -not (Test-HomeNet "$_") }).Count
    foreach ($x in @($s.dns6 | Where-Object { $_ })) { $ip6 = $null; if (-not ([Net.IPAddress]::TryParse("$x", [ref]$ip6) -and $ip6.AddressFamily -eq 'InterNetworkV6')) { $wrong++ } }
    if ($s -and "$($s.guid)" -match '^\{[0-9A-Fa-f-]{36}\}$' -and -not $wrong -and $owner -in 'S-1-5-32-544', 'S-1-5-18', $me) { return $s }
    if ($Off -and $Force) { return }                 # -Off -Force -Gateway <address> works without it
    throw "The saved settings ($StateFile) are damaged, or were not made by an administrator. Go back with: -Off -Force -Gateway <address of the gateway>"
}
function Get-Mac([string]$ip, [int]$if) {
    try { (Get-NetNeighbor -IPAddress $ip -InterfaceIndex $if -ErrorAction Stop | Select-Object -First 1).LinkLayerAddress } catch { '' }
}
# Without this, Windows goes PAST the gateway when it is off: after about 10 seconds without an answer it marks routes through
# it as dead and uses the router's normal default route, which is still there. A hardware address set by hand is never
# looked up again, so it never counts as dead: traffic keeps going to the gateway, or nowhere. Kept after a restart.
# Proven: tests/windows/device-stop-test.ps1
function Test-Mac([string]$m) { $m -match '^([0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}$' -and $m -ne '00-00-00-00-00-00' }
function Get-Pin($s, [int]$if) {
    foreach ($store in 'ActiveStore', 'PersistentStore') {
        $n = @(Get-NetNeighbor -IPAddress $s.gateway -InterfaceIndex $if -PolicyStore $store -ErrorAction SilentlyContinue |
            Where-Object { $_.State -eq 'Permanent' -and $_.LinkLayerAddress -eq $s.mac })
        if (-not $n) { return $false }
    }
    return $true
}
function Remove-Pin($s) {
    foreach ($store in 'PersistentStore', 'ActiveStore') {
        Get-NetNeighbor -IPAddress $s.gateway -PolicyStore $store -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Permanent' } |
            Remove-NetNeighbor -Confirm:$false -ErrorAction SilentlyContinue
    }
}
function Set-Pin($s, [int]$if) {
    Get-NetNeighbor -IPAddress $s.gateway -InterfaceIndex $if -ErrorAction SilentlyContinue | Remove-NetNeighbor -Confirm:$false -ErrorAction SilentlyContinue
    netsh.exe interface ipv4 delete neighbors $if $s.gateway | Out-Null
    netsh.exe interface ipv4 add neighbors $if $s.gateway $s.mac store=persistent | Out-Null
    if (-not (Get-Pin $s $if)) { throw "Windows did not keep the gateway's hardware address" }
}
# Static DNS servers of a connection. Empty = they come from the router (DHCP) and must go back to that, not to a copy.
function Get-StaticDns([string]$guid, [string]$stack = 'Tcpip') {
    $v = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$stack\Parameters\Interfaces\$guid" -ErrorAction SilentlyContinue).NameServer
    if ($v) { @($v -split '[ ,]+' | Where-Object { $_ }) } else { @() }
}
# Other active connections that could carry traffic or name lookups past the gateway (Wi-Fi next to cable, VPN, ...)
function Get-OtherWays([int]$mine) {
    foreach ($a in @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and $_.ifIndex -ne $mine })) {
        $why = @()
        # many VPN programs use two half routes (/1) instead of one default route
        $wide = @(Get-NetRoute -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -match '/[01]$' })
        if ($wide | Where-Object { $_.DestinationPrefix -notmatch ':' }) { $why += 'internet route' }
        if ($wide | Where-Object { $_.DestinationPrefix -match ':' }) { $why += 'IPv6 internet route' }
        $d = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue).ServerAddresses | Where-Object { $_ -and $_ -notlike 'fec0:*' })
        if ($d) { $why += 'its own DNS server' }
        if ($why) { "$($a.Name) ($($why -join ', '))" }
    }
}
# Real network cards that are switched on but not connected right now (Wi-Fi next to cable): when one connects later, Windows
# may use it and go past the gateway
function Get-IdleCards([int]$mine) {
    @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.HardwareInterface -and $_.ifIndex -ne $mine -and
        $_.Status -notin 'Up', 'Disabled', 'Not Present' -and "$($_.PhysicalMediaType)" -ne 'BlueTooth' } | ForEach-Object { $_.Name })
}
function Remove-Ours($s) {
    foreach ($p in $Halves) {
        Get-NetRoute -DestinationPrefix $p -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -eq $s.gateway } |
            Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
        Get-NetRoute -DestinationPrefix $p -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -eq $s.gateway } |
            Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    }
    foreach ($p in @($s.lanRoutes | Where-Object { $_ })) {
        Get-NetRoute -DestinationPrefix $p -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -eq $s.router } |
            Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
        Get-NetRoute -DestinationPrefix $p -PolicyStore PersistentStore -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -eq $s.router } |
            Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    }
    Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq $Mark } |
        ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }
    Remove-Pin $s        # last: until the routes are gone it keeps traffic from going past the gateway
}
# What still points at the gateway after going back. Empty = the computer is really on its own settings again.
function Get-Leftovers($s) {
    foreach ($p in $Halves) {
        foreach ($store in 'ActiveStore', 'PersistentStore') {
            if (Get-NetRoute -DestinationPrefix $p -PolicyStore $store -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -eq $s.gateway }) { "route $p ($store)" }
        }
    }
    $a = Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceGuid -eq $s.guid } | Select-Object -First 1
    foreach ($d in @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses -contains $s.gateway -and (-not $a -or $_.InterfaceIndex -eq $a.ifIndex) })) {
        if (@($s.dns) -notcontains $s.gateway) { "DNS server of '$($d.InterfaceAlias)'" }
    }
    if (Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq $Mark }) { 'rule for home names' }
    foreach ($store in 'ActiveStore', 'PersistentStore') {
        if (Get-NetNeighbor -IPAddress $s.gateway -PolicyStore $store -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Permanent' }) { "fixed hardware address of the gateway ($store)" }
    }
}
function Restore($s) {
    Remove-Ours $s
    $a = Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceGuid -eq $s.guid } | Select-Object -First 1
    if (-not $a) {
        # Replaced network card or driver: nothing of the old one to restore. Free any card that still asks the gateway.
        Say 'WARN' "The network connection '$($s.name)' is not there any more. Its routes are removed."
        foreach ($d in @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses -contains $s.gateway })) {
            Set-DnsClientServerAddress -InterfaceIndex $d.InterfaceIndex -ResetServerAddresses
            Say 'WARN' "DNS of '$($d.InterfaceAlias)' is automatic again."
        }
        Clear-DnsClientCache
        return
    }
    if (@($s.dns | Where-Object { $_ }).Count) { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @($s.dns) }
    else { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses }
    if ($s.ipv6) { Enable-NetAdapterBinding -Name $a.Name -ComponentID ms_tcpip6 }      # before its DNS servers can be set
    if (@($s.dns6 | Where-Object { $_ }).Count) { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @($s.dns6) }
    Clear-DnsClientCache
}

function Show-Status {
    $s = Read-State
    if (-not $s) { Say 'INFO' 'GhostGate is OFF on this computer: it uses its normal internet connection.'; return }
    $a = Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceGuid -eq $s.guid } | Select-Object -First 1
    if (-not $a -or $a.Status -ne 'Up') { Say 'FAIL' "The connection '$($s.name)' that GhostGate was set up for is not active."; }
    else {
        foreach ($t in '1.1.1.1', '203.0.113.9') {
            $hop = (Find-NetRoute -RemoteIPAddress $t -ErrorAction SilentlyContinue | Where-Object { $_.NextHop } | Select-Object -First 1).NextHop
            if ($hop -eq $s.gateway) { Say 'PASS' "Internet traffic (for example $t) goes to the gateway $hop" } else { Say 'FAIL' "Internet traffic (for example $t) goes to '$hop', not to the gateway" }
        }
        $d = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4).ServerAddresses)
        if ($d.Count -eq 1 -and $d[0] -eq $s.gateway) { Say 'PASS' 'Name lookups go to the gateway' } else { Say 'FAIL' "Name lookups go to: $($d -join ', ')" }
        if ((Get-NetAdapterBinding -Name $a.Name -ComponentID ms_tcpip6).Enabled) { Say 'FAIL' 'IPv6 is on: it does not go through the gateway' } else { Say 'PASS' 'IPv6 is off on this connection' }
        if (Get-Pin $s $a.ifIndex) { Say 'PASS' 'If the gateway is off, traffic stops: it does not go to your router instead' }
        else { Say 'FAIL' "If the gateway is off, Windows would use your router and go past Tor. To fix this, run as administrator: $(if (Test-Mac $s.mac) { '-On' } else { '-Off, then -On' })" }
    }
    $o = @(Get-OtherWays $(if ($a) { $a.ifIndex } else { -1 }))
    if ($o) { Say 'FAIL' "Other active connections are NOT covered: $($o -join '; ')" } else { Say 'PASS' 'No other active connection' }
    $i = @(Get-IdleCards $(if ($a) { $a.ifIndex } else { -1 }))
    if ($i) { Say 'WARN' "Not connected now, but would NOT be covered if they connect: $($i -join ', '). Disable them in Network Connections." }
    if ($s.homeDomain) { Say 'INFO' "Names in $($s.homeDomain) are looked up at $($s.homeDns), not through Tor (you chose this)" }
    if (@($s.lanRoutes | Where-Object { $_ })) { Say 'INFO' "Reached directly, not through Tor: $($s.lanRoutes -join ', ')" }
    Say 'INFO' 'Devices on your home network are reached directly, not through Tor'
    try {
        [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
        $r = Invoke-RestMethod 'https://check.torproject.org/api/ip' -TimeoutSec 45
        if ($r.IsTor) { Say 'PASS' "Real test: a website sees Tor ($($r.IP))" } else { Say 'FAIL' 'Real test: a website sees your NORMAL connection, not Tor' }
    } catch { Say 'WARN' "Real test: no answer ($($_.Exception.Message)). Either the gateway is not working (then you have no internet), or that site is down. Try again in a minute." }
}

if (@($On, $Off, $Status | Where-Object { $_ }).Count -ne 1) { Write-Host 'Use one of: -On, -Off, -Status (see the top of this file)'; exit 2 }
if ($Status) { Show-Status; exit [int]($script:Bad -gt 0) }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
if (-not $admin) { Write-Host 'Run this in PowerShell opened with "Run as administrator".'; exit 2 }
if (-not $Gateway -and $DefaultGateway -notlike '__*') { $Gateway = $DefaultGateway }

if ($Off) {
    $s = Read-State
    if (-not $s) {
        if (-not $Force) { Write-Host 'GhostGate is already off here (no saved settings found). If the internet still does not work: -Off -Force -Gateway <address>'; exit 0 }
        if (-not (Test-V4 $Gateway)) { throw 'Tell me the gateway: -Off -Force -Gateway <address>' }
        $r = Get-NetRoute -DestinationPrefix $Halves[0] -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -eq $Gateway } | Select-Object -First 1
        $d = Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses -contains $Gateway } | Select-Object -First 1
        $up = @(Get-NetAdapter | Where-Object Status -eq 'Up')
        $a = if ($r) { Get-NetAdapter -InterfaceIndex $r.ifIndex } elseif ($d) { Get-NetAdapter -InterfaceIndex $d.InterfaceIndex }
             elseif ($up.Count -le 1) { $up | Select-Object -First 1 }
             else { throw "Nothing changed. No connection uses the gateway $Gateway, and there are several: $($up.Name -join ', '). Check the address." }
        if (-not $a) { throw 'No active network connection found. Connect the network cable or Wi-Fi and try again.' }
        $s = [pscustomobject]@{ gateway = $Gateway; guid = $a.InterfaceGuid; name = $a.Name; dns = @(); ipv6 = $true; lanRoutes = @(); router = '' }
        Say 'WARN' 'No saved settings: DNS goes back to automatic and IPv6 is switched on.'
    }
    Restore $s
    $left = @(Get-Leftovers $s)
    if ($left) {       # keep the saved settings, so -Off can be run again
        Say 'FAIL' "Not everything could be put back: $($left -join '; '). The saved settings were kept. Restart the computer and run -Off again."
        exit 1
    }
    Remove-Item -Force -ErrorAction SilentlyContinue $StateFile
    Write-Host 'GhostGate is OFF. This computer uses its normal internet connection again, with the settings from before.'
    exit 0
}

# ---- on
$s = Read-State
if ($s) {
    Write-Host 'GhostGate is already ON here. Checking it (use -Off first to change something):'
    # Switched on by a version before 0.5.0, or the address was lost: add it, without going past the gateway in between.
    # Only the address saved at -On: whoever answers right now could be another device.
    $a = Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceGuid -eq $s.guid } | Select-Object -First 1
    if ($a -and (Test-Mac $s.mac) -and -not (Get-Pin $s $a.ifIndex)) {
        try { Set-Pin $s $a.ifIndex; Say 'INFO' "Windows now remembers the gateway's hardware address ($($s.mac)) for good." } catch { Say 'WARN' "$($_.Exception.Message)" }
    }
    Show-Status; exit [int]($script:Bad -gt 0)
}
if (-not (Test-V4 $Gateway)) { throw 'Which gateway? Add: -Gateway <address of your GhostGate gateway>' }
$LanRoutes = @($LanRoutes -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
foreach ($p in $LanRoutes) { if (-not (Test-HomeNet $p)) { throw "-LanRoutes: '$p' is not a home network" } }
if ($HomeDomain -and $HomeDomain -notmatch '^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$') { throw "-HomeDomain '$HomeDomain' is not a domain name" }
$upIdx = @(Get-NetAdapter -IncludeHidden | Where-Object Status -eq 'Up').ifIndex      # Windows also lists routes of unplugged cards
$def = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $upIdx -contains $_.ifIndex } | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1
if (-not $def) { throw 'This computer has no internet connection right now.' }
$a = Get-NetAdapter -IncludeHidden -InterfaceIndex $def.ifIndex
$dnsNow = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4).ServerAddresses)
if ($HomeDomain -and -not $HomeDns) { $HomeDns = $dnsNow | Select-Object -First 1 }
if ($HomeDomain -and -not (Test-V4 $HomeDns)) { throw 'Which DNS server knows your home names? Add: -HomeDns <address>' }
$local = (Find-NetRoute -RemoteIPAddress $Gateway -InterfaceIndex $a.ifIndex -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix } | Select-Object -First 1)
if ($local.ifIndex -ne $a.ifIndex -or $local.NextHop -ne '0.0.0.0') { throw "The gateway $Gateway is not on the same network as this computer." }
$o = @(Get-OtherWays $a.ifIndex)
if ($o -and -not $Force) { throw "Nothing changed. Other active connections would go past the gateway: $($o -join '; '). Switch them off, or add -Force to accept that." }
$i = @(Get-IdleCards $a.ifIndex)
if ($i -and -not $Force) { throw "Nothing changed. These network cards are switched on but not connected: $($i -join ', '). If one connects later, traffic would go past the gateway. Disable them in Network Connections, or add -Force to accept that." }
# Is it really a GhostGate gateway? Only that answers an onion name with an address from 198.18.0.0/15. A normal router
# would answer other names too, and then everything would go out directly.
if (-not (Test-IsGhostGate $Gateway)) { throw "Nothing changed. $Gateway does not answer this computer as a GhostGate gateway. Is the gateway running, and is this computer's address in GG_GW_CLIENTS?" }

# A route that is already there belongs to the user: use it, and never remove it with -Off
$LanRoutes = @($LanRoutes | Where-Object { -not (Get-NetRoute -DestinationPrefix $_ -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -eq $def.NextHop }) })

$s = [pscustomobject]@{ version = 1; gateway = $Gateway; mac = (Get-Mac $Gateway $a.ifIndex); guid = $a.InterfaceGuid; name = $a.Name
    dns = @(Get-StaticDns $a.InterfaceGuid); dns6 = @(Get-StaticDns $a.InterfaceGuid 'Tcpip6'); ipv6 = [bool](Get-NetAdapterBinding -Name $a.Name -ComponentID ms_tcpip6).Enabled
    router = $def.NextHop; lanRoutes = @($LanRoutes); homeDomain = $HomeDomain; homeDns = $HomeDns; saved = (Get-Date -Format s) }
if (-not (Test-Mac $s.mac)) { throw 'Nothing changed. Windows does not show the hardware address of the gateway. Try again.' }
# Only administrators may change the saved settings: -Off, run as administrator, trusts them
function Test-Link { [bool]((Get-Item -LiteralPath $Dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) }
New-Item -ItemType Directory -Force $Dir | Out-Null
if (Test-Link) { throw "Nothing changed. $Dir is a link to another folder. Remove it first." }
# A normal user may have made this folder first. So: take it over, and replace ALL its rights (icacls /grant would leave the
# rights that user gave themselves). Then look again, because it could have been swapped for a link in between.
# Proven: tests/windows/device-edge-test.ps1
icacls.exe $Dir /setowner '*S-1-5-32-544' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Nothing changed. The folder $Dir could not be protected." }
$acl = New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true, $false)
foreach ($r in @('S-1-5-32-544', 'FullControl'), @('S-1-5-18', 'FullControl'), @('S-1-5-32-545', 'ReadAndExecute')) {
    $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $r[0]), $r[1], 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
}
[IO.Directory]::SetAccessControl($Dir, $acl)
if (Test-Link) { throw "Nothing changed. $Dir is a link to another folder. Remove it first." }
if (Test-Path -LiteralPath $StateFile) { [IO.File]::Delete($StateFile) }      # a new file gets the folder's rights
$s | ConvertTo-Json | Set-Content -Encoding UTF8 $StateFile
icacls.exe $StateFile /setowner '*S-1-5-32-544' | Out-Null      # so any administrator of this computer can switch it off
try {
    Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses $Gateway     # names first, then the routes
    Set-Pin $s $a.ifIndex                                                               # before the routes that need it
    foreach ($p in $LanRoutes) { New-NetRoute -DestinationPrefix $p -InterfaceIndex $a.ifIndex -NextHop $s.router -RouteMetric 1 | Out-Null }
    foreach ($p in $Halves) { New-NetRoute -DestinationPrefix $p -InterfaceIndex $a.ifIndex -NextHop $Gateway -RouteMetric 1 | Out-Null }
    Disable-NetAdapterBinding -Name $a.Name -ComponentID ms_tcpip6
    if ($HomeDomain) { Add-DnsClientNrptRule -Namespace $HomeDomain, ".$HomeDomain" -NameServers $HomeDns -Comment $Mark }
    Clear-DnsClientCache
} catch {
    $e = $_.Exception.Message
    Restore $s; $left = @(Get-Leftovers $s)
    if ($left) { throw "Could not switch on ($e), and not everything could be put back: $($left -join '; '). Run -Off." }
    Remove-Item -Force $StateFile
    throw "Could not switch on, so everything was put back: $e"
}
Write-Host "GhostGate is ON for '$($a.Name)'. It stays on after a restart. If the gateway is off, there is no internet: run -Off to go back."
Write-Host 'Programs that were already open may keep old connections: restart them (or the computer).'
Show-Status
exit [int]($script:Bad -gt 0)
