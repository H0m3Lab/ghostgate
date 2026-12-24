# Test of GhostGate-Device.ps1 on a disposable Windows VM (administrator). Changes this computer's network settings.
#   device-test.ps1 -Phase before|on|down|off -Gateway <ip> [-HomeDomain x -HomeName host.x -LanHost <ip>]
param([string]$Phase, [string]$Gateway, [string]$HomeDomain, [string]$HomeName, [string]$LanHost, [string]$Dir = 'C:\qa')
$ErrorActionPreference = 'Continue'
$S = Join-Path $Dir 'GhostGate-Device.ps1'
function Run { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $S @args 2>&1 | ForEach-Object { "$_" }; Write-Output "exit=$LASTEXITCODE" }
function T([string]$n, [bool]$ok, $got) { Write-Output "$(if ($ok) {'PASS'} else {'FAIL'}) $n : $got" }
function Tcp([string]$h, [int]$p, [int]$ms = 20000) {
    $c = New-Object Net.Sockets.TcpClient
    try { if ($c.ConnectAsync($h, $p).Wait($ms)) { 'open' } else { 'timeout' } } catch { 'refused' } finally { $c.Close() }
}
function Dns([string]$n, [string]$srv) { try { $a = @{ Name = $n; Type = 'A'; DnsOnly = $true; ErrorAction = 'Stop' }; if ($srv) { $a.Server = $srv }
    (Resolve-DnsName @a | Where-Object IPAddress | Select-Object -First 1).IPAddress } catch { 'none' } }
# Everything the script may touch, as text
function Snap { @(Get-NetRoute -PolicyStore PersistentStore -EA 0 | ForEach-Object { "P $($_.DestinationPrefix) $($_.NextHop) $($_.RouteMetric)" }) +
    @(Get-NetRoute -AddressFamily IPv4 -EA 0 | ForEach-Object { "A $($_.DestinationPrefix) $($_.NextHop) $($_.ifIndex) $($_.RouteMetric)" }) +
    @(Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { "D $($_.InterfaceAlias) $($_.ServerAddresses -join ',')" }) +
    @(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\*' | ForEach-Object { "N $($_.PSChildName) [$($_.NameServer)]" }) +
    @(Get-NetAdapterBinding -ComponentID ms_tcpip6 | ForEach-Object { "6 $($_.Name) $($_.Enabled)" }) +
    @(Get-DnsClientNrptRule -EA 0 | ForEach-Object { "R $($_.Namespace -join ',')" }) + "F $(Test-Path $env:ProgramData\GhostGate\device.json)" | Sort-Object }
$hd = if ($HomeDomain) { @('-HomeDomain', $HomeDomain) } else { @() }
switch ($Phase) {
    'before' {
        Snap | Set-Content "$Dir\dev-before.txt"
        $r = Run -On -Gateway 192.0.2.77; T 'a gateway outside this network is refused' ("$r" -match 'exit=1' -and -not (Compare-Object (Get-Content "$Dir\dev-before.txt") (Snap))) 'nothing changed'
        $r = Run -On -Gateway $LanHost; T 'an ordinary router is refused' ("$r" -match 'exit=1' -and "$r" -match 'Nothing\s+changed') (($r | Select-Object -First 2) -join ' ')
        T 'still unchanged' (-not (Compare-Object (Get-Content "$Dir\dev-before.txt") (Snap))) ''
    }
    'on' {
        Run -On -Gateway $Gateway @hd
        $h = (Get-FileHash $env:ProgramData\GhostGate\device.json).Hash
        $r = Run -On -Gateway $Gateway; T 'switching on twice keeps the saved originals' ((Get-FileHash $env:ProgramData\GhostGate\device.json).Hash -eq $h -and "$r" -match 'already ON') ''
        T 'home network reached directly' ((Tcp $LanHost 80 4000) -eq 'open') $LanHost
        if ($HomeName) { $a = Dns $HomeName; T 'home name is looked up at home' ($a -match '^(10|192\.168|172)\.') 'private address' }
        T 'fixed DNS server is answered by the gateway' ((Dns 'example.com' '8.8.8.8') -ne 'none') '8.8.8.8'
        T 'QUIC/UDP refused' ($(try { $u = New-Object Net.Sockets.UdpClient; $u.Client.ReceiveTimeout = 3000; $u.Connect('1.1.1.1', 443); [void]$u.Send([byte[]](1..50), 50); $e = New-Object Net.IPEndPoint 0, 0; [void]$u.Receive([ref]$e); 'answer' } catch { 'none' }) -eq 'none') ''
        T 'ping to the internet fails' (-not (Test-Connection 1.1.1.1 -Count 1 -Quiet)) ''
        ipconfig /renew | Out-Null; Start-Sleep 2
        T 'still through the gateway after a DHCP renewal' ((Find-NetRoute -RemoteIPAddress 1.1.1.1 | Where-Object NextHop | Select-Object -First 1).NextHop -eq $Gateway) ''
    }
    'down' {
        T 'gateway off: no web' ((Tcp '1.1.1.1' 443 8000) -ne 'open') ''
        T 'gateway off: no names' ((Dns 'example.org') -eq 'none') ''
        T 'gateway off: home network still works' ((Tcp $LanHost 80 4000) -eq 'open') ''
        if ($HomeName) { T 'gateway off: home names still work' ((Dns $HomeName) -ne 'none') '' }
    }
    'off' {
        Run -Off; Start-Sleep 1
        $d = Compare-Object (Get-Content "$Dir\dev-before.txt") (Snap)
        T 'everything is back exactly as before' (-not $d) ($d | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" })
        T 'normal names work again' ((Dns 'example.com') -ne 'none') ''
    }
}
