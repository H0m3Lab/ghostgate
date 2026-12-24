# Edge cases of GhostGate-Device.ps1 on a disposable Windows VM with TWO active network cards.
#   device-edge-test.ps1 -Gateway <ip> -Phase two|one     (two: second card connected; idle: its cable out; one: card removed)
param([string]$Gateway, [string]$Phase, [string]$Dir = 'C:\qa')
$S = Join-Path $Dir 'GhostGate-Device.ps1'; $F = "$env:ProgramData\GhostGate\device.json"
function Run { & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $S @args 2>&1 | ForEach-Object { "$_" }; "exit=$LASTEXITCODE" }
function T([string]$n, [bool]$ok, $got = '') { Write-Output "$(if ($ok) {'PASS'} else {'FAIL'}) $n $got" }
function Ours { @(Get-NetRoute -DestinationPrefix 0.0.0.0/1, 128.0.0.0/1 -EA 0).Count + @(Get-DnsClientServerAddress | Where-Object { $_.ServerAddresses -contains $Gateway }).Count }
if ($Phase -eq 'two') {
    T 'two cards are active' (@(Get-NetAdapter | Where-Object Status -eq Up).Count -eq 2)
    $r = Run -On -Gateway $Gateway
    T 'refused with a second active card; nothing changed' ("$r" -match 'exit=1' -and "$r" -match 'go\s+past' -and -not (Test-Path $F) -and (Ours) -eq 0)
    $r = Run -On -Gateway $Gateway -Force
    T 'with -Force it is on, but says FAIL for the other card' ("$r" -match 'FAIL\s+Other active connections' -and "$r" -match 'exit=1')
    Run -Off | Out-Null; T 'off again' ((Ours) -eq 0 -and -not (Test-Path $F))
    # a second connection that takes over the internet the way many VPN programs do: two half routes, no default route, no DNS
    $main = (Find-NetRoute -RemoteIPAddress $Gateway | Select-Object -First 1).InterfaceIndex
    $two = Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.ifIndex -ne $main } | Select-Object -First 1
    Set-NetIPInterface -InterfaceIndex $two.ifIndex -Dhcp Disabled -AddressFamily IPv4; Remove-NetRoute -InterfaceIndex $two.ifIndex -DestinationPrefix 0.0.0.0/0 -Confirm:$false -EA 0
    Get-NetIPAddress -InterfaceIndex $two.ifIndex -AddressFamily IPv4 -EA 0 | Remove-NetIPAddress -Confirm:$false -EA 0
    New-NetIPAddress -InterfaceIndex $two.ifIndex -IPAddress 10.99.0.2 -PrefixLength 24 | Out-Null
    Disable-NetAdapterBinding -Name $two.Name -ComponentID ms_tcpip6; Set-DnsClientServerAddress -InterfaceIndex $two.ifIndex -ResetServerAddresses; Start-Sleep 4
    foreach ($h in '0.0.0.0/1', '128.0.0.0/1') { New-NetRoute -DestinationPrefix $h -InterfaceIndex $two.ifIndex -NextHop 10.99.0.1 -RouteMetric 999 -PolicyStore ActiveStore | Out-Null }
    $r = Run -On -Gateway $Gateway
    T 'refused next to half routes (VPN style)' ("$r" -match 'exit=1' -and "$r" -match 'internet\s+route' -and -not (Test-Path $F))
    return
}
if ($Phase -eq 'idle') {
    $r = Run -On -Gateway $Gateway
    T 'refused with a second card that is on but not connected' ("$r" -match 'exit=1' -and "$r" -match 'not\s+connected' -and (Ours) -eq 0)
    $r = Run -Off -Force -Gateway 192.0.2.77; T '-Off -Force with one connection' ("$r" -match 'exit=0'); return
}
function Lan { @(Get-NetRoute -DestinationPrefix 10.77.5.0/24 -EA 0).Count + @(Get-NetRoute -DestinationPrefix 10.77.5.0/24 -PolicyStore PersistentStore -EA 0).Count }
Run -On -Gateway $Gateway -LanRoutes 10.77.5.0/24 | Out-Null; $n = Lan; Run -Off | Out-Null
T '-LanRoutes: set, and gone for good after -Off' ($n -eq 2 -and (Lan) -eq 0) "$n -> $(Lan)"
Run -On -Gateway $Gateway | Out-Null; T 'on' (Test-Path $F)
$j = Get-Content $F -Raw | ConvertFrom-Json; $j.guid = '{00000000-0000-0000-0000-000000000000}'; $j | ConvertTo-Json | Set-Content -Encoding UTF8 $F
$r = Run -Off; T 'network card gone: -Off still works and frees the DNS' ("$r" -match 'exit=0' -and (Ours) -eq 0 -and -not (Test-Path $F))
Get-NetAdapter | Where-Object Status -eq Up | Enable-NetAdapterBinding -ComponentID ms_tcpip6
Run -On -Gateway $Gateway | Out-Null; '{ "gateway": ' | Set-Content $F
$r = Run -Off; T 'damaged file: says how to go back' ("$r" -match 'exit=1' -and "$r" -match '-Off\s+-Force')
$r = Run -Off -Force -Gateway $Gateway; T 'damaged file: -Off -Force works' ("$r" -match 'exit=0' -and (Ours) -eq 0 -and -not (Test-Path $F))
T 'internet works again' ([bool](Resolve-DnsName example.com -EA 0))
# ---- 0.4.1
$router = (Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Select-Object -First 1); $if = $router.ifIndex
New-NetRoute -DestinationPrefix 10.77.6.0/24 -InterfaceIndex $if -NextHop $router.NextHop -RouteMetric 5 | Out-Null
Run -On -Gateway $Gateway -LanRoutes 10.77.6.0/24 | Out-Null; Run -Off | Out-Null
T 'a home route that was there before stays after -Off' (@(Get-NetRoute -DestinationPrefix 10.77.6.0/24 -EA 0).Count -eq 1)
Get-NetRoute -DestinationPrefix 10.77.6.0/24 -EA 0 | Remove-NetRoute -Confirm:$false
foreach ($bad in '10.300.0.0/16', '10.0.0.0/4', '100.0.0.0/10', '8.8.8.0/24') {
    $r = Run -On -Gateway $Gateway -LanRoutes $bad; T "-LanRoutes $bad refused" ("$r" -match 'exit=1' -and (Ours) -eq 0 -and -not (Test-Path $F))
}
# -Off that can't remove the routes (a copy of the script without that step): says so and keeps the saved settings
Run -On -Gateway $Gateway | Out-Null
$broken = Join-Path $Dir 'broken.ps1'; (Get-Content $S -Raw).Replace("    Remove-Ours `$s`n", "`n").Replace("    Remove-Ours `$s`r`n", "`r`n") | Set-Content -Encoding UTF8 $broken
$real = $S; $S = $broken; $r = Run -Off; $S = $real
T 'failed -Off: exit 1, says what is left, keeps the saved settings' ("$r" -match 'exit=1' -and "$r" -match 'Not everything' -and (Test-Path $F))
$r = Run -Off; T 'then the real -Off works' ("$r" -match 'exit=0' -and (Ours) -eq 0 -and -not (Test-Path $F))
# a settings file that another (normal) user planted
Run -On -Gateway $Gateway | Out-Null; $good = Get-Content $F -Raw
icacls.exe $F /setowner '*S-1-5-32-545' | Out-Null
$r = Run -Off; T 'settings file owned by normal users: refused' ("$r" -match 'exit=1' -and "$r" -match 'administrator')
icacls.exe $F /setowner '*S-1-5-32-544' | Out-Null
$j = $good | ConvertFrom-Json; $j.dns = @('not-an-address'); $j | ConvertTo-Json | Set-Content -Encoding UTF8 $F
$r = Run -Off; T 'settings file with a wrong value: refused' ("$r" -match 'exit=1')
$good | Set-Content -Encoding UTF8 $F; $r = Run -Off; T 'the right file again: off' ("$r" -match 'exit=0' -and (Ours) -eq 0)
# the folder is a link to somewhere else
$pd = Split-Path $F; $safe = Join-Path $Dir 'linktarget'; Remove-Item -Recurse -Force $pd -EA 0; New-Item -ItemType Directory -Force $safe | Out-Null
cmd /c mklink /J "$pd" "$safe" | Out-Null; $r = Run -On -Gateway $Gateway
T 'settings folder is a link: refused, nothing changed' ("$r" -match 'exit=1' -and (Ours) -eq 0 -and -not (Get-ChildItem $safe))
cmd /c rmdir "$pd" | Out-Null
Run -On -Gateway $Gateway | Out-Null; $r = Run -Off; T 'on and off once more' ("$r" -match 'exit=0' -and (Ours) -eq 0)
# a normal user made the folder first and gave themselves full rights in it
Remove-Item -Recurse -Force $pd -EA 0; New-Item -ItemType Directory $pd | Out-Null
icacls.exe $pd /grant '*S-1-5-32-545:(OI)(CI)F' '*S-1-3-0:(OI)(CI)(IO)F' | Out-Null; '{}' | Set-Content "$pd\other.txt"
Run -On -Gateway $Gateway | Out-Null
$can = @(foreach ($x in $pd, $F) { (Get-Acl $x).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
    $_.IdentityReference.Value -notin 'S-1-5-32-544', 'S-1-5-18' -and ($_.FileSystemRights -band [Security.AccessControl.FileSystemRights]'Write, Delete, ChangePermissions, TakeOwnership') } })
T 'folder made by a normal user: afterwards only administrators can write' ((Test-Path $F) -and $can.Count -eq 0) "$($can.Count) other writers"
$r = Run -Off; T 'and off works' ("$r" -match 'exit=0' -and (Ours) -eq 0)
$r = Run -On -Gateway $Gateway -LanRoutes 010.77.5.0/24; T 'address with a leading zero refused' ("$r" -match 'exit=1' -and (Ours) -eq 0)
# ---- 0.5.0: computers switched on by 0.4.x have no kept hardware address
Run -Off | Out-Null; Run -On -Gateway $Gateway | Out-Null; $good = Get-Content $F -Raw
function Pins { @(foreach ($store in 'ActiveStore', 'PersistentStore') { Get-NetNeighbor -IPAddress $Gateway -PolicyStore $store -EA 0 | Where-Object State -eq 'Permanent' }).Count }
function Unpin { foreach ($store in 'PersistentStore', 'ActiveStore') { Get-NetNeighbor -IPAddress $Gateway -PolicyStore $store -EA 0 | Where-Object State -eq 'Permanent' | Remove-NetNeighbor -Confirm:$false } }
T 'on: the hardware address is kept, now and after a restart' ((Pins) -eq 2)
Unpin; $r = Run -Status; T 'without it -Status fails and says -On' ("$r" -match 'exit=1' -and "$r" -match 'administrator:\s+-On')
Run -On | Out-Null; T '-On adds it again' ((Pins) -eq 2)
foreach ($bad in '', '00-00-00-00-00-00', 'x') {
    Unpin; $j = $good | ConvertFrom-Json; $j.mac = $bad; $j | ConvertTo-Json | Set-Content -Encoding UTF8 $F
    $r = Run -On; T "saved hardware address '$bad': not used, says -Off, then -On" ((Pins) -eq 0 -and "$r" -match '-Off,\s+then\s+-On')
}
Run -Off | Out-Null; T 'off: nothing kept' ((Pins) -eq 0 -and (Ours) -eq 0 -and -not (Test-Path $F))
