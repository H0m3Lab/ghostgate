# What a Windows computer does while the gateway is OFF. Disposable Windows VM, administrator, GhostGate-Device.ps1 switched ON.
# Someone else stops the gateway during the run (docker stop). Windows needs about 10 seconds to give up on a gateway, so a
# single quick check right after the stop proves nothing: this one keeps trying for the whole time.
# It reads what Windows chooses; also capture packets at the computer's network port, and keep the gateway off for over 20 s.
# Not in CI. Shown to FAIL with the 0.4.x script (RESULTS.md).
#   device-stop-test.ps1 [-Seconds 100]     exit 1 = something went, or would go, past the gateway
param([int]$Seconds = 100)
$s = Get-Content "$env:ProgramData\GhostGate\device.json" -Raw -ErrorAction Stop | ConvertFrom-Json; $gw = $s.gateway
if (-not $gw) { 'FAIL GhostGate is not on here'; exit 1 }
$t0 = Get-Date; $last = ''; $wrong = 0; $open = 0; $closed = 0
while (((Get-Date) - $t0).TotalSeconds -lt $Seconds) {
    $hop = foreach ($t in '1.1.1.1', '203.0.113.9') { (Find-NetRoute -RemoteIPAddress $t -EA 0 | Where-Object NextHop | Select-Object -First 1).NextHop }
    $c = New-Object Net.Sockets.TcpClient
    $web = try { if ($c.ConnectAsync('1.1.1.1', 443).Wait(1500)) { 'open' } else { 'no answer' } } catch { 'refused' } finally { $c.Close() }
    foreach ($port in 123, 443) { $u = New-Object Net.Sockets.UdpClient; try { $u.Connect('9.9.9.9', $port); [void]$u.Send([byte[]](1..48), 48) } catch { } finally { $u.Close() } }
    ping.exe -n 1 -w 300 9.9.9.9 | Out-Null
    if ($web -eq 'open') { $open++ } else { $closed++ }
    if (@($hop | Where-Object { $_ -and $_ -ne $gw })) { $wrong++ }
    $now = "next stop $($hop -join ' + '); web $web"
    if ($now -ne $last) { '{0,4:n0} s  {1}' -f ((Get-Date) - $t0).TotalSeconds, $now; $last = $now }
    Start-Sleep -Milliseconds 500
}
"web open $open times, closed $closed times"
if ($closed -lt 8) { "FAIL the gateway was not off long enough in this run"; exit 1 }
foreach ($store in 'ActiveStore', 'PersistentStore') {
    if (-not (Get-NetNeighbor -IPAddress $gw -PolicyStore $store -EA 0 | Where-Object { $_.State -eq 'Permanent' -and $_.LinkLayerAddress -eq $s.mac })) { "FAIL the gateway's hardware address is not kept ($store)"; exit 1 }
}
if ($wrong) { "FAIL Windows left the gateway $wrong times"; exit 1 }
'PASS every try stayed with the gateway'
