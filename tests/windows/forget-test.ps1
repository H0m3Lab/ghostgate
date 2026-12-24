# Test of GhostGate-Chrome.ps1 -Forget on a disposable Windows VM, in the signed-in desktop. Own test folder, real Chrome.
#   forget-test.ps1 -Launcher <path> -Gateway <ip> [-Port 9050]
param([string]$Launcher = 'C:\qa\GhostGate-Chrome.ps1', [string]$Gateway, [int]$Port = 9050)
$H = 'C:\qa\forget-home'; Remove-Item -Recurse -Force $H -EA 0; New-Item -ItemType Directory $H, "$H\Desktop", "$H\Programs", "$H\Chrome" | Out-Null
$env:GHOSTGATE_TEST_HOME = $H
function T([string]$n, [bool]$ok, $got = '') { Write-Output "$(if ($ok) {'PASS'} else {'FAIL'}) $n $got" }
function Temps { @(Get-ChildItem $H -Directory -Filter 'Temp-*') }
function Procs([string]$d) { @(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($d) }) }
function Main([string]$d) { Procs $d | Where-Object { $_.CommandLine -notmatch '--type=' } | Select-Object -First 1 }
'keep' | Set-Content "$H\Chrome\normal-profile.txt"
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Launcher -Install -Forget -Gateway $Gateway -Port $Port | Out-Null
T 'both shortcuts installed' ((Test-Path "$H\Desktop\GhostGate Chrome.lnk") -and (Test-Path "$H\Desktop\GhostGate Chrome (forget).lnk"))
# leftovers: an old one (delete), a link to another folder (never touch), a look-alike name (never touch)
$old = New-Item -ItemType Directory "$H\Temp-$('a' * 32)"; 'x' | Set-Content "$($old.FullName)\History"; $old.CreationTime = (Get-Date).AddHours(-1)
New-Item -ItemType Directory "$H\elsewhere" | Out-Null; 'precious' | Set-Content "$H\elsewhere\file.txt"
cmd /c mklink /J "$H\Temp-$('b' * 32)" "$H\elsewhere" | Out-Null; (Get-Item "$H\Temp-$('b' * 32)").CreationTime = (Get-Date).AddHours(-1)
New-Item -ItemType Directory "$H\Temp-mine" | Out-Null; (Get-Item "$H\Temp-mine").CreationTime = (Get-Date).AddHours(-1)
$inst = "$H\GhostGate-Chrome.ps1"
$a = Start-Process powershell.exe -PassThru -WindowStyle Hidden -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$inst`" -Forget -Url about:blank".Replace('-Url about:blank', '')
Start-Sleep 9
$first = (Temps | Where-Object { $_.Name -match '^Temp-[0-9a-f]{32}$' -and $_.Name -notmatch '^Temp-(a|b){32}$' })
T 'one new profile' ($first.Count -eq 1); T 'old leftover removed' (-not (Test-Path $old.FullName))
T 'folder behind a link untouched' (Test-Path "$H\elsewhere\file.txt"); T 'look-alike folder untouched' (Test-Path "$H\Temp-mine")
$d1 = $first[0].FullName; $m = Main $d1
T 'all privacy settings present' ($m.CommandLine -match 'socks5://' -and $m.CommandLine -match 'NOTFOUND' -and $m.CommandLine -match 'disable_non_proxied_udp' -and $m.CommandLine -match 'disable-quic')
$first[0].CreationTime = (Get-Date).AddHours(-1)          # looks old, but is in use
$b = Start-Process powershell.exe -PassThru -WindowStyle Hidden -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$inst`" -Forget"
Start-Sleep 9
T 'a second window does not delete the first one' ((Test-Path "$d1\Default") -and (Main $d1))
$d2 = (Temps | Where-Object { $_.Name -match '^Temp-[0-9a-f]{32}$' -and $_.FullName -ne $d1 -and $_.Name -notmatch '^Temp-b' })[0].FullName
$ext = @(Get-NetTCPConnection -State Established -EA 0 | Where-Object { (Procs $d1).ProcessId -contains $_.OwningProcess -and $_.RemoteAddress -notmatch '^127' } | ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort)" } | Sort-Object -Unique)
T 'connects only to GhostGate' (@($ext | Where-Object { $_ -ne "${Gateway}:$Port" }).Count -eq 0) ($ext -join ' ')
(Get-Process -Id (Main $d1).ProcessId).CloseMainWindow() | Out-Null
Stop-Process -Force -Id (Main $d2).ProcessId               # like a crash
$t = Get-Date; while (((Test-Path $d1) -or (Test-Path $d2)) -and ((Get-Date) - $t).TotalSeconds -lt 45) { Start-Sleep 1 }
T 'closed normally: browsing data deleted' (-not (Test-Path $d1)) "$([int]((Get-Date) - $t).TotalSeconds) s"
T 'crashed: browsing data deleted' (-not (Test-Path $d2))
T 'normal GhostGate profile untouched' ((Get-Content "$H\Chrome\normal-profile.txt") -eq 'keep')
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $inst -Uninstall | Out-Null
T 'uninstall removes both shortcuts' (@(Get-ChildItem "$H\Desktop", "$H\Programs" -Filter *.lnk).Count -eq 0)
[IO.Directory]::Delete("$H\Temp-$('b' * 32)")
