# Launcher install -> re-install -> uninstall round trip in a scratch folder (never touches the real Desktop).
# Checks that a shortcut AND an icon file that existed before install come back byte-identical on -Uninstall.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests\windows\launcher-install-test.ps1 [-Launcher <path>]
param([string]$Launcher = (Join-Path $PSScriptRoot '..\..\web\static\GhostGate-Chrome.ps1'))
$ErrorActionPreference = 'Stop'
$S = (Resolve-Path $Launcher).Path
$T = Join-Path $env:TEMP ('gg-l5b-' + [guid]::NewGuid().ToString('N').Substring(0,8))
New-Item -ItemType Directory -Force "$T\Desktop", "$T\Programs" | Out-Null
$env:GHOSTGATE_TEST_HOME = $T

$origIcon = Join-Path $PSScriptRoot '..\..\assets\ghostgate.ico'
Copy-Item $origIcon "$env:GHOSTGATE_TEST_HOME\ghostgate.ico"
[IO.File]::AppendAllText("$env:GHOSTGATE_TEST_HOME\ghostgate.ico", 'USER')      # make it distinguishable
$userHash = (Get-FileHash "$env:GHOSTGATE_TEST_HOME\ghostgate.ico").Hash
$sh = New-Object -ComObject WScript.Shell
$u = $sh.CreateShortcut("$T\Desktop\GhostGate Chrome.lnk")
$u.TargetPath = 'C:\Windows\System32\notepad.exe'; $u.Arguments = '--user-own-shortcut'
$u.IconLocation = "$env:GHOSTGATE_TEST_HOME\ghostgate.ico,0"; $u.Save()
$lnkHash = (Get-FileHash "$T\Desktop\GhostGate Chrome.lnk").Hash
function Check($name, $cond) { if ($cond) { "PASS  $name" } else { "FAIL  $name"; $script:fail++ } }
$fail = 0
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $S -Install -Gateway 192.0.2.10 -Port 9050 | Out-Host
Check 'install: our shortcut on Desktop' ($sh.CreateShortcut("$T\Desktop\GhostGate Chrome.lnk").Arguments -match 'GhostGate-Chrome\.ps1')
Check 'install: Start menu shortcut' (Test-Path "$T\Programs\GhostGate Chrome.lnk")
Check 'install: user shortcut backed up' (Test-Path "$env:GHOSTGATE_TEST_HOME\shortcut-backup\desktop.lnk")
Check 'install: user icon backed up' ((Get-FileHash "$env:GHOSTGATE_TEST_HOME\shortcut-backup\ghostgate.ico").Hash -eq $userHash)
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $S -Install -Gateway 192.0.2.10 -Port 9050 | Out-Null
Check 're-install: backups untouched' ((Get-FileHash "$env:GHOSTGATE_TEST_HOME\shortcut-backup\ghostgate.ico").Hash -eq $userHash -and (Get-FileHash "$env:GHOSTGATE_TEST_HOME\shortcut-backup\desktop.lnk").Hash -eq $lnkHash)
$out = New-Item -ItemType Directory "$T\outside"; 'keep' | Set-Content "$out\file.txt"; New-Item -ItemType Directory -Force "$T\Chrome" | Out-Null
cmd /c mklink /J "$T\Chrome\link" "$out" | Out-Null
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $S -Uninstall -RemoveProfile | Out-Host
Check 'uninstall -RemoveProfile: profile gone, folder behind a link in it untouched' (-not (Test-Path "$T\Chrome") -and (Test-Path "$out\file.txt"))
Check "uninstall: exit 0" ($LASTEXITCODE -eq 0)
Check 'uninstall: user shortcut restored byte-identical' ((Get-FileHash "$T\Desktop\GhostGate Chrome.lnk").Hash -eq $lnkHash)
Check 'uninstall: user icon restored byte-identical' ((Test-Path "$env:GHOSTGATE_TEST_HOME\ghostgate.ico") -and (Get-FileHash "$env:GHOSTGATE_TEST_HOME\ghostgate.ico").Hash -eq $userHash)
Check 'uninstall: Start menu entry gone' (-not (Test-Path "$T\Programs\GhostGate Chrome.lnk"))
Check 'uninstall: no launcher/config/backup left' (-not (Test-Path "$env:GHOSTGATE_TEST_HOME\GhostGate-Chrome.ps1") -and -not (Test-Path "$env:GHOSTGATE_TEST_HOME\launcher.json") -and -not (Test-Path "$env:GHOSTGATE_TEST_HOME\shortcut-backup"))
# fresh machine: no prior icon -> icon removed on uninstall
Remove-Item -Recurse -Force $T; New-Item -ItemType Directory -Force "$T\Desktop", "$T\Programs" | Out-Null
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $S -Install -Gateway 192.0.2.10 -Port 9050 | Out-Null
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $S -Uninstall | Out-Null
Check 'fresh: uninstall exit 0, no file left' ($LASTEXITCODE -eq 0 -and -not (Get-ChildItem -Recurse -File $T))
# the user puts a new shortcut in the place of ours: it stays, and the earlier one isn't thrown away
$u = $sh.CreateShortcut("$T\Desktop\GhostGate Chrome.lnk"); $u.TargetPath = 'C:\Windows\System32\notepad.exe'; $u.Arguments = '--first'; $u.Save()
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $S -Install -Gateway 192.0.2.10 -Port 9050 | Out-Null
$u = $sh.CreateShortcut("$T\Desktop\GhostGate Chrome.lnk"); $u.TargetPath = 'C:\Windows\System32\notepad.exe'; $u.Arguments = '--second'; $u.Save()
$o = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $S -Uninstall
Check 'uninstall: new shortcut untouched, earlier one kept and named' ($sh.CreateShortcut("$T\Desktop\GhostGate Chrome.lnk").Arguments -eq '--second' -and (Test-Path "$T\shortcut-backup\desktop.lnk") -and "$o" -match 'was kept')
# a wrong port in the saved file
'{ "gateway": "192.0.2.10", "port": 99999 }' | Set-Content "$T\launcher.json"
$o = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $S -Check 2>&1
Check 'saved port out of range: refused' ("$o" -match 'not valid' -and $LASTEXITCODE -ne 0)
# a profile path that leaves GhostGate's folder with ..
New-Item -ItemType Directory -Force "$T\in", "$T\other\Chrome" | Out-Null; 'keep' | Set-Content "$T\other\Chrome\f.txt"
$env:GHOSTGATE_TEST_HOME = "$T\in"; $env:GHOSTGATE_TEST_PROFILE = "$T\in\..\other\Chrome"
$ErrorActionPreference = 'Continue'; $o = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $S -Uninstall -RemoveProfile 2>&1; $ErrorActionPreference = 'Stop'
Check 'a profile path with .. in it is never deleted' ("$o" -match 'Refusing' -and (Test-Path "$T\other\Chrome\f.txt"))
$env:GHOSTGATE_TEST_PROFILE = $null; $env:GHOSTGATE_TEST_HOME = $T
Remove-Item -Recurse -Force $T
"failures: $fail"
if ($fail) { exit 1 }
