<#
GhostGate Chrome launcher (Windows PowerShell 5.1+, no admin rights, no background service).

Starts a SEPARATE Chrome profile that sends its traffic through your GhostGate server, always with the required
privacy settings. Before starting it checks that the gateway answers and that no copy of that profile is already
open without those settings (Chrome would hand the new window to it and ignore the settings).
This reduces accidental unprotected launches. It is NOT network enforcement: other apps, your normal Chrome, and the
same profile started some other way can still connect directly.

Install (once, from the folder where you saved this file):
    powershell -ExecutionPolicy Bypass -File .\GhostGate-Chrome.ps1 -Install
    (a copy downloaded from your GhostGate dashboard already knows the server; otherwise add -Gateway <address>)
    -> "GhostGate Chrome" on the Desktop and in the Start menu
Use:     the "GhostGate Chrome" shortcut
Forget when closed (optional): add -Forget to the install line. You get a second shortcut, "GhostGate Chrome (forget)". Each start
         gets a new, empty profile that is deleted when you close it: history, cookies, sign-ins. Files you download stay,
         and Windows keeps some traces of its own. The normal shortcut and its profile are not changed.
Remove:  powershell -ExecutionPolicy Bypass -File "$env:LOCALAPPDATA\GhostGate\GhostGate-Chrome.ps1" -Uninstall
         add -RemoveProfile to also delete the GhostGate Chrome profile (its bookmarks, history and cookies)
#>
[CmdletBinding()]
param(
    [switch]$Install,
    [switch]$Uninstall,
    [switch]$RemoveProfile,
    [switch]$Forget,        # a new, empty profile that is deleted when Chrome closes
    [string]$Gateway,
    [ValidateRange(1, 65535)][int]$Port = 0,
    [string]$Url,
    [switch]$Check          # report only (console), never start Chrome - used by tests
)
$ErrorActionPreference = 'Stop'
$DefaultGateway = '__GG_GATEWAY__'     # filled in when downloaded from the dashboard
$DefaultPort = '__GG_PORT__'
$IconData = '__GG_ICON__'
$Home_ = Join-Path $env:LOCALAPPDATA 'GhostGate'
if ($env:GHOSTGATE_TEST_HOME) { $Home_ = $env:GHOSTGATE_TEST_HOME }              # tests only
$ProfileDir = Join-Path $Home_ 'Chrome'
if ($env:GHOSTGATE_TEST_PROFILE) { $ProfileDir = $env:GHOSTGATE_TEST_PROFILE }   # tests only
$ConfigFile = Join-Path $Home_ 'launcher.json'
$Installed = Join-Path $Home_ 'GhostGate-Chrome.ps1'
$Icon = Join-Path $Home_ 'ghostgate.ico'
$BackupDir = Join-Path $Home_ 'shortcut-backup'
$LinkName = 'GhostGate Chrome.lnk'
$DesktopDir = [Environment]::GetFolderPath('Desktop'); $ProgramsDir = [Environment]::GetFolderPath('Programs')
if ($env:GHOSTGATE_TEST_HOME) { $DesktopDir = Join-Path $Home_ 'Desktop'; $ProgramsDir = Join-Path $Home_ 'Programs' }
$Links = [ordered]@{ desktop = (Join-Path $DesktopDir $LinkName)
                     start   = (Join-Path $ProgramsDir $LinkName) }
$ForgetName = 'GhostGate Chrome (forget).lnk'
$ForgetLinks = @((Join-Path $DesktopDir $ForgetName), (Join-Path $ProgramsDir $ForgetName))
$StartPage = 'https://check.torproject.org/'

# A window with a message. With -Check it only prints, and answers No.
function Show-Message([string]$Text, [string]$Kind = 'Information', [string]$Buttons = 'OK') {
    if ($Check) { Write-Host "[$Kind] $Text"; return $(if ($Buttons -eq 'YesNo') { 'No' } else { 'OK' }) }
    Add-Type -AssemblyName System.Windows.Forms
    $owner = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true; ShowInTaskbar = $false }
    try { return [string][System.Windows.Forms.MessageBox]::Show($owner, $Text, 'GhostGate Chrome', $Buttons, $Kind) }
    finally { $owner.Dispose() }
}

# Where Windows says Chrome is, then the usual folders.
function Find-Chrome {
    foreach ($k in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe',
                   'HKLM:\Software\Microsoft\Windows\CurrentVersion\App Paths\chrome.exe') {
        try { $p = (Get-ItemProperty -Path $k -ErrorAction Stop).'(default)'; if ($p -and (Test-Path $p)) { return $p } } catch { }
    }
    foreach ($p in "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
                   "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
                   "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe") {
        if ($p -and (Test-Path $p)) { return $p }
    }
    return $null
}

# The tested GhostGate Chrome settings - the same list as CHROME_FLAGS in the dashboard (a test keeps them equal).
function Get-Flags([string]$Gw, [int]$P) {
    return @(
        "--proxy-server=`"socks5://${Gw}:$P`"",
        "--host-resolver-rules=`"MAP * ~NOTFOUND, EXCLUDE $Gw`"",
        '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
        '--disable-quic',
        '--disable-features=MediaRouter',
        '--disable-background-mode',
        '--no-first-run',
        '--no-default-browser-check'
    )
}

# What a running GhostGate Chrome's command line must contain to be trusted
function Get-RequiredMarkers([string]$Gw, [int]$P) {
    return @("socks5://${Gw}:$P", '~NOTFOUND', 'disable_non_proxied_udp', '--disable-quic', 'MediaRouter')
}

function Test-Gateway([string]$Gw, [int]$P) {
    # TCP connect + SOCKS5 greeting only - no website is contacted. Proves the proxy answers this PC,
    # not that every site works.
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $c.BeginConnect($Gw, $P, $null, $null)
        if (-not $iar.AsyncWaitHandle.WaitOne(3000)) { return 'unreachable' }
        $c.EndConnect($iar)
        $s = $c.GetStream(); $s.ReadTimeout = 3000
        $s.Write([byte[]](5, 1, 0), 0, 3)
        $buf = New-Object byte[] 2
        $n = 0
        try { $n = $s.Read($buf, 0, 2) } catch { return 'unreachable' }      # no answer in time
        if ($n -eq 2 -and $buf[0] -eq 5 -and $buf[1] -eq 0) { return 'ok' }
        return 'refused'
    } catch { return 'unreachable' } finally { $c.Close() }
}

# Which profile folder a Chrome command line uses. Empty when it names none.
function Get-UserDataDir([string]$cl) {
    # the --user-data-dir value however Chrome wrote it (quoted or not, / or \, trailing slash), as a full path
    $m = [regex]::Match($cl, '--user-data-dir=(?:"([^"]+)"|(\S+))')
    if (-not $m.Success) { return '' }
    $v = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value }
    $v = [Environment]::ExpandEnvironmentVariables($v).Replace('/', '\').TrimEnd('\')
    try { return [IO.Path]::GetFullPath($v).ToLowerInvariant() } catch { return $v.ToLowerInvariant() }
}

# Main processes of the GhostGate profile, or $null when Windows could not be asked (then we do not guess)
function Get-ProfileProcesses {
    $want = [IO.Path]::GetFullPath($ProfileDir.TrimEnd('\')).ToLowerInvariant()
    try { $all = @(Get-CimInstance Win32_Process -Filter "Name='chrome.exe'" -ErrorAction Stop) } catch { return $null }
    $mine = @()
    foreach ($p in $all) {
        $cl = [string]$p.CommandLine
        if (-not $cl) {
            # command line unreadable: cannot tell whose it is -> treat as unknown only if it is a main process
            $mine += [pscustomobject]@{ ProcessId = $p.ProcessId; CommandLine = ''; Unknown = $true }
            continue
        }
        if ($cl -match '--type=') { continue }
        if ((Get-UserDataDir $cl) -eq $want) {
            $mine += [pscustomobject]@{ ProcessId = $p.ProcessId; CommandLine = $cl; Unknown = $false }
        }
    }
    return ,$mine
}

# Deletes a one-time profile. Safety: only a folder named Temp-<32 letters/digits> directly in GhostGate's own folder, never a
# link to somewhere else, and .NET's delete does not follow links inside it. Proven: launcher-install-test.ps1
function Remove-TempProfile([string]$Dir) {
    $i = Get-Item -LiteralPath $Dir -Force -ErrorAction SilentlyContinue
    if (-not $i) { return $true }
    if ($i.Name -notmatch '^Temp-[0-9a-f]{32}$' -or $i.Parent.FullName.TrimEnd('\') -ne [IO.Path]::GetFullPath($Home_).TrimEnd('\') -or
        ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $false }
    foreach ($n in 1..20) { try { [IO.Directory]::Delete($i.FullName, $true); return $true } catch { Start-Sleep -Milliseconds 500 } }
    return $false
}

# One-time profiles that stayed behind (power cut, crash). Skips the ones a Chrome still uses or that were made just now.
function Clear-OldTempProfiles {
    foreach ($d in @(Get-ChildItem -LiteralPath $Home_ -Directory -Filter 'Temp-*' -ErrorAction SilentlyContinue)) {
        if ($d.CreationTime -gt (Get-Date).AddMinutes(-2)) { continue }
        $script:ProfileDir = $d.FullName
        $p = Get-ProfileProcesses
        if ($null -eq $p -or $p.Count) { continue }       # in use, or Windows could not say: leave it
        Remove-TempProfile $d.FullName | Out-Null
    }
}

# The server address: from the command line, else the saved file, else the value filled in at download. Safety: only
# letters, digits, dots and dashes, because it goes into Chrome's command line (untested).
function Read-Config {
    $gw = $Gateway; $pt = $Port
    # a newly downloaded launcher knows the current server: with -Install that counts, not the older saved file
    if (-not $gw -and $Install -and $DefaultGateway -notlike '__*') { $gw = $DefaultGateway }
    if (-not $gw -and (Test-Path $ConfigFile)) {
        $j = Get-Content $ConfigFile -Raw | ConvertFrom-Json
        $gw = [string]$j.gateway; if (-not $pt) { $pt = [int]$j.port }
    }
    if (-not $gw -and $DefaultGateway -notlike '__*') { $gw = $DefaultGateway }
    if (-not $pt -and $DefaultPort -notlike '__*') { $pt = [int]$DefaultPort }
    if (-not $pt) { $pt = 9050 }
    if (-not $gw) { return $null }
    if ($gw -notmatch '^[A-Za-z0-9.\-]+$') { throw "The GhostGate server address '$gw' is not valid." }
    if ($pt -lt 1 -or $pt -gt 65535) { throw "The GhostGate port '$pt' is not valid." }
    return @{ gateway = $gw; port = $pt }
}

# ------------------------------------------------------------------ install / uninstall
if ($Install) {
    $cfg = Read-Config
    if (-not $cfg) { throw 'Tell the launcher where GhostGate runs: -Install -Gateway <server address>' }
    $src = $PSCommandPath
    if (-not $src) { throw 'Run this file with -File (save it first), not by pasting it.' }
    New-Item -ItemType Directory -Force -Path $Home_, $BackupDir | Out-Null
    if ($src -ne $Installed) { Copy-Item -Force $src $Installed }
    $iconBak = Join-Path $BackupDir 'ghostgate.ico'
    if ((Test-Path $Icon) -and -not (Test-Path $iconBak) -and -not (Test-Path $ConfigFile)) {
        Copy-Item $Icon $iconBak    # an icon file that was there before (e.g. used by your own shortcut) comes back on -Uninstall
    }
    if ($IconData -notlike '__*') { [IO.File]::WriteAllBytes($Icon, [Convert]::FromBase64String($IconData)) }
    else {
        foreach ($i in (Join-Path (Split-Path $src) 'ghostgate.ico'), (Join-Path (Split-Path $src) '..\..\assets\ghostgate.ico')) {
            if (Test-Path $i) { Copy-Item -Force $i $Icon; break }
        }
    }
    @{ gateway = $cfg.gateway; port = $cfg.port } | ConvertTo-Json | Set-Content -Encoding ASCII $ConfigFile
    $sh = New-Object -ComObject WScript.Shell
    foreach ($k in $Links.Keys) {
        $l = $Links[$k]; $bak = Join-Path $BackupDir "$k.lnk"
        if ((Test-Path $l) -and -not (Test-Path $bak)) {
            $old = $sh.CreateShortcut($l)
            if ($old.Arguments -notmatch 'GhostGate-Chrome\.ps1') { Copy-Item $l $bak }   # keep the user's own shortcut once
        }
        $lnk = $sh.CreateShortcut($l)
        $lnk.TargetPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $lnk.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Installed`""
        $lnk.WorkingDirectory = $Home_
        $lnk.WindowStyle = 7
        $lnk.Description = 'Chrome through GhostGate (separate profile)'
        if (Test-Path $Icon) { $lnk.IconLocation = "$Icon,0" }
        $lnk.Save()
    }
    if ($Forget) {
        foreach ($l in $ForgetLinks) {
            $lnk = $sh.CreateShortcut($l)
            $lnk.TargetPath = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $lnk.Arguments = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Installed`" -Forget"
            $lnk.WorkingDirectory = $Home_; $lnk.WindowStyle = 7
            $lnk.Description = 'Chrome through GhostGate, browsing data deleted when closed'
            if (Test-Path $Icon) { $lnk.IconLocation = "$Icon,0" }
            $lnk.Save()
        }
        Write-Output "Forget-when-closed shortcuts: $($ForgetLinks -join ', ')"
    }
    Write-Output "Installed for GhostGate $($cfg.gateway):$($cfg.port)."
    Write-Output "Shortcuts: $($Links.Values -join ', ')"
    if (Get-ChildItem $BackupDir -ErrorAction SilentlyContinue) { Write-Output "Your previous shortcut was kept in $BackupDir and comes back on -Uninstall." }
    Write-Output "Gateway check now: $(Test-Gateway $cfg.gateway $cfg.port)"
    exit 0
}
if ($Uninstall) {
    if ($RemoveProfile) {
        $running = Get-ProfileProcesses
        if ($null -eq $running -or $running.Count) { throw 'Close GhostGate Chrome first (all its windows), then run -Uninstall -RemoveProfile again.' }
        # exactly the folder "Chrome" in GhostGate's own folder, also when the path was written with .. in it
        $isProfile = [IO.Path]::GetFullPath($ProfileDir).TrimEnd('\') -eq (Join-Path ([IO.Path]::GetFullPath($Home_)) 'Chrome')
        if (-not $isProfile) { throw "Refusing to delete '$ProfileDir': it does not look like the GhostGate Chrome profile." }
    }
    $sh = New-Object -ComObject WScript.Shell
    foreach ($k in $Links.Keys) {
        $l = $Links[$k]; $bak = Join-Path $BackupDir "$k.lnk"
        if ((Test-Path $l) -and ($sh.CreateShortcut($l).Arguments -match 'GhostGate-Chrome\.ps1')) { Remove-Item -Force $l }  # only ours
        if ((Test-Path $bak) -and -not (Test-Path $l)) { Move-Item -Force $bak $l }   # put the user's own shortcut back
    }
    foreach ($l in $ForgetLinks) {
        if ((Test-Path $l) -and ($sh.CreateShortcut($l).Arguments -match 'GhostGate-Chrome\.ps1')) { Remove-Item -Force $l }
    }
    $keepProfileDir = $ProfileDir; Clear-OldTempProfiles; $ProfileDir = $keepProfileDir
    Remove-Item -Force -ErrorAction SilentlyContinue $ConfigFile, $Installed, $Icon
    $iconBak = Join-Path $BackupDir 'ghostgate.ico'
    $iconBack = Test-Path $iconBak
    if ($iconBack) { Move-Item -Force $iconBak $Icon }    # the icon file that was there before install
    # a shortcut of the user that could not go back (a new one is in its place) stays here
    if (Get-ChildItem $BackupDir -Force -ErrorAction SilentlyContinue) { Write-Output "Your earlier shortcut was kept in $BackupDir, because there is another one in its place now." }
    elseif (Test-Path $BackupDir) { [IO.Directory]::Delete($BackupDir) }
    if ($RemoveProfile -and (Test-Path $ProfileDir)) {
        # .NET's delete removes a link itself, never what it points to (Remove-Item in Windows PowerShell can follow it).
        # With a link inside it reports an error once, although the link is gone: try again.
        $isLink = [bool]((Get-Item -LiteralPath $ProfileDir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)
        foreach ($n in 1..5) { try { [IO.Directory]::Delete($ProfileDir, -not $isLink); break } catch { Start-Sleep -Milliseconds 300 } }
    }
    $left = @($ConfigFile, $Installed) + $(if ($iconBack) { @() } else { @($Icon) }) + $(if ($RemoveProfile) { @($ProfileDir) } else { @() }) | Where-Object { Test-Path $_ }
    if ($left) { Write-Output "Could not remove (in use?): $($left -join ', ')"; exit 1 }
    if ((Test-Path $Home_) -and -not (Get-ChildItem $Home_ -Force)) { Remove-Item $Home_ }
    Write-Output ('Removed the launcher and its shortcuts' + $(if ($RemoveProfile) { ' and the GhostGate Chrome profile.' } else { '. The GhostGate Chrome profile was kept (use -RemoveProfile to delete it).' }))
    Write-Output 'If you pinned GhostGate Chrome to the taskbar, unpin it too: right-click it -> Unpin from taskbar.'
    exit 0
}

# ------------------------------------------------------------------ launch
try {
    $cfg = Read-Config
    if (-not $cfg) {
        Show-Message "GhostGate Chrome is not set up yet.`n`nRun once:  GhostGate-Chrome.ps1 -Install -Gateway <your GhostGate server address>" 'Error' | Out-Null
        exit 1
    }
    # Safety: a link can't add extra options to Chrome's command line (untested).
    if ($Url -and ($Url -notmatch '^https?://[^\s"]+$' -or $Url.EndsWith('\'))) {
        Show-Message "Not opened: only http(s) web addresses can be passed to GhostGate Chrome.`n`n$Url" 'Warning' | Out-Null
        exit 1
    }
    $chrome = Find-Chrome
    if (-not $chrome) {
        Show-Message "Google Chrome was not found on this PC.`n`nInstall Chrome, then start GhostGate Chrome again." 'Error' | Out-Null
        exit 1
    }

    if ($Forget) {
        if (-not $Check) { Clear-OldTempProfiles }
        $ProfileDir = Join-Path $Home_ ('Temp-' + [guid]::NewGuid().ToString('N'))     # never shared, so step 1 finds nothing
    }

    # 1. Already running? Chrome would hand our request to it and IGNORE the settings.
    $running = Get-ProfileProcesses
    if ($null -eq $running) {
        Show-Message "Could not check whether GhostGate Chrome is already open (Windows did not answer).`n`nClose all GhostGate Chrome windows and try again." 'Warning' | Out-Null
        exit 1
    }
    if ($running.Count) {
        $markers = Get-RequiredMarkers $cfg.gateway $cfg.port
        $unknown = @($running | Where-Object { $_.Unknown })
        $bad = @(); foreach ($p in $running) { if ($p.Unknown) { continue }; foreach ($m in $markers) { if (-not $p.CommandLine.Contains($m)) { $bad += $p; break } } }
        $mine = @($running | Where-Object { -not $_.Unknown })
        if ($bad.Count) {
            $ans = Show-Message ("GhostGate Chrome is already open WITHOUT the GhostGate privacy settings.`n`n" +
                "It was started some other way (for example a taskbar pin, a restart after an update, or a link). " +
                "That window connects DIRECTLY and shows your real address.`n`n" +
                "Close it now so GhostGate Chrome can start correctly? Your tabs are closed the normal way.") 'Warning' 'YesNo'
            if ($ans -ne 'Yes') { exit 1 }
            foreach ($p in $bad) { try { (Get-Process -Id $p.ProcessId).CloseMainWindow() | Out-Null } catch { } }
            $deadline = (Get-Date).AddSeconds(30)   # closing took ~14 s on the test VM
            do { Start-Sleep -Milliseconds 700; $still = Get-ProfileProcesses } while ($still -and @($still | Where-Object { -not $_.Unknown }).Count -and (Get-Date) -lt $deadline)
            if ($null -eq $still -or @($still | Where-Object { -not $_.Unknown }).Count) {
                Show-Message ("GhostGate Chrome is still open (or could not be checked) after 30 seconds, so nothing was started.`n`n" +
                    "It may be asking a question (for example ""Leave page?"") or have more windows open. Close all of its windows yourself " +
                    "(and exit it from the tray icon if it shows one), then start GhostGate Chrome again from its shortcut.") 'Warning' | Out-Null
                exit 1
            }
            $running = @()
        } elseif (-not $mine.Count) {
            if ($unknown.Count -and (Test-Path (Join-Path $ProfileDir 'lockfile'))) {
                Show-Message "GhostGate Chrome seems to be open, but Windows does not show how it was started, so its settings cannot be checked.`n`nClose all GhostGate Chrome windows and start it again from the GhostGate shortcut." 'Warning' | Out-Null
                exit 1
            }
            $running = @()      # unreadable processes belong to some other program; our profile is not open
        }
    }

    # 2. Gateway check (a down gateway is safe - pages fail, nothing goes direct - but say so)
    $state = Test-Gateway $cfg.gateway $cfg.port
    if ($state -ne 'ok') {
        $why = if ($state -eq 'refused') {
            "$($cfg.gateway):$($cfg.port) answered but did not accept this PC as a proxy client. Add this PC's address under Settings > Who may use the proxy in the GhostGate dashboard (or check the port number)."
        } else {
            "The GhostGate server $($cfg.gateway):$($cfg.port) does not answer. Check that the server and its ghostgate container are running."
        }
        $ans = Show-Message ("$why`n`nGhostGate Chrome never falls back to your normal connection - pages will fail to load " +
            "until GhostGate works.`n`nStart GhostGate Chrome anyway?") 'Warning' 'YesNo'
        if ($ans -ne 'Yes') { exit 1 }
    }

    # 3. Start (one pre-quoted argument string; Windows PowerShell 5.1 does not quote array items)
    $target = if ($Url) { $Url } elseif ($running.Count) { '' } else { $StartPage }
    $argLine = "--user-data-dir=`"$ProfileDir`" " + ((Get-Flags $cfg.gateway $cfg.port) -join ' ') + $(if ($target) { " `"$target`"" } else { '' })
    if ($Check) { Write-Output "[Check] gateway=$state running=$($running.Count) chrome=$chrome"; Write-Output "[Check] would run: `"$chrome`" $argLine"; exit 0 }
    if (-not $Forget) { Start-Process -FilePath $chrome -ArgumentList $argLine; exit 0 }

    # 4. Forget when closed: wait until no Chrome uses this profile any more, then delete it. If Windows can't say, wait on.
    New-Item -ItemType Directory -Force $ProfileDir | Out-Null
    Start-Process -FilePath $chrome -ArgumentList $argLine
    Start-Sleep -Seconds 5
    do {
        Start-Sleep -Seconds 2
        $left = Get-ProfileProcesses
    } while ($null -eq $left -or @($left | Where-Object { -not $_.Unknown }).Count -or (Test-Path (Join-Path $ProfileDir 'lockfile')))
    if (-not (Remove-TempProfile $ProfileDir)) {
        Show-Message "The browsing data of this GhostGate Chrome window could not be deleted yet. GhostGate deletes it the next time you start `"GhostGate Chrome (forget)`".`n`n$ProfileDir" 'Warning' | Out-Null
    }
} catch {
    Show-Message "GhostGate Chrome could not start.`n`n$($_.Exception.Message)" 'Error' | Out-Null
    exit 1
}
