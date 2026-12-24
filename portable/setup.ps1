# Sets up Deadlocked Workbench on this PC from the packages beside this script.
# Double-click SETUP.cmd to run it. Nothing here needs administrator rights.
#   -Dest <folder>      where the folders go (default: Desktop in your user folder, or C:\Rac4
#                       when the user name has a space or an accented letter in it)
#   -DataRoot <folder>  use this folder in place of AppData (for testing)
#   -NoShortcut         do not create shortcuts or change PATH
#   -NoDependencies     do not install what this PC is missing (WSL 2, Rust, Microsoft's C++ build tools)
#   -ListDependencies   only say what this PC has and what would be installed, then stop
#   -WslName <name>     name of the small Linux system, if one has to be added
param(
    [string]$Dest = '',
    [string]$DataRoot = '',
    [switch]$NoShortcut,
    [switch]$NoDependencies,
    [switch]$ListDependencies,
    [string]$WslName = 'rac4-workbench',
    [switch]$ForceWsl
)
$ErrorActionPreference = 'Stop'
$pk = Join-Path $PSScriptRoot 'packages'
$roaming = if ($DataRoot) { Join-Path $DataRoot 'Roaming' } else { $env:APPDATA }
$local = if ($DataRoot) { Join-Path $DataRoot 'Local' } else { $env:LOCALAPPDATA }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$tar = Join-Path $env:SystemRoot 'System32\tar.exe'
if (-not [Environment]::Is64BitOperatingSystem) { throw 'This needs 64-bit Windows.' }
if (-not (Test-Path $tar)) { throw 'This needs Windows 10 (version 1803) or newer.' }
if (-not $DataRoot -and -not $ListDependencies -and (Get-Process 'Deadlocked Workbench', 'Rac4 Workbench' -ErrorAction SilentlyContinue)) { throw 'Close the Workbench, then run this again.' }

# What the packages cannot carry, because Windows itself has to install it. Python, Git and Java are in them.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$rustUrl = 'https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe'
$vsUrl = 'https://aka.ms/vs/17/release/vs_BuildTools.exe'

function Test-Wsl {
    if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) { return $false }
    $ErrorActionPreference = 'Continue'
    & wsl.exe --version 2>$null | Out-Null  # the wsl.exe that comes with Windows fails this until WSL is installed
    $LASTEXITCODE -eq 0
}
function Test-Virtualization {
    if ((Get-CimInstance Win32_ComputerSystem).HypervisorPresent) { return $true }
    @(Get-CimInstance Win32_Processor | Where-Object VirtualizationFirmwareEnabled).Count -gt 0
}
function Test-Rust {
    $cargo = if ($env:CARGO_HOME) { Join-Path $env:CARGO_HOME 'bin\cargo.exe' } else { Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe' }
    [bool](Get-Command cargo.exe -ErrorAction SilentlyContinue) -or (Test-Path $cargo)
}
function Test-CppTools {
    $where = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path $where)) { return $false }
    [bool](& $where -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)
}
# Downloads an installer and gives its path, but only when it is the publisher's own file.
function Get-Installer([string]$url, [string]$name, [string]$sha256Url, [string]$signer) {
    $dir = Join-Path ([IO.Path]::GetTempPath()) "rac4-setup-$stamp"
    New-Item -ItemType Directory -Force $dir | Out-Null
    $file = Join-Path $dir $name
    $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest -UseBasicParsing $url -OutFile $file
    if ($sha256Url) {
        $said = (Invoke-WebRequest -UseBasicParsing $sha256Url).Content
        if ($said -is [byte[]]) { $said = [Text.Encoding]::ASCII.GetString($said) }
        if ($said.Trim().Split(' ')[0] -ne (Get-FileHash $file -Algorithm SHA256).Hash) { throw "$name does not have the checksum its publisher gives." }
    }
    if ($signer) {
        $sig = Get-AuthenticodeSignature $file
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch $signer) { throw "$name is not signed by its publisher." }
    }
    $file
}
function Install-Dependency([string]$what, [scriptblock]$do) {
    Write-Host "Installing $what ..."
    try { & $do; Write-Host "  installed $what" -ForegroundColor Green }
    catch { Write-Host "  $what was not installed: $($_.Exception.Message)" -ForegroundColor Yellow }
}

$restart = $false
$has = [ordered]@{ 'WSL 2 (for the Linux compilers)' = Test-Wsl; 'Rust (to rebuild the Workbench)' = Test-Rust; "Microsoft's C++ build tools (to rebuild the Workbench)" = Test-CppTools }
foreach ($k in $has.Keys) { Write-Host ('{0,-10}{1}' -f $(if ($has[$k]) { 'have' } else { 'missing' }), $k) }
if ($ListDependencies) {
    if (-not (Test-Virtualization)) { Write-Host 'Virtualization is off in this PC''s BIOS; WSL 2 needs it on.' }
    exit 0
}
if (-not $NoDependencies) {
    if (-not (Test-Wsl)) {
        Install-Dependency 'WSL 2 (Windows asks for permission)' {
            $p = Start-Process wsl.exe -ArgumentList '--install', '--no-distribution' -Verb RunAs -Wait -PassThru
            if ($p.ExitCode -notin 0, 3010) { throw "Windows gave code $($p.ExitCode)." }
            $script:restart = $true
        }
    }
    if (-not (Test-Rust)) {
        Install-Dependency 'Rust' {
            $f = Get-Installer $rustUrl 'rustup-init.exe' "$rustUrl.sha256" ''
            $p = Start-Process $f -ArgumentList '-y', '--profile', 'minimal' -Wait -PassThru -NoNewWindow
            if ($p.ExitCode) { throw "its installer gave code $($p.ExitCode)." }
        }
    }
    if (-not (Test-CppTools)) {
        Install-Dependency "Microsoft's C++ build tools (several GB; Windows asks for permission)" {
            $f = Get-Installer $vsUrl 'vs_BuildTools.exe' '' 'O=Microsoft Corporation'
            $p = Start-Process $f -ArgumentList '--passive', '--wait', '--norestart', '--add', 'Microsoft.VisualStudio.Workload.VCTools', '--includeRecommended' -Wait -PassThru
            if ($p.ExitCode -notin 0, 3010) { throw "its installer gave code $($p.ExitCode)." }
            if ($p.ExitCode -eq 3010) { $script:restart = $true }
        }
    }
}

# The PS2 compilers are from about 2000 and fail when their full path has a space or an accented letter.
$plain = '^[A-Za-z0-9\\:._+~-]+$'
if (-not $Dest) {
    $Dest = Join-Path $env:USERPROFILE 'Desktop'
    if ($Dest -notmatch $plain) {
        $Dest = "$env:SystemDrive\Rac4"
        Write-Host "Installing to $Dest, because the PS2 compilers cannot run from a folder with a space or an accented letter in its path, as yours has."
    }
}
$Dest = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Dest)
if ($Dest -notmatch $plain) { throw "The PS2 compilers cannot run from '$Dest'. Choose a folder without spaces or accented letters, such as D:\Rac4." }
New-Item -ItemType Directory -Force $Dest | Out-Null
$Dest = (Resolve-Path $Dest).ProviderPath
$wb = Join-Path $Dest 'rac4-workbench'
$rt = Join-Path $wb 'runtime'
$port = Join-Path $Dest 'ratchet-deadlock-port'
$ghidra = Join-Path $Dest 'ghidra_12.1.2_PUBLIC'
$userDir = if ($DataRoot) { Join-Path $DataRoot 'Home' } else { $env:USERPROFILE }
$tables = Join-Path $userDir 'rac4_iso\func_inventory'

$sums = @{}
foreach ($line in Get-Content (Join-Path $pk 'SHA256SUMS.txt')) {
    if ($line -match '^([0-9a-fA-F]{64}) +(.+)$') { $sums[$Matches[2].Trim()] = $Matches[1] }
}
if ($sums.Count -eq 0) { throw 'packages\SHA256SUMS.txt is missing or empty.' }
foreach ($name in $sums.Keys) { if (-not (Test-Path (Join-Path $pk $name))) { throw "packages\$name is missing." } }

# The same packages already set up here: keep everything and only redo the settings and checks.
$mark = Join-Path $rt 'setup-complete.txt'
$id = (Get-FileHash (Join-Path $pk 'SHA256SUMS.txt') -Algorithm SHA256).Hash
$again = (Test-Path $mark) -and ((Get-Content $mark -TotalCount 1) -eq $id) -and (Test-Path (Join-Path $port 'venv')) -and (Test-Path $ghidra)

# Port folders that were used here before: their matches are brought into the new one further down.
$olderPorts = @()
$sfile = Join-Path (Join-Path $roaming 'rac4-workbench') 'settings.json'
if (-not $again -and (Test-Path $sfile)) {
    try { $r = "$(([IO.File]::ReadAllText($sfile) | ConvertFrom-Json).repo)" } catch { $r = '' }
    if ($r) { $r = [Environment]::ExpandEnvironmentVariables($r) }
    if ($r -and $r.TrimEnd('\', '/') -ne $port -and (Test-Path -LiteralPath (Join-Path $r 'tools\progress.py'))) { $olderPorts += $r }
}

if (-not $again) {
$free = (New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($Dest))).AvailableFreeSpace / 1GB
if ($free -lt 25) { throw ('Not enough free space: {0:N0} GB free, 25 GB needed.' -f $free) }

# Anything already there is kept under another name, never overwritten.
foreach ($d in 'rac4-workbench', 'rac4-mcp', 'ratchet-deadlock-port', 'rac4-decomp-openrac', 'PS2Recomp-main', 'ghidra_12.1.2_PUBLIC') {
    $p = Join-Path $Dest $d
    if (Test-Path $p) {
        Rename-Item $p "$d.before-$stamp"
        if ($d -eq 'ratchet-deadlock-port') { $olderPorts += "$p.before-$stamp" }
        Write-Host "kept your existing $d as $d.before-$stamp"
    }
}

function Expand-Package([string]$name, [string]$to) {
    New-Item -ItemType Directory -Force $to | Out-Null
    $tmp = Join-Path $Dest "_setup-$stamp-$name"
    Write-Host "$name ..."
    try {
        Copy-Item (Join-Path $pk $name) $tmp
        if ((Get-FileHash $tmp -Algorithm SHA256).Hash -ne $sums[$name]) { throw "$name was damaged while copying. Run setup again." }
        & $tar -xf $tmp -C $to
        if ($LASTEXITCODE -ne 0) { throw "$name could not be unpacked (code $LASTEXITCODE)." }
    } finally {
        if (Test-Path $tmp) { Remove-Item $tmp -Force }
    }
}

Write-Host 'Unpacking. This takes a while: there are several hundred thousand small files.'
foreach ($name in ($sums.Keys | Sort-Object)) {
    switch -Wildcard ($name) {
        '8-runtime.zip' { Expand-Package $name $rt }
        '10-ghidra-tables.zip' {
            # The Workbench, the drafts tools and the Ghidra scripts all look for these in the user folder.
            if (Test-Path (Join-Path $tables 'us\c\main.c')) { Write-Host 'Ghidra tables: kept the ones already on this PC' }
            else { Expand-Package $name $userDir }
        }
        '9-ghidra-extensions.zip' {
            $ext = Join-Path $roaming 'ghidra\ghidra_12.1.2_PUBLIC'
            if (Test-Path (Join-Path $ext 'Extensions')) { Write-Host 'Ghidra extensions: kept the ones already on this PC' }
            else { Expand-Package $name $ext }
        }
        default { Expand-Package $name $Dest }
    }
}

Set-Content $mark $id
} else { Write-Host 'Already unpacked here: keeping your files as they are.' }

# Python: point the port folder's venv at the bundled Python.
$py = Join-Path $rt 'Python312'
$cfg = "home = $py`r`ninclude-system-site-packages = false`r`nversion = 3.12.10`r`nexecutable = $py\python.exe`r`n"
[IO.File]::WriteAllText((Join-Path $port 'venv\pyvenv.cfg'), $cfg)
$venv = Join-Path $port 'venv'
foreach ($f in 'activate', 'activate.bat') {
    $p = Join-Path $venv "Scripts\$f"
    $was = [IO.File]::ReadAllText($p)
    [IO.File]::WriteAllText($p, [regex]::Replace($was, '[A-Za-z]:\\[^''"\r\n]*\\venv(?=[''"\r\n])', $venv.Replace('$', '$$')))
}

# Some files use Sony's Linux compilers, which run through WSL.
$envLines = New-Object Collections.Generic.List[string]
$git = Join-Path $rt 'Git'
$jdk = Join-Path $rt 'jdk-25.0.5.0.3'
$machine = [Environment]::ExpandEnvironmentVariables([Environment]::GetEnvironmentVariable('Path', 'Machine'))
$wslLines = New-Object Collections.Generic.List[string]
$envLines.Add("PATH=$git\bin;$git\cmd;$git\usr\bin;$jdk\bin;$machine")
$envLines.Add("JAVA_HOME=$jdk")
$env:WSL_UTF8 = '1'
$wslOk = $false; $wslWhy = 'WSL is not installed on this PC.'
$ErrorActionPreference = 'Continue'
function Test-Distro([string]$name) {
    # The compilers write to its /tmp: a damaged disk starts, but read-only.
    & wsl.exe -d $name -e /bin/sh -c 'f=$(mktemp) && rm $f' 2>$null | Out-Null
    $LASTEXITCODE -eq 0
}
if (Get-Command wsl.exe -ErrorAction SilentlyContinue) {
    $distros = @(& wsl.exe -l -q 2>$null | ForEach-Object { $_.Trim([char]0, ' ') } | Where-Object { $_ })
    if (-not $ForceWsl -and $distros -contains 'docker-desktop' -and (Test-Distro 'docker-desktop')) {
        $wslOk = $true
        Write-Host 'Linux compilers: using Docker Desktop'
    } else {
        if ($distros -notcontains $WslName) {
            $wdir = Join-Path $local 'rac4-workbench\wsl'
            New-Item -ItemType Directory -Force $wdir | Out-Null
            $said = (& wsl.exe --import $WslName $wdir (Join-Path $rt 'alpine.tar.gz') --version 2 2>&1 | Out-String)
            if ($said -match 'HYPERV_NOT_INSTALLED|virtualization is not enabled|VM_MODE_INVALID_STATE') { $wslWhy = 'WSL 2 cannot start because virtualization is off on this PC.' }
            elseif ($said -match 'WSL_E_WSL_OPTIONAL_COMPONENT|not installed') { }
            else { $wslWhy = "The Linux part could not be added: $($said.Trim())" }
        }
        if (Test-Distro $WslName) {
            $wslOk = $true
            foreach ($v in 'EE29_01', 'EE32_040921', 'EE32_030926', 'EE296') { $wslLines.Add("${v}_WSL_DISTRO=$WslName") }
            Write-Host "Linux compilers: ready ($WslName)"
        }
    }
}
$ErrorActionPreference = 'Stop'

# Ghidra needs Java. The Workbench gives it the bundled one; this does it for a double-click.
$start = Join-Path $Dest 'Start Ghidra.cmd'
[IO.File]::WriteAllText($start, @"
@echo off
rem Starts Ghidra with the Java and Python that came with Deadlocked Workbench.
set "RT=%~dp0rac4-workbench\runtime"
for /d %%J in ("%RT%\jdk-*") do set "JAVA_HOME=%%J"
set "PATH=%JAVA_HOME%\bin;%RT%\Python312;%PATH%"
call "%~dp0ghidra_12.1.2_PUBLIC\ghidraRun.bat" %*
"@.Replace("`r`n", "`n").Replace("`n", "`r`n"))

# Settings. The Workbench finds the bundled Python, Git and Java itself, so only this PC's
# folders and the Linux part are written. Anything left out gets the program's own default.
# Settings you already had are kept; only the folders are pointed at the ones just installed.
New-Item -ItemType Directory -Force (Split-Path $sfile) | Out-Null
$j = $null
if (Test-Path $sfile) {
    Copy-Item $sfile "$sfile.before-$stamp"; Write-Host 'backed up your existing Workbench settings'
    try { $j = [IO.File]::ReadAllText($sfile) | ConvertFrom-Json } catch { Write-Host 'your settings could not be read; writing new ones' }
}
$new = [pscustomobject]@{
        repo = $port; bash = "$git\bin\bash.exe"; ghidra_dir = $ghidra; sweep_dir = $tables
        log_dir = (Join-Path $local 'rac4-workbench\runs'); jobs = [Math]::Max(1, [Math]::Min(8, [Environment]::ProcessorCount)); extra_env = ''
}
if (-not $j) { $j = $new }
foreach ($k in $new.PSObject.Properties) {
    $folder = $k.Name -in 'repo', 'bash', 'ghidra_dir', 'sweep_dir'
    if (-not $j.PSObject.Properties[$k.Name]) { $j | Add-Member $k.Name $k.Value }
    elseif ($folder -and -not $again) { $j.($k.Name) = $k.Value }
}
$own = @("$($j.extra_env)" -split "`n" | Where-Object { $_ -and $_ -notmatch '^(PATH|JAVA_HOME|EE\w+_WSL_DISTRO)=' })
$j.extra_env = (@($wslLines) + $own) -join "`n"
[IO.File]::WriteAllText($sfile, ($j | ConvertTo-Json -Depth 10))

$exe = Join-Path $wb 'bin\Deadlocked Workbench.exe'
if (-not $NoShortcut) {
    $shell = New-Object -ComObject WScript.Shell
    foreach ($dir in [Environment]::GetFolderPath('Desktop'), (Join-Path ([Environment]::GetFolderPath('Programs')) 'Deadlocked Workbench')) {
        New-Item -ItemType Directory -Force $dir | Out-Null
        $lnk = $shell.CreateShortcut((Join-Path $dir 'Deadlocked Workbench.lnk'))
        $lnk.TargetPath = $exe
        $lnk.WorkingDirectory = Split-Path $exe
        $lnk.IconLocation = "$exe,0"
        $lnk.Save()
    }
}

Write-Host ''
Write-Host 'Checking ... (the first time this takes a few minutes)'
$vpy = Join-Path $port 'venv\Scripts\python.exe'
$bad = 0
function Test-Step([string]$what, [scriptblock]$do) {
    $ErrorActionPreference = 'Continue'
    $global:LASTEXITCODE = 0
    try { $out = & $do 2>&1; $ok = ($LASTEXITCODE -eq 0) } catch { $out = $_; $ok = $false }
    if ($ok) { Write-Host "  OK      $what" -ForegroundColor Green }
    else { Write-Host "  FAILED  $what`n$($out | Select-Object -Last 5 | Out-String)" -ForegroundColor Red; $script:bad++ }
}
$oldPath = $env:PATH
Push-Location $port
try {
    foreach ($l in @($envLines) + @($wslLines)) { $k, $v = $l.Split('=', 2); Set-Item "env:$k" $v }
    Test-Step 'Python and its packages' { & $vpy -c 'import splat, rabbitizer, spimdisasm, elftools, pyghidra, capstone' }
    Test-Step 'the draft and permuter tools' { & $vpy tools\permuter.py --help; if ($LASTEXITCODE -eq 0) { & $vpy -c "import sys; sys.path.insert(0, 'tools'); import ghidra_bulk_prep as g; sys.exit(not (g.TABLES / 'main.c').is_file())" } }
    Test-Step 'Git' { & "$git\cmd\git.exe" -C $port rev-parse --git-dir }
    Test-Step 'Java for Ghidra' { & "$jdk\bin\java.exe" -version }
    if ($olderPorts) {
        Test-Step 'your matches from before, kept' { $o = & $vpy (Join-Path $wb 'keep_progress.py') --to $port --from @olderPorts; $o; $o | Out-Host }
    }
    Test-Step 'the US and PAL progress, counted again' { & $vpy tools\progress.py --write; if ($LASTEXITCODE -eq 0) { & $vpy tools\progress.py --version pal --write } }
    Test-Step 'the main PS2 compiler' { & "$git\bin\bash.exe" tools/cc.sh src/core/0011A180.c build/tmp/setup_check.o }
    Test-Step 'a compiled function against the game' { $env:RAC_VERSION = 'us'; $o = & $vpy tools\check_func.py func_0011A180 src/core/0011A180.c; $o; if ("$o" -notmatch 'MATCH') { $global:LASTEXITCODE = 1 } }
    if ($wslOk) {
        Test-Step 'the Linux PS2 compiler' {
            New-Item -ItemType Directory -Force build\tmp | Out-Null
            [IO.File]::WriteAllText("$port\build\tmp\setup_ee296.c", "int setup_check(int a) { return a + 1; }`n")
            & "$git\bin\bash.exe" tools/cc.sh build/tmp/setup_ee296.c build/tmp/setup_ee296.o '@ee296' -O2 -G0
        }
    }
} finally { Pop-Location; $env:PATH = $oldPath }

Write-Host ''
if (-not $wslOk) {
    Write-Host $wslWhy -ForegroundColor Yellow
    Write-Host 'The Workbench runs without it, but about 2,800 C files use Sony''s Linux compilers and cannot be' -ForegroundColor Yellow
    Write-Host 'compiled until WSL 2 works. If virtualization is off, turn it on in the PC''s BIOS (Intel VT-x or' -ForegroundColor Yellow
    Write-Host 'AMD SVM); no program can do that for you. Then restart and run this setup again. It installs' -ForegroundColor Yellow
    Write-Host 'WSL 2 itself and keeps what is already installed.' -ForegroundColor Yellow
}
if ($restart) { Write-Host 'Restart this PC, then run SETUP.cmd once more: it finishes the Linux compilers and keeps everything else.' -ForegroundColor Yellow }
if ($bad) { Write-Host "$bad check(s) failed; see above." -ForegroundColor Red; exit 1 }
Write-Host 'Done. Start Deadlocked Workbench from the shortcut on your Desktop.' -ForegroundColor Green
