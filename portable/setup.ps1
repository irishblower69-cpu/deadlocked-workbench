# Sets up Rac4 Workbench on this PC from the packages beside this script.
# Double-click SETUP.cmd to run it. Nothing here needs administrator rights.
#   -Dest <folder>      where the folders go (default: Desktop in your user folder, or C:\Rac4
#                       when the user name has a space or an accented letter in it)
#   -DataRoot <folder>  use this folder in place of AppData (for testing)
#   -NoShortcut         do not create shortcuts or change PATH
#   -WslName <name>     name of the small Linux system, if one has to be added
param(
    [string]$Dest = '',
    [string]$DataRoot = '',
    [switch]$NoShortcut,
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
if (-not $DataRoot -and (Get-Process 'Rac4 Workbench' -ErrorAction SilentlyContinue)) { throw 'Close Rac4 Workbench, then run this again.' }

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

if (-not $again) {
$free = (New-Object IO.DriveInfo ([IO.Path]::GetPathRoot($Dest))).AvailableFreeSpace / 1GB
if ($free -lt 25) { throw ('Not enough free space: {0:N0} GB free, 25 GB needed.' -f $free) }

# Anything already there is kept under another name, never overwritten.
foreach ($d in 'rac4-workbench', 'rac4-mcp', 'ratchet-deadlock-port', 'rac4-decomp-openrac', 'ghidra_12.1.2_PUBLIC') {
    $p = Join-Path $Dest $d
    if (Test-Path $p) {
        Rename-Item $p "$d.before-$stamp"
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
    & wsl.exe -d $name -e /bin/sh -c 'exit 0' 2>$null | Out-Null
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
rem Starts Ghidra with the Java and Python that came with Rac4 Workbench.
set "RT=%~dp0rac4-workbench\runtime"
for /d %%J in ("%RT%\jdk-*") do set "JAVA_HOME=%%J"
set "PATH=%JAVA_HOME%\bin;%RT%\Python312;%PATH%"
call "%~dp0ghidra_12.1.2_PUBLIC\ghidraRun.bat" %*
"@.Replace("`r`n", "`n").Replace("`n", "`r`n"))

# Settings. The Workbench finds the bundled Python, Git and Java itself, so only this PC's
# folders and the Linux part are written. Anything left out gets the program's own default.
$sdir = Join-Path $roaming 'rac4-workbench'
$sfile = Join-Path $sdir 'settings.json'
New-Item -ItemType Directory -Force $sdir | Out-Null
$j = $null
if (Test-Path $sfile) {
    Copy-Item $sfile "$sfile.before-$stamp"; Write-Host 'backed up your existing Workbench settings'
    if ($again) { $j = [IO.File]::ReadAllText($sfile) | ConvertFrom-Json }
}
if (-not $j) {
    $j = [pscustomobject]@{
        repo = $port; bash = "$git\bin\bash.exe"; ghidra_dir = $ghidra; sweep_dir = $tables
        log_dir = (Join-Path $local 'rac4-workbench\runs'); jobs = [Math]::Max(1, [Math]::Min(8, [Environment]::ProcessorCount)); extra_env = ''
    }
}
$own = @("$($j.extra_env)" -split "`n" | Where-Object { $_ -and $_ -notmatch '^(PATH|JAVA_HOME|EE\w+_WSL_DISTRO)=' })
$j.extra_env = (@($wslLines) + $own) -join "`n"
[IO.File]::WriteAllText($sfile, ($j | ConvertTo-Json -Depth 10))

$exe = Join-Path $wb 'bin\Rac4 Workbench.exe'
if (-not $NoShortcut) {
    $shell = New-Object -ComObject WScript.Shell
    foreach ($dir in [Environment]::GetFolderPath('Desktop'), (Join-Path ([Environment]::GetFolderPath('Programs')) 'Rac4 Workbench')) {
        New-Item -ItemType Directory -Force $dir | Out-Null
        $lnk = $shell.CreateShortcut((Join-Path $dir 'Rac4 Workbench.lnk'))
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
    Test-Step 'the US and PAL progress' { & $vpy tools\progress.py; if ($LASTEXITCODE -eq 0) { & $vpy tools\progress.py --version pal } }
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
    Write-Host 'compiled until WSL 2 works. To turn it on: enable virtualization (Intel VT-x or AMD SVM) in the' -ForegroundColor Yellow
    Write-Host 'PC''s BIOS, open PowerShell as administrator, run   wsl --install --no-distribution' -ForegroundColor Yellow
    Write-Host 'then restart and run this setup again. It keeps what is already installed.' -ForegroundColor Yellow
}
if ($bad) { Write-Host "$bad check(s) failed; see above." -ForegroundColor Red; exit 1 }
Write-Host 'Done. Start Rac4 Workbench from the shortcut on your Desktop.' -ForegroundColor Green
