# Builds Deadlocked Workbench, copies it to bin\ and creates Desktop and Start Menu shortcuts.
# Usage:  powershell -ExecutionPolicy Bypass -File install.ps1 [-NoBuild] [-NoShortcuts]
param([switch]$NoBuild, [switch]$NoShortcuts)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$bin = Join-Path $root 'bin'
$exe = Join-Path $bin 'Deadlocked Workbench.exe'

if (-not $NoBuild) {
    Push-Location $root
    try {
        cargo build --release
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed ($LASTEXITCODE)" }
    } finally { Pop-Location }
}
New-Item -ItemType Directory -Force $bin | Out-Null
Copy-Item (Join-Path $root 'target\release\rac4-workbench.exe') $exe -Force
Write-Host "installed $exe"

if (-not $NoShortcuts) {
    $shell = New-Object -ComObject WScript.Shell
    $places = @(
        [Environment]::GetFolderPath('Desktop'),
        (Join-Path ([Environment]::GetFolderPath('Programs')) 'Deadlocked Workbench')
    )
    foreach ($dir in $places) {
        New-Item -ItemType Directory -Force $dir | Out-Null
        $lnk = $shell.CreateShortcut((Join-Path $dir 'Deadlocked Workbench.lnk'))
        $lnk.TargetPath = $exe
        $lnk.WorkingDirectory = $bin
        $lnk.IconLocation = "$exe,0"
        $lnk.Description = 'Work the Ratchet: Deadlocked decomp: setup, progress, try loop, waves, claims'
        $lnk.Save()
        Write-Host "shortcut $($lnk.FullName)"
    }
}
