@echo off
rem Deadlocked Workbench launcher.
rem  - Double-click: starts the workbench (builds it first if bin\Deadlocked Workbench.exe is missing).
setlocal
set "ROOT=%~dp0"
set "EXE=%ROOT%bin\Deadlocked Workbench.exe"

if not exist "%EXE%" (
    echo Deadlocked Workbench is not built yet; building it once with cargo...
    where cargo >nul 2>nul || (echo cargo was not found: install Rust from https://rustup.rs & pause & exit /b 1)
    pushd "%ROOT%"
    cargo build --release || (popd & pause & exit /b 1)
    popd
    if not exist "%ROOT%bin" mkdir "%ROOT%bin"
    copy /y "%ROOT%target\release\rac4-workbench.exe" "%EXE%" >nul
)

start "" "%EXE%"
endlocal
