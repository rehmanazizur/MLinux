# MLinux lightweight installer for Windows (PowerShell).
#
#   powershell -ExecutionPolicy Bypass -File install.ps1              # install
#   powershell -ExecutionPolicy Bypass -File install.ps1 -Service     # + auto-start at logon
#   powershell -ExecutionPolicy Bypass -File install.ps1 -Uninstall
#
# Fast: one venv, wheels only, a launcher on your user PATH. No admin required.
param(
    [switch]$Service,
    [switch]$Uninstall
)
$ErrorActionPreference = "Stop"

$AppHome  = Join-Path $env:LOCALAPPDATA "MLinux"
$Venv     = Join-Path $AppHome "venv"
$BinDir   = Join-Path $AppHome "bin"
$Launcher = Join-Path $BinDir "mlinux.cmd"
$SrcDir   = Split-Path -Parent $MyInvocation.MyCommand.Path
$TaskName = "MLinux Dashboard"

function Add-UserPath($dir) {
    $cur = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($cur -notlike "*$dir*") {
        [Environment]::SetEnvironmentVariable("Path", "$cur;$dir", "User")
        Write-Host "Added $dir to your user PATH (restart your terminal to pick it up)."
    }
}

if ($Uninstall) {
    Write-Host "Removing MLinux..."
    schtasks /Delete /TN $TaskName /F 2>$null | Out-Null
    if (Test-Path $AppHome) { Remove-Item -Recurse -Force $AppHome }
    Write-Host "Done. (Data in ~\.mlinux was left intact.)"
    return
}

# --- pick a Python -------------------------------------------------------
$py = (Get-Command py -ErrorAction SilentlyContinue)
if ($py) { $PyExe = "py"; $PyArgs = @("-3") }
else {
    $py = (Get-Command python -ErrorAction SilentlyContinue)
    if (-not $py) { throw "Python 3.10+ not found. Install from python.org and retry." }
    $PyExe = "python"; $PyArgs = @()
}
Write-Host "Using Python: $(& $PyExe @PyArgs --version)"

# --- create venv + install ----------------------------------------------
Write-Host "Creating virtual environment at $Venv ..."
New-Item -ItemType Directory -Force -Path $AppHome, $BinDir | Out-Null
& $PyExe @PyArgs -m venv $Venv
$VPy = Join-Path $Venv "Scripts\python.exe"
& $VPy -m pip install --quiet --upgrade pip
Write-Host "Installing MLinux and dependencies (wheels only, quick)..."
try   { & $VPy -m pip install --quiet --only-binary=:all: $SrcDir }
catch { & $VPy -m pip install --quiet $SrcDir }

# --- launcher ------------------------------------------------------------
"@echo off`r`n`"$VPy`" -m mlinux %*" | Set-Content -Encoding ascii $Launcher
Write-Host "Launcher installed: $Launcher"
Add-UserPath $BinDir

# --- optional auto-start task -------------------------------------------
if ($Service) {
    $action = "`"$VPy`" -m mlinux --host 127.0.0.1 --port 8760"
    schtasks /Create /TN $TaskName /TR $action /SC ONLOGON /F | Out-Null
    Write-Host "Scheduled task '$TaskName' created (starts MLinux at logon)."
    Start-Process $VPy -ArgumentList "-m","mlinux","--host","127.0.0.1","--port","8760" -WindowStyle Hidden
}

Write-Host ""
Write-Host "MLinux installed. Try it:"
Write-Host "  mlinux                                    # start the dashboard"
Write-Host "  mlinux --import inventory.example.yaml    # import your hosts first"
Write-Host "Then open http://127.0.0.1:8760"
