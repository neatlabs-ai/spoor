# SPOOR installer for Windows. Run from the unpacked SPOOR folder:
#   powershell -ExecutionPolicy Bypass -File .\install.ps1
# Creates a private Python environment inside this folder, installs SPOOR, and
# adds a desktop shortcut. Nothing is installed system-wide and no admin is needed.
$ErrorActionPreference = "Stop"
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Here

# Find Python 3.10+ without going through cmd.exe (no quoting surprises).
# The Windows Store "python" stub fails this check harmlessly and is skipped.
function Find-Python {
    $candidates = @(@{exe = "py"; pre = @("-3")}, @{exe = "python"; pre = @()}, @{exe = "python3"; pre = @()})
    foreach ($c in $candidates) {
        if (-not (Get-Command $c.exe -ErrorAction SilentlyContinue)) { continue }
        try {
            $ok = & $c.exe @($c.pre + @("-c", "import sys; print(sys.version_info >= (3, 10))")) 2>$null
            if ($LASTEXITCODE -eq 0 -and "$ok".Trim() -eq "True") { return $c }
        } catch {}
    }
    return $null
}

$py = Find-Python
if (-not $py) {
    Write-Host "Python 3.10 or newer is needed. Install it from https://www.python.org/downloads/ (tick 'Add python.exe to PATH'), then run this again." -ForegroundColor Yellow
    exit 1
}
Write-Host ("Using " + $py.exe + " " + ($py.pre -join " ")) -ForegroundColor DarkGray
& $py.exe @($py.pre + @("-m", "venv", "$Here\.venv"))
if ($LASTEXITCODE -ne 0) { Write-Host "Could not create the Python environment." -ForegroundColor Red; exit 1 }
& "$Here\.venv\Scripts\python.exe" -m pip install --upgrade pip --quiet
& "$Here\.venv\Scripts\python.exe" -m pip install "${Here}[full]" --quiet
# make re-running this script a clean upgrade: always lay down this folder's SPOOR code
& "$Here\.venv\Scripts\python.exe" -m pip install --force-reinstall --no-deps "${Here}" --quiet
if ($LASTEXITCODE -ne 0) { Write-Host "Install failed." -ForegroundColor Red; exit 1 }

# launcher: starts the local web UI (this computer only) and opens the browser
@"
@echo off
title SPOOR - close this window to stop and wipe session results
"%~dp0.venv\Scripts\spoor.exe" serve
"@ | Set-Content -Encoding ASCII "$Here\SPOOR.bat"
@"
@echo off
"%~dp0.venv\Scripts\spoor.exe" %*
"@ | Set-Content -Encoding ASCII "$Here\spoor-cli.bat"

try {
    $ws = New-Object -ComObject WScript.Shell
    $lnk = $ws.CreateShortcut("$([Environment]::GetFolderPath('Desktop'))\SPOOR.lnk")
    $lnk.TargetPath = "$Here\SPOOR.bat"
    $lnk.WorkingDirectory = $Here
    $lnk.Description = "SPOOR - local agentic attack hunter"
    $lnk.Save()
} catch { Write-Host "Could not create a desktop shortcut; use SPOOR.bat in $Here" -ForegroundColor Yellow }

& "$Here\.venv\Scripts\spoor.exe" --version
Write-Host ""
Write-Host "SPOOR is installed in $Here" -ForegroundColor Green
Write-Host "  Web UI:   double-click SPOOR on your desktop (or SPOOR.bat)"
Write-Host "  Demo:     .\spoor-cli.bat demo --open"
Write-Host "  Hunt:     .\spoor-cli.bat hunt <log folder> --open"
Write-Host "  Help:     .\spoor-cli.bat guide"
