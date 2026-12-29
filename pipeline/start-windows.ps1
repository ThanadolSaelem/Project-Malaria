# Project-Malaria launcher for Windows 10/11 + Docker Desktop (Linux containers).
# Local llama.cpp is optional; install a Windows llama-server build and select it in Model Studio.
$ErrorActionPreference = "Stop"
$Pipeline = $PSScriptRoot
$Root = Split-Path -Parent $Pipeline
$LogDir = Join-Path $Pipeline "mac\logs"
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

$Python = Get-Command python.exe -ErrorAction SilentlyContinue
if (-not $Python) { $Python = Get-Command python -ErrorAction SilentlyContinue }
if (-not $Python) { throw "Python 3.10+ is required. Install Python and enable 'Add python.exe to PATH'." }

$Docker = Get-Command docker.exe -ErrorAction SilentlyContinue
if (-not $Docker) { $Docker = Get-Command docker -ErrorAction SilentlyContinue }
if (-not $Docker) { throw "Docker Desktop with Docker Compose v2 is required." }
& $Docker.Source info *> $null
if ($LASTEXITCODE -ne 0) { throw "Docker is not running. Start Docker Desktop, then retry." }

$EnvFile = Join-Path $Pipeline ".env"
if (-not (Test-Path $EnvFile)) {
    Copy-Item (Join-Path $Pipeline ".env.example") $EnvFile
    Write-Warning "Created pipeline\.env from the template. Add API keys and change default login credentials before exposing the service."
}

$HostInstaller = Join-Path $Pipeline "windows\install-host-bridge.ps1"
if (Test-Path $HostInstaller) {
    Write-Host "[1/2] Installing/starting Windows Computer Use Host Bridge & Floating Overlay (:8010)..." -ForegroundColor Cyan
    & $HostInstaller -Quiet
} else {
    $HealthUrl = "http://127.0.0.1:8010/healthz"
    $Health = try { Invoke-WebRequest -Uri $HealthUrl -TimeoutSec 2 -UseBasicParsing } catch { $null }
    if (-not $Health) {
        $Occupied = Get-NetTCPConnection -State Listen -LocalPort 8010 -ErrorAction SilentlyContinue
        if ($Occupied) { throw "Port 8010 is already in use by PID(s) $($Occupied.OwningProcess -join ', '). Stop the conflicting service or configure CONTROL_PORT." }
        $ControlScript = Join-Path $Pipeline "control_plane.py"
        $Stdout = Join-Path $LogDir "control-plane.stdout.log"
        $Stderr = Join-Path $LogDir "control-plane.stderr.log"
        Start-Process -FilePath $Python.Source -ArgumentList @("`"$ControlScript`"") -WorkingDirectory $Pipeline -RedirectStandardOutput $Stdout -RedirectStandardError $Stderr -WindowStyle Hidden | Out-Null
        $Ready = $false
        for ($i = 0; $i -lt 30; $i++) {
            Start-Sleep -Seconds 1
            try {
                $Health = Invoke-WebRequest -Uri $HealthUrl -TimeoutSec 2 -UseBasicParsing
                if ($Health.StatusCode -eq 200) { $Ready = $true; break }
            } catch { }
        }
        if (-not $Ready) { throw "Control Plane did not become ready. Check $Stderr and $Stdout." }
    }
}

Push-Location $Pipeline
try {
    & $Docker.Source compose -f docker-compose.yml -f docker-compose.rust.yml --profile full up -d --build
    if ($LASTEXITCODE -ne 0) { throw "Docker Compose failed with exit code $LASTEXITCODE." }
} finally {
    Pop-Location
}

Write-Host "Project-Malaria is starting at http://127.0.0.1:3000" -ForegroundColor Green
Write-Host "Configure/import local models at /models. For portability: python pipeline\portable_migrate.py --help"
Write-Host "Windows local models need a Windows-compatible llama-server.exe build and model paths on this machine."
