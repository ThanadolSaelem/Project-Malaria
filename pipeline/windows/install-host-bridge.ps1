<#
.SYNOPSIS
    Project-Malaria — Portable Windows 10/11 Host Bridge & Floating Overlay Installer (:8010)
.DESCRIPTION
    • Dynamic path detection (works on any Windows 10/11 machine after `git clone`)
    • Optionally installs lightweight Python packages (`Pillow`, `comtypes`) for fastest
      screen capture & full Windows UI Automation (`[u1]..[uN]`) element refs
    • Compiles `pipeline\windows\overlay\MalariaOverlay.cs` into standalone native WPF
      `%LOCALAPPDATA%\Project-Malaria\MalariaOverlay.exe` using Windows' built-in
      .NET Framework 4.8 `csc.exe` (zero Visual Studio / SDK download required!)
      with SHA-256 hash caching
    • Registers a per-user Startup launcher (no Administrator elevation required)
    • Starts `control_plane.py` (:8010) and supervises `MalariaOverlay.exe` automatically
.EXAMPLE
    .\install-host-bridge.ps1
    .\install-host-bridge.ps1 -Quiet
    .\install-host-bridge.ps1 -Uninstall
#>
param(
    [switch]$Quiet,
    [switch]$Uninstall,
    [switch]$SkipAutostart,
    [switch]$NoPip
)

$ErrorActionPreference = "Stop"

$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Pipeline = Split-Path -Parent $Here
$ControlScript = Join-Path $Pipeline "control_plane.py"
$OverlaySrc = Join-Path $Here "overlay\MalariaOverlay.cs"
$OverlayCsproj = Join-Path $Here "overlay\MalariaOverlay.csproj"

$AppSupport = Join-Path $env:LOCALAPPDATA "Project-Malaria"
$LogDir = Join-Path $AppSupport "logs"
$OverlayBin = Join-Path $AppSupport "MalariaOverlay.exe"
$OverlayHashFile = Join-Path $AppSupport ".overlay-src.sha256"
$StartupDir = [Environment]::GetFolderPath("Startup")
$StartupLnk = Join-Path $StartupDir "Project-Malaria Host Bridge.lnk"
$Port = if ($env:CONTROL_PORT) { [int]$env:CONTROL_PORT } else { 8010 }

function Write-Info([string]$Msg) {
    if (-not $Quiet) {
        Write-Host $Msg
    }
}

function Stop-ExistingProcesses {
    Get-Process -Name "MalariaOverlay" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    $listeners = Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue
    if ($listeners) {
        foreach ($pidItem in ($listeners | Select-Object -ExpandProperty OwningProcess -Unique)) {
            try {
                $proc = Get-Process -Id $pidItem -ErrorAction SilentlyContinue
                if ($proc -and $proc.ProcessName -match "python") {
                    Stop-Process -Id $pidItem -Force -ErrorAction SilentlyContinue
                }
            } catch { }
        }
        Start-Sleep -Milliseconds 600
    }
}

if ($Uninstall) {
    Stop-ExistingProcesses
    if (Test-Path $StartupLnk) { Remove-Item -Force $StartupLnk -ErrorAction SilentlyContinue }
    if (Test-Path $OverlayBin) { Remove-Item -Force $OverlayBin -ErrorAction SilentlyContinue }
    if (Test-Path $OverlayHashFile) { Remove-Item -Force $OverlayHashFile -ErrorAction SilentlyContinue }
    Write-Info "[OK] Uninstalled Project-Malaria Windows Host Bridge startup entry & MalariaOverlay.exe"
    exit 0
}

# 1. Locate Python 3.10+ (and pythonw.exe for windowless background execution)
$PythonCmd = Get-Command python.exe -ErrorAction SilentlyContinue
if (-not $PythonCmd) { $PythonCmd = Get-Command python -ErrorAction SilentlyContinue }
if (-not $PythonCmd) {
    throw "Python 3.10+ is required. Install Python from https://www.python.org/downloads/ and check 'Add python.exe to PATH'."
}
$PythonExe = $PythonCmd.Source
$PythonDir = Split-Path -Parent $PythonExe
$PythonwExe = Join-Path $PythonDir "pythonw.exe"
if (-not (Test-Path $PythonwExe)) { $PythonwExe = $PythonExe }

New-Item -ItemType Directory -Force -Path $AppSupport, $LogDir | Out-Null

# 2. Optional lightweight speed packages (Pillow for JPEG + comtypes for full UIA [u1]..[uN] refs)
if (-not $NoPip) {
    $missing = @()
    foreach ($mod in @("PIL", "comtypes")) {
        & $PythonExe -c "import $mod" 2>$null
        if ($LASTEXITCODE -ne 0) {
            if ($mod -eq "PIL") { $missing += "Pillow" } else { $missing += "comtypes" }
        }
    }
    if ($missing.Count -gt 0) {
        Write-Info "     ... Installing optional Windows Computer Use speed packages ($($missing -join ', ')) ..."
        try {
            & $PythonExe -m pip install --quiet --disable-pip-version-check --user @missing 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) {
                Write-Info "     [OK] Installed $($missing -join ', ') (fast JPEG + full Windows UI Automation refs enabled)"
            } else {
                Write-Info "     [WARN] pip install skipped (offline?) — pure Win32 GDI/GDI+ fallback remains active"
            }
        } catch {
            Write-Info "     [WARN] pip install skipped — pure Win32 GDI/GDI+ fallback remains active"
        }
    }
}

# 3. Compile Native Windows WPF Floating Overlay (WDA_EXCLUDEFROMCAPTURE) via built-in .NET 4.8 csc.exe
if (Test-Path $OverlaySrc) {
    $curSha = (Get-FileHash -Path $OverlaySrc -Algorithm SHA256).Hash.ToLower()
    $prevSha = if (Test-Path $OverlayHashFile) { (Get-Content -Path $OverlayHashFile -Raw).Trim().ToLower() } else { "" }

    if ((-not (Test-Path $OverlayBin)) -or ($curSha -ne $prevSha)) {
        Write-Info "     ... Compiling Native Windows WPF Floating Overlay (WDA_EXCLUDEFROMCAPTURE) ..."
        Get-Process -Name "MalariaOverlay" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 250

        $fwDir = Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319"
        $csc = Join-Path $fwDir "csc.exe"
        $wpfDir = Join-Path $fwDir "WPF"
        $tmpExe = "$OverlayBin.tmp.exe"
        $compiled = $false

        if ((Test-Path $csc) -and (Test-Path (Join-Path $wpfDir "PresentationFramework.dll"))) {
            $cscArgs = @(
                "/nologo",
                "/target:winexe",
                "/optimize+",
                "/utf8output",
                "/out:$tmpExe",
                "/r:$(Join-Path $wpfDir 'PresentationFramework.dll')",
                "/r:$(Join-Path $wpfDir 'PresentationCore.dll')",
                "/r:$(Join-Path $wpfDir 'WindowsBase.dll')",
                "/r:$(Join-Path $fwDir 'System.Xaml.dll')",
                "/r:$(Join-Path $fwDir 'System.Net.Http.dll')",
                "/r:$(Join-Path $fwDir 'System.Web.Extensions.dll')",
                $OverlaySrc
            )
            $out = & $csc @cscArgs 2>&1
            if ($LASTEXITCODE -eq 0 -and (Test-Path $tmpExe)) {
                Move-Item -Force $tmpExe $OverlayBin
                Set-Content -Path $OverlayHashFile -Value $curSha -NoNewline
                $compiled = $true
                Write-Info "     [OK] Compiled MalariaOverlay.exe via .NET Framework 4.8 csc.exe ($OverlayBin)"
            } else {
                if (Test-Path $tmpExe) { Remove-Item -Force $tmpExe -ErrorAction SilentlyContinue }
                Write-Info "     [WARN] csc.exe compilation failed: $($out -join ' ')"
            }
        }

        if (-not $compiled) {
            $dotnet = Get-Command dotnet.exe -ErrorAction SilentlyContinue
            if ($dotnet -and (Test-Path $OverlayCsproj)) {
                $pubDir = Join-Path $AppSupport "overlay-build"
                & $dotnet.Source build $OverlayCsproj -c Release -o $pubDir --nologo 2>$null | Out-Null
                $builtExe = Join-Path $pubDir "MalariaOverlay.exe"
                if ($LASTEXITCODE -eq 0 -and (Test-Path $builtExe)) {
                    Copy-Item -Force $builtExe $OverlayBin
                    Set-Content -Path $OverlayHashFile -Value $curSha -NoNewline
                    $compiled = $true
                    Write-Info "     [OK] Compiled MalariaOverlay.exe via dotnet build ($OverlayBin)"
                }
            }
        }

        if (-not $compiled) {
            Write-Info "     [WARN] MalariaOverlay.exe could not be compiled (Windows Host Bridge still works normally)"
        }
    }
}

# 4. Register per-user Windows Startup shortcut (.lnk — Unicode-safe, zero admin elevation, no .vbs)
if (-not $SkipAutostart -and (Test-Path $StartupDir)) {
    try {
        $shell = New-Object -ComObject WScript.Shell
        $sc = $shell.CreateShortcut($StartupLnk)
        $sc.TargetPath = $PythonwExe
        $sc.Arguments = "`"$ControlScript`""
        $sc.WorkingDirectory = $Pipeline
        $sc.WindowStyle = 7
        $sc.Description = "Project-Malaria Computer Use Host Bridge & Floating Overlay"
        $sc.Save()
    } catch {
        Write-Info "     [WARN] Could not create Startup shortcut: $_"
    }
}

# 5. Restart Host Bridge (:8010) and verify live Windows Host status
Stop-ExistingProcesses

$stdoutLog = Join-Path $LogDir "control-plane.stdout.log"
$stderrLog = Join-Path $LogDir "control-plane.stderr.log"
Start-Process -FilePath $PythonExe -ArgumentList @("`"$ControlScript`"") -WorkingDirectory $Pipeline -RedirectStandardOutput $stdoutLog -RedirectStandardError $stderrLog -WindowStyle Hidden | Out-Null

$statusUrl = "http://127.0.0.1:$Port/api/computer-use/host/status"
$ready = $false
$statusJson = $null
for ($i = 0; $i -lt 25; $i++) {
    Start-Sleep -Milliseconds 500
    try {
        $resp = Invoke-WebRequest -Uri $statusUrl -TimeoutSec 2 -UseBasicParsing
        if ($resp.StatusCode -eq 200) {
            $statusJson = $resp.Content | ConvertFrom-Json
            $ready = $true
            break
        }
    } catch { }
}

if (-not $ready) {
    throw "Windows Host Bridge did not become ready on :$Port. Check $stderrLog"
}

Write-Info "[OK] Installed & started Project-Malaria Windows Host Bridge (:$Port)"
Write-Info "     Platform : $($statusJson.platform) (available=$($statusJson.available))"
Write-Info "     Python   : $PythonExe"
Write-Info "     Overlay  : $OverlayBin"
Write-Info "     Logs     : $LogDir"
if (-not $SkipAutostart) {
    Write-Info "     Startup  : $StartupLnk (auto-starts at Windows login)"
}
