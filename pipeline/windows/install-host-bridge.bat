@echo off
REM Project-Malaria — One-Click Windows Host Bridge & Floating Overlay Installer
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0install-host-bridge.ps1" %*
if errorlevel 1 (
    echo.
    echo [ERROR] Installation failed. Review the error message above.
    pause
    exit /b 1
)
echo.
echo Press any key to close...
pause >nul
