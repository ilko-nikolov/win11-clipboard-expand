@echo off
setlocal
set "SELF_BAT=%~f0"

net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath $env:SELF_BAT -Verb RunAs"
    exit /b
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1"
set "RC=%errorlevel%"
echo.
if %RC% equ 0 (
    echo Done. Press Win + V to use expanded Clipboard History.
) else (
    echo Installation failed with exit code %RC%.
)
pause
exit /b %RC%
