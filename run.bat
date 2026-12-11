@echo off
cd /d "%~dp0"
where pythonw >nul 2>&1
if %errorlevel% EQU 0 (
    start "" pythonw "%~dp0TorSite.pyw"
) else (
    python "%~dp0TorSite.pyw"
)
