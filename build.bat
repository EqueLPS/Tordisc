@echo off
setlocal
cd /d "%~dp0"

echo [1/3] Installing / updating PyInstaller...
python -m pip install --upgrade pyinstaller
if errorlevel 1 goto :error

echo [2/3] Building dist\TorSite.exe...
python -m PyInstaller --noconfirm --clean --onefile --windowed ^
    --name TorSite ^
    --icon "%CD%\TorSite.ico" ^
    --add-data "%CD%\TorSite.ico;." ^
    --distpath dist ^
    --workpath build ^
    --specpath build ^
    TorSite.pyw
if errorlevel 1 goto :error

echo [3/3] Done.
echo Executable: %CD%\dist\TorSite.exe
echo.
echo Run the tests with:  python -m unittest discover -s tests -v
pause
exit /b 0

:error
echo Build failed.
pause
exit /b 1
