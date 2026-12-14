@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
pushd "%SCRIPT_DIR%"
if errorlevel 1 exit /b 1

where py >nul 2>nul
if errorlevel 1 (
  echo Python Launcher ^(py^) not found. Install Python 3 and enable the launcher.
  goto :fail
)

echo Installing build dependencies...
py -m pip install --upgrade pip
if errorlevel 1 goto :fail
py -m pip install -r "%SCRIPT_DIR%requirements.txt"
if errorlevel 1 goto :fail

echo Building CBOM Windows Collector...
py -m PyInstaller --clean --noconfirm --onefile --name CBOM-Windows-Collector --distpath "%SCRIPT_DIR%dist" --workpath "%SCRIPT_DIR%build" --specpath "%SCRIPT_DIR%" --collect-all cryptography "%SCRIPT_DIR%windows_client.py"
if errorlevel 1 goto :fail

echo.
echo Build complete: "%SCRIPT_DIR%dist\CBOM-Windows-Collector.exe"
echo Run from a writable folder. Use --timeout and repeat --path for extra scan roots.
popd
endlocal
exit /b 0

:fail
set "BUILD_ERROR=%errorlevel%"
if "%BUILD_ERROR%"=="0" set "BUILD_ERROR=1"
popd
endlocal & exit /b %BUILD_ERROR%
