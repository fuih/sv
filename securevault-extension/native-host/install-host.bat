@echo off
setlocal enabledelayedexpansion

REM SecureVault Native Messaging Host Installer (Windows)
REM Registers com.securevault.app for Chrome, Chromium, Brave, and Edge.

set "HOST_NAME=com.securevault.app"
set "SCRIPT_DIR=%~dp0"
set "HOST_EXE="

echo ================================================
echo   SecureVault Native Messaging Host Installer
echo ================================================
echo.

REM Auto-detect securevault-native-host.exe
if exist "%SCRIPT_DIR%securevault-native-host.exe" (
    set "HOST_EXE=%SCRIPT_DIR%securevault-native-host.exe"
) else if exist "%SCRIPT_DIR%..\..\securevault-app\src-tauri\target\release\securevault-native-host.exe" (
    for %%I in ("%SCRIPT_DIR%..\..\securevault-app\src-tauri\target\release\securevault-native-host.exe") do set "HOST_EXE=%%~fI"
) else if exist "%LOCALAPPDATA%\SecureVault\securevault-native-host.exe" (
    set "HOST_EXE=%LOCALAPPDATA%\SecureVault\securevault-native-host.exe"
)

if "%HOST_EXE%"=="" (
    set /p "HOST_EXE=Enter full path to securevault-native-host.exe: "
)

if not exist "%HOST_EXE%" (
    echo Error: "%HOST_EXE%" not found.
    echo Build it with: cargo build --release --bin securevault-native-host
    exit /b 1
)

set "EXTENSION_ID=%~1"
if "%EXTENSION_ID%"=="" (
    set /p "EXTENSION_ID=Enter your browser extension ID: "
)

if "%EXTENSION_ID%"=="" (
    echo Error: Extension ID is required.
    exit /b 1
)

set "MANIFEST_DIR=%LOCALAPPDATA%\SecureVault"
if not exist "%MANIFEST_DIR%" mkdir "%MANIFEST_DIR%"
set "MANIFEST_PATH=%MANIFEST_DIR%\%HOST_NAME%.json"

REM Escape backslashes for JSON
set "HOST_EXE_JSON=%HOST_EXE:\=\\%"

(
    echo {
    echo   "name": "%HOST_NAME%",
    echo   "description": "SecureVault Password Manager Native Messaging Host",
    echo   "path": "%HOST_EXE_JSON%",
    echo   "type": "stdio",
    echo   "allowed_origins": [
    echo     "chrome-extension://%EXTENSION_ID%/"
    echo   ]
    echo }
) > "%MANIFEST_PATH%"

echo.
echo Wrote manifest to: %MANIFEST_PATH%

REM Register for Chrome, Chromium, Brave, and Edge under HKCU
reg add "HKCU\Software\Google\Chrome\NativeMessagingHosts\%HOST_NAME%" /ve /t REG_SZ /d "%MANIFEST_PATH%" /f >nul 2>&1 && echo [OK] Registered for Google Chrome
reg add "HKCU\Software\Chromium\NativeMessagingHosts\%HOST_NAME%" /ve /t REG_SZ /d "%MANIFEST_PATH%" /f >nul 2>&1 && echo [OK] Registered for Chromium
reg add "HKCU\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\%HOST_NAME%" /ve /t REG_SZ /d "%MANIFEST_PATH%" /f >nul 2>&1 && echo [OK] Registered for Brave
reg add "HKCU\Software\Microsoft\Edge\NativeMessagingHosts\%HOST_NAME%" /ve /t REG_SZ /d "%MANIFEST_PATH%" /f >nul 2>&1 && echo [OK] Registered for Microsoft Edge

echo.
echo Installation complete! Restart your browser for changes to take effect.
endlocal
