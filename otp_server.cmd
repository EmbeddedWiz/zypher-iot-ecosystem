@echo off
REM Zypher OTA firmware server.
REM Signs the latest FreeRTOS build_tls_ble image (vMAJOR.MINOR.NNN)
REM and serves ALL signed images as a catalog. The Android app shows the
REM list and you pick the image there.
setlocal
cd /d "%~dp0"
echo Starting Zypher OTA firmware server...
echo.
python tools\tls\serve_firmware.py --sign-build --port 8080
set RC=%ERRORLEVEL%
echo.
if not "%RC%"=="0" echo Server stopped with error code %RC%. Check Python and the cryptography package.
pause
