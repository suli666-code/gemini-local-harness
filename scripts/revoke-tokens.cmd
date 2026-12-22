@echo off
chcp 65001 >nul
setlocal
for %%I in ("%~dp0..") do set "ROOT=%%~fI"
node.exe "%ROOT%\dist\cli.js" revoke-all
set "RC=%ERRORLEVEL%"
echo.
pause
exit /b %RC%
