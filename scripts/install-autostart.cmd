@echo off
chcp 65001 >nul
setlocal
for %%I in ("%~dp0..") do set "ROOT=%%~fI"
if not exist "%ROOT%\dist\watcher\geminiWatcher.js" (
  echo [build] Building TypeScript...
  pushd "%ROOT%"
  call npm.cmd run build
  if errorlevel 1 (
    popd
    pause
    exit /b 1
  )
  popd
)
node.exe "%ROOT%\dist\cli.js" install-autostart
set "RC=%ERRORLEVEL%"
echo.
pause
exit /b %RC%
