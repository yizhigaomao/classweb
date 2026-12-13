@echo off
setlocal
cd /d "%~dp0"
title Class Brush Platform - Server

rem ==========================================================
rem  PY_PICK_V1 (2026-11-28)
rem  PATH python may not be the one with flask installed; a clean
rem  interpreter dies with ModuleNotFoundError and exits 1, which is
rem  what makes Task Scheduler report 0x1.
rem  Use the py launcher instead of a hardcoded path: a Chinese user
rem  path inside a UTF-8 bat gets mis-decoded by cmd as GBK.
rem  Also log stderr (traceback) into logs\launch.log for diagnosis.
rem ==========================================================

if not exist "%~dp0logs" mkdir "%~dp0logs" >nul 2>&1
set "LOG=%~dp0logs\launch.log"
set "SKIPLOG=%~dp0logs\skip.log"
set "ERRLOG=%~dp0logs\server_err.log"

set "PY="
py -3.15 -c "import flask, flask_login, waitress" >nul 2>&1 && set "PY=py -3.15"
if not defined PY (
  py -3 -c "import flask, flask_login, waitress" >nul 2>&1 && set "PY=py -3"
)
if not defined PY (
  py -3.15 -c "import flask" >nul 2>&1 && set "PY=py -3.15"
)
if not defined PY (
  python -c "import flask, flask_login, waitress" >nul 2>&1 && set "PY=python"
)

echo.
echo ==========================================
echo     Class Brush Platform - Launcher
echo ==========================================

if not defined PY (
  echo [ERROR] No Python with flask/flask_login/waitress found.
  echo [ERROR] Install deps: py -3 -m pip install -r requirements.txt
  echo [ERROR] no usable python, flask missing >> "%LOG%"
  echo.
  pause
  exit /b 1
)

echo [1/2] Python : %PY%

rem ---- PORT_GUARD_V1 : if 5000 already serves, do not start a second one ----
rem  Probe with a socket instead of "netstat | findstr": the pipe form is
rem  unreliable across codepages/shells and silently reports success.
set "BUSY=0"
%PY% -c "import socket,sys;s=socket.socket();s.settimeout(0.4);r=s.connect_ex(('127.0.0.1',5000));s.close();sys.exit(0 if r==0 else 1)" >nul 2>&1
if not errorlevel 1 set "BUSY=1"
if "%BUSY%"=="1" (
  echo [info] Port 5000 already in use - another instance is running.
  rem  launch.log is still held open by the running server; log this elsewhere.
  echo.>> "%SKIPLOG%"
  echo ===== skip %DATE% %TIME% ^(port 5000 busy^) >> "%SKIPLOG%"
  echo.
  ping -n 4 127.0.0.1 >nul 2>&1
  exit /b 0
)

echo.>> "%LOG%"
echo ===== launch %DATE% %TIME% ===== >> "%LOG%"
echo [1/2] Python : %PY% >> "%LOG%"
%PY% --version >> "%LOG%" 2>&1

echo [2/2] Starting in MULTI-THREAD mode ...
echo [2/2] start_prod.py >> "%LOG%"
echo.
echo       Browser : http://localhost:5000
echo       Admin   : admin
echo.
echo       Close this window to STOP the server.
echo       Logs    : logs\launch.log
echo ==========================================
echo.

%PY% start_prod.py 2>> "%ERRLOG%"
if errorlevel 1 (
  echo.
  echo waitress failed, falling back to NORMAL mode ...
  echo [warn] start_prod failed, fallback app.py >> "%ERRLOG%"
  %PY% app.py 2>> "%ERRLOG%"
)

rem ---- AUTO_CLOSE_V1 : ASCII ONLY ----
rem After server exits: poll up to ~15s for a new instance listening on 5000.
rem If found, this old window was replaced by a restart -> close automatically.
rem If nobody listens (real crash / manual stop), keep pause to show the error.
set /a AC_TRIES=0
:auto_close_loop
set "LIVE=0"
%PY% -c "import socket,sys;s=socket.socket();s.settimeout(0.4);r=s.connect_ex(('127.0.0.1',5000));s.close();sys.exit(0 if r==0 else 1)" >nul 2>&1
if not errorlevel 1 set "LIVE=1"
if "%LIVE%"=="1" (
  echo.
  echo [info] New server instance detected on port 5000. Closing old window.
  echo [info] replaced by new instance >> "%LOG%"
  ping -n 2 127.0.0.1 >nul 2>&1
  exit /b 0
)
set /a AC_TRIES+=1
if %AC_TRIES% LSS 15 (
  ping -n 2 127.0.0.1 >nul 2>&1
  goto auto_close_loop
)

echo.
echo Server stopped - no listener on port 5000. See logs\launch.log
echo [ERROR] stopped, no listener on 5000 >> "%LOG%"
pause
exit /b 1
