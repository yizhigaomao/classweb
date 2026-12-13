@echo off
chcp 936 >nul 2>&1
setlocal EnableDelayedExpansion
title class-web deployer
cd /d "%~dp0"

echo.
echo  ============================================================
echo   class-web  one-click deployer  v1.0
echo  ============================================================
echo.
echo   Steps: detect Python  /  install if missing  /  install deps
echo.

set "PY_CMD="
set "PY_OK=0"
set "INSTALLER=%TEMP%\classweb_python_installer.exe"
set "PYVER=3.11.9"

echo [1/3] Detecting Python ...

rem ---- 1) py launcher ----
py -3 -c "import sys;sys.exit(0 if sys.version_info[0]==3 and sys.version_info[1]>=8 else 1)" >nul 2>&1
if not errorlevel 1 (
    set "PY_CMD=py -3"
    set "PY_OK=1"
)

rem ---- 2) python on PATH, skipping Windows Store stub ----
if "!PY_OK!"=="0" (
    for /f "delims=" %%i in ('where python 2^>nul') do (
        if "!PY_OK!"=="0" (
            echo %%i | findstr /i /c:"WindowsApps" >nul
            if errorlevel 1 (
                "%%i" -c "import sys;sys.exit(0 if sys.version_info[0]==3 and sys.version_info[1]>=8 else 1)" >nul 2>&1
                if not errorlevel 1 (
                    set PY_CMD="%%i"
                    set "PY_OK=1"
                )
            )
        )
    )
)

if "!PY_OK!"=="1" (
    echo   Found Python: !PY_CMD!
    goto INSTALL_DEPS
)

rem ---- 3) not found: download and install ----
echo   No Python 3.8+ found. Downloading Python %PYVER% ...
set "PY_URL=https://www.python.org/ftp/python/%PYVER%/python-%PYVER%-amd64.exe"
if /i "%PROCESSOR_ARCHITECTURE%"=="x86" (
    if not defined PROCESSOR_ARCHITEW6432 (
        set "PY_URL=https://www.python.org/ftp/python/%PYVER%/python-%PYVER%.exe"
    )
)

where curl >nul 2>&1
if not errorlevel 1 (
    curl -fL --retry 2 -o "%INSTALLER%" "%PY_URL%"
) else (
    powershell -NoProfile -Command "(New-Object Net.WebClient).DownloadFile('%PY_URL%','%INSTALLER%')"
)

if not exist "%INSTALLER%" (
    echo [ERROR] Download failed. Check network, or download manually:
    echo         %PY_URL%
    goto FAIL
)

echo   Installing Python quietly for current user ...
start /wait "" "%INSTALLER%" /quiet InstallAllUsers=0 PrependPath=1 Include_test=0 Include_launcher=1 Include_pip=1
if errorlevel 1 (
    echo [ERROR] Python installer returned an error.
    goto FAIL
)

if not exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" (
    echo [ERROR] python.exe not found after install. Install Python 3.8+ manually.
    goto FAIL
)
set PY_CMD="%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
del "%INSTALLER%" >nul 2>&1
echo   Python installed.

:INSTALL_DEPS
echo [2/3] Upgrading pip ...
!PY_CMD! -m pip install --upgrade pip >nul 2>&1

echo [3/3] Installing dependencies ...
!PY_CMD! -m pip install -r "requirements.txt"
if errorlevel 1 (
    echo   Default index failed, retrying with Tsinghua mirror ...
    !PY_CMD! -m pip install -r "requirements.txt" -i https://pypi.tuna.tsinghua.edu.cn/simple
)
if errorlevel 1 (
    echo [ERROR] Dependency install failed. Check network and retry.
    goto FAIL
)

echo   Verifying imports ...
!PY_CMD! -c "import flask,flask_login,waitress,psutil,pypdf;print('  OK: all imports passed')"
if errorlevel 1 goto FAIL

echo.
echo  ============================================================
echo   Done. Run start.bat to launch, then open http://localhost:5000
echo  ============================================================
echo.
pause
exit /b 0

:FAIL
echo.
echo [FAILED] Fix the issue above and run setup.bat again.
echo.
pause
exit /b 1
