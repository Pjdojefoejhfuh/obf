@echo off
setlocal
chcp 65001 >nul
title LpRh Obfuscator
cd /d "%~dp0"

set "PY="
py -3 -c "import sys" >nul 2>nul && set "PY=py -3"
if not defined PY (
  python -c "import sys" >nul 2>nul && set "PY=python"
)

if not defined PY (
  echo.
  echo   Python 3 est requis et n'a pas ete trouve.
  echo   Installe-le depuis https://www.python.org/downloads/
  echo   en cochant "Add python.exe to PATH", puis relance start.bat.
  echo.
  pause
  exit /b 1
)

%PY% "%~dp0lprh.py" %*
set "RC=%ERRORLEVEL%"

if not "%RC%"=="0" (
  echo.
  echo   Fin avec le code %RC%.
)

echo.
pause
exit /b %RC%
