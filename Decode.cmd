@echo off
setlocal DisableDelayedExpansion
if "%~1"=="" (
  echo Drag one .ahs file onto Decode.cmd
  pause
  exit /b 1
)
set "target=%~dpn1.decoded"
if exist "%target%" set "target=%~dpn1.decoded-%RANDOM%"
python "%~dp0AHS_Decoder.pyz" "%~f1" "%target%" --verify
if errorlevel 1 (
  echo Incomplete. Check the messages above and summary.json if available.
  pause
  exit /b 1
)
start "" "%target%\report.html"
endlocal
