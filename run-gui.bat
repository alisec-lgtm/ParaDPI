@echo off
REM Double-click this file to open the ParaDPI window (GUI).
cd /d "%~dp0"
if not exist target\paradpi.jar (
  echo target\paradpi.jar not found. Build first: mvnw.cmd package
  pause
  exit /b 1
)
start "" javaw -jar target\paradpi.jar gui
