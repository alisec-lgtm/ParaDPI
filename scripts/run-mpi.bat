@echo off
REM Runs ParaDPI with MPJ Express on ONE Windows machine (multicore device).
REM Usage: scripts\run-mpi.bat [ranks] [pcap] [rules] [threads-per-rank]
REM Example: scripts\run-mpi.bat 4 samples\demo.pcap rules\default.rules 2
REM
REM Needs MPJ_HOME pointing to the unzipped MPJ Express folder (mpj-v0_44).
REM If MPJ_HOME is not set we try tools\mpj-v0_44 inside the project.

setlocal
if "%MPJ_HOME%"=="" set "MPJ_HOME=%~dp0..\tools\mpj-v0_44"
if not exist "%MPJ_HOME%\lib\starter.jar" (
  echo MPJ Express not found in "%MPJ_HOME%".
  echo Download mpj-v0_44.zip from https://sourceforge.net/projects/mpjexpress/files/releases/
  echo unzip it into the tools folder, or set MPJ_HOME.
  exit /b 1
)

set NP=%1
if "%NP%"=="" set NP=4
set PCAP=%2
if "%PCAP%"=="" set PCAP=samples\demo.pcap
set RULES=%3
if "%RULES%"=="" set RULES=rules\default.rules
set THREADS=%4
if "%THREADS%"=="" set THREADS=2

if not exist target\paradpi.jar (
  echo target\paradpi.jar not found. Build first: mvnw.cmd package
  exit /b 1
)

echo Starting %NP% MPI ranks (MPJ Express multicore device) ...
java -jar "%MPJ_HOME%\lib\starter.jar" -np %NP% -dev multicore -cp target\paradpi.jar com.paradpi.dist.MpiMain --pcap %PCAP% --rules %RULES% --threads %THREADS%
endlocal
