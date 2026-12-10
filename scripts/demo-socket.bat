@echo off
REM Distributed demo WITHOUT MPI: 1 master + N workers as separate processes on this PC,
REM talking over TCP sockets. Each worker opens in its own console window.
REM Usage: scripts\demo-socket.bat [workers] [pcap]
setlocal
set WORKERS=%1
if "%WORKERS%"=="" set WORKERS=2
set PCAP=%2
if "%PCAP%"=="" set PCAP=samples\demo.pcap

if not exist target\paradpi.jar (
  echo target\paradpi.jar not found. Build first: mvnw.cmd package
  exit /b 1
)

REM Workers retry for up to 30 s, so starting them first is fine.
for /L %%i in (1,1,%WORKERS%) do (
  start "ParaDPI worker %%i" cmd /k java -jar target\paradpi.jar worker --host 127.0.0.1 --port 5000
)
java -jar target\paradpi.jar master --pcap %PCAP% --rules rules\default.rules --workers %WORKERS% --port 5000 --threads 2
endlocal
