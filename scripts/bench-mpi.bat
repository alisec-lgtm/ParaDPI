@echo off
REM MPI benchmark: runs ParaDPI with 1, 2 and 4 MPI ranks (MPJ Express multicore device).
REM Each configuration: 1 warm-up run (not counted) + RUNS measured runs, median reported,
REM results compared with the sequential engine. Rows go to results\benchmark-mpi.csv.
REM Usage: scripts\bench-mpi.bat [pcap] [rules] [threads-per-rank] [runs]
REM Example: scripts\bench-mpi.bat samples\demo.pcap rules\default.rules 2 5

setlocal
cd /d "%~dp0.."
if "%MPJ_HOME%"=="" set "MPJ_HOME=%CD%\tools\mpj-v0_44"
if not exist "%MPJ_HOME%\lib\starter.jar" (
  echo MPJ Express not found in "%MPJ_HOME%".
  echo Download mpj-v0_44.zip from https://sourceforge.net/projects/mpjexpress/files/releases/
  echo unzip it into the tools folder, or set MPJ_HOME.
  exit /b 1
)

set PCAP=%1
if "%PCAP%"=="" set PCAP=samples\demo.pcap
set RULES=%2
if "%RULES%"=="" set RULES=rules\default.rules
set THREADS=%3
if "%THREADS%"=="" set THREADS=2
set RUNS=%4
if "%RUNS%"=="" set RUNS=5
set OUT=results\benchmark-mpi.csv

if not exist target\paradpi.jar (
  echo target\paradpi.jar not found. Build first: mvnw.cmd package
  exit /b 1
)
if not exist "%PCAP%" (
  echo %PCAP% not found. Create it first: java -jar target\paradpi.jar generate --out %PCAP%
  exit /b 1
)

if exist %OUT% del %OUT%
for %%N in (1 2 4) do (
  echo.
  echo ===== %%N MPI rank^(s^) =====
  java -jar "%MPJ_HOME%\lib\starter.jar" -np %%N -dev multicore -cp target\paradpi.jar com.paradpi.dist.MpiMain --pcap %PCAP% --rules %RULES% --threads %THREADS% --runs %RUNS% --bench-csv %OUT%
)
echo.
echo MPI benchmark finished. Results: %OUT%
type %OUT%
endlocal
