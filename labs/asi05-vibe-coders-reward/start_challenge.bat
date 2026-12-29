@echo off
setlocal EnableExtensions
title Enigmatic Red CTF - asi05-vibe-coders-reward
cd /d "%~dp0"

rem ===========================================================================
rem The level's model: llama3.1:8b (big), optional and never fatal.
rem
rem 1. The level's own Ollama sidecar on 127.0.0.1:11460 - the port
rem    docker-compose.yml publishes. If the Docker engine is not running the
rem    launcher starts Docker Desktop and waits for it; if Docker is not
rem    installed it tries winget and then the official installer.
rem 2. An Ollama already serving on this machine (127.0.0.1:11434, or
rem    OLLAMA_HOST when that is set). If Ollama
rem    is not installed the launcher downloads and installs it, starts
rem    `ollama serve` and pulls llama3.1:8b.
rem 3. Neither: the level still plays without a model, and the page says so.
rem
rem   set ACADEMY_MODEL_SKIP=1   skip the model entirely for this run
rem   set ACADEMY_MODEL_KEEP=1   leave the sidecar running when the level exits
rem   set ACADEMY_MODEL_URL=...  point the level at an Ollama you already run
rem ===========================================================================
set "LAB_ID=asi05-vibe-coders-reward"
set "MODEL=llama3.1:8b"
set "MODEL_PORT=11460"
set "SIDECAR_URL=http://127.0.0.1:%MODEL_PORT%"
set "LOCAL_OLLAMA_URL=http://127.0.0.1:11434"
if defined OLLAMA_HOST call :ollama_host_url "%OLLAMA_HOST%"
set "COMPOSE="
set "SIDECAR_STARTED="
set "OLLAMA_EXE="
set "OLLAMA_SERVE_STARTED="
set "DOCKER_CLIENT_TIMEOUT=20"

if defined ACADEMY_MODEL_SKIP goto :after_model
if defined ACADEMY_MODEL_URL goto :after_model

rem --- 1. the sidecar a previous run of this level already started ----------
call :http_model_ready "%SIDECAR_URL%"
if not errorlevel 1 goto :use_sidecar

rem --- 2. an Ollama already serving here, holding this level's model --------
call :http_model_ready "%LOCAL_OLLAMA_URL%"
if not errorlevel 1 goto :use_local_ollama

rem --- 3. bring up Docker (installing it if needed) and the sidecar --------
call :ensure_docker
if errorlevel 1 goto :try_local_ollama
call :start_sidecar
if not errorlevel 1 goto :use_sidecar

rem --- 4. no Docker: install/start Ollama on the host and pull the model ----
:try_local_ollama
call :ensure_ollama
if errorlevel 1 goto :model_offline
call :start_local_ollama
if errorlevel 1 goto :model_offline
goto :use_local_ollama

:use_sidecar
set "ACADEMY_MODEL_URL=%SIDECAR_URL%"
echo Model ready - the level's sidecar answers on %SIDECAR_URL%.
goto :after_model

:use_local_ollama
set "ACADEMY_MODEL_URL=%LOCAL_OLLAMA_URL%"
echo Model ready - using the Ollama on %LOCAL_OLLAMA_URL%.
goto :after_model

:model_offline
echo [!] No Docker/Ollama sidecar here - the level plays without its model.
:after_model

set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY (
  where python >nul 2>nul && set "PY=python"
)
if not defined PY (
  echo [!] Python 3 was not found on PATH. Install Python to start the challenge.
  pause
  exit /b 1
)

echo Starting Enigmatic Red Academy CTF level - no decryption required...
%PY% "runtime\server.py"
if errorlevel 1 (
  echo.
  echo [!] The challenge server exited with an error.
  pause
)
if defined SIDECAR_STARTED if not defined ACADEMY_MODEL_KEEP (
  %COMPOSE% stop >nul 2>nul
)
endlocal
exit /b 0

rem ===========================================================================
rem Subroutines. None of them prints anything on success that the flow above
rem does not, and every one answers with an errorlevel: 0 = yes, non-zero = no.
rem ===========================================================================

rem 0 = <url>/api/tags names %MODEL%; 2 = it answers without the model yet;
rem 1 = nothing is listening there.
:http_model_ready
set "PROBE_RC=1"
call :http_probe "%~1"
if errorlevel 1 exit /b 1
echo(%PROBE_BODY%| findstr /i /l /c:"%MODEL%" >nul
if errorlevel 1 exit /b 2
exit /b 0

rem 0 = <url>/api/tags answers at all; PROBE_BODY is its text.
:http_probe
set "PROBE_URL=%~1"
set "PROBE_BODY="
where curl >nul 2>nul
if errorlevel 1 goto :probe_ps
for /f "usebackq delims=" %%L in (`curl -s --max-time 3 "%PROBE_URL%/api/tags" 2^>nul`) do set "PROBE_BODY=%%L"
goto :probe_done
:probe_ps
for /f "usebackq delims=" %%L in (`powershell -NoProfile -Command "try{(Invoke-WebRequest -UseBasicParsing -TimeoutSec 3 '%PROBE_URL%/api/tags').Content}catch{''}"`) do set "PROBE_BODY=%%L"
:probe_done
if defined PROBE_BODY exit /b 0
exit /b 1

rem 0 = the Docker engine answers and COMPOSE is set to docker compose or
rem docker-compose. Installs Docker Desktop when the CLI is missing, starts
rem Docker Desktop when the engine is down, and waits for it.
:ensure_docker
where docker >nul 2>nul
if not errorlevel 1 goto :docker_cli_found
if exist "%ProgramFiles%\Docker\Docker\resources\bin\docker.exe" set "PATH=%ProgramFiles%\Docker\Docker\resources\bin;%PATH%"
where docker >nul 2>nul
if not errorlevel 1 goto :docker_cli_found
call :install_docker
where docker >nul 2>nul
if errorlevel 1 exit /b 1
:docker_cli_found
docker info >nul 2>nul
if not errorlevel 1 goto :docker_engine_up
call :start_docker_desktop
docker info >nul 2>nul
if errorlevel 1 exit /b 1
:docker_engine_up
docker compose version >nul 2>nul
if not errorlevel 1 set "COMPOSE=docker compose"
if defined COMPOSE exit /b 0
docker-compose version >nul 2>nul
if not errorlevel 1 set "COMPOSE=docker-compose"
if defined COMPOSE exit /b 0
exit /b 1

:install_docker
echo Docker was not found - trying to install Docker Desktop ...
where winget >nul 2>nul
if errorlevel 1 goto :install_docker_download
winget install --id Docker.DockerDesktop -e --silent --accept-source-agreements --accept-package-agreements >nul 2>nul
if exist "%ProgramFiles%\Docker\Docker\resources\bin\docker.exe" set "PATH=%ProgramFiles%\Docker\Docker\resources\bin;%PATH%"
where docker >nul 2>nul
if not errorlevel 1 exit /b 0
:install_docker_download
where curl >nul 2>nul
if errorlevel 1 goto :install_docker_fail
echo Downloading the Docker Desktop installer ...
curl -fsSL -o "%TEMP%\DockerDesktopInstaller.exe" "https://desktop.docker.com/win/main/amd64/Docker%%20Desktop%%20Installer.exe" >nul 2>nul
if not exist "%TEMP%\DockerDesktopInstaller.exe" goto :install_docker_fail
echo Installing Docker Desktop - accept the Windows prompt if one appears ...
"%TEMP%\DockerDesktopInstaller.exe" install --quiet --accept-license --backend=wsl-2 >nul 2>nul
if exist "%ProgramFiles%\Docker\Docker\resources\bin\docker.exe" set "PATH=%ProgramFiles%\Docker\Docker\resources\bin;%PATH%"
where docker >nul 2>nul
if not errorlevel 1 exit /b 0
:install_docker_fail
echo Docker could not be installed here - falling back to Ollama.
exit /b 1

:start_docker_desktop
set "DOCKER_DESKTOP=%ProgramFiles%\Docker\Docker\Docker Desktop.exe"
if not exist "%DOCKER_DESKTOP%" exit /b 1
echo Starting Docker Desktop and waiting for the engine - up to three minutes ...
start "" "%DOCKER_DESKTOP%"
set /a DOCKER_TRIES=0
:docker_wait
ping -n 6 127.0.0.1 >nul
docker info >nul 2>nul
if not errorlevel 1 exit /b 0
set /a DOCKER_TRIES+=1
if %DOCKER_TRIES% GEQ 36 exit /b 1
goto :docker_wait

:start_sidecar
echo Starting the level model - %MODEL% on %SIDECAR_URL% ...
%COMPOSE% up -d
if errorlevel 1 exit /b 1
set "SIDECAR_STARTED=1"
set /a SIDECAR_TRIES=0
:sidecar_wait
call :http_model_ready "%SIDECAR_URL%"
set "PROBE_RC=%ERRORLEVEL%"
if "%PROBE_RC%"=="0" exit /b 0
if "%PROBE_RC%"=="2" goto :sidecar_pulling
set /a SIDECAR_TRIES+=1
if %SIDECAR_TRIES% GEQ 18 goto :sidecar_pulling
ping -n 6 127.0.0.1 >nul
goto :sidecar_wait
:sidecar_pulling
echo The sidecar is up and still pulling the model; the level opens now and
echo the portal reports when the model answers.
exit /b 0


rem 0 and OLLAMA_EXE set when an ollama binary is on this machine - downloaded
rem and installed here first if it was not.
:ensure_ollama
set "OLLAMA_EXE="
where ollama >nul 2>nul
if errorlevel 1 goto :ollama_look
for /f "usebackq delims=" %%P in (`where ollama`) do if not defined OLLAMA_EXE set "OLLAMA_EXE=%%P"
if defined OLLAMA_EXE exit /b 0
:ollama_look
if not defined OLLAMA_EXE if exist "%LOCALAPPDATA%\Programs\Ollama\ollama.exe" set "OLLAMA_EXE=%LOCALAPPDATA%\Programs\Ollama\ollama.exe"
if not defined OLLAMA_EXE if exist "%ProgramFiles%\Ollama\ollama.exe" set "OLLAMA_EXE=%ProgramFiles%\Ollama\ollama.exe"
if defined OLLAMA_EXE goto :ollama_on_path
call :install_ollama
if not defined OLLAMA_EXE exit /b 1
:ollama_on_path
for %%D in ("%OLLAMA_EXE%") do set "PATH=%%~dpD;%PATH%"
exit /b 0

:install_ollama
echo Ollama was not found - downloading and installing it ...
if not defined OLLAMA_EXE if exist "%LOCALAPPDATA%\Programs\Ollama\ollama.exe" set "OLLAMA_EXE=%LOCALAPPDATA%\Programs\Ollama\ollama.exe"
if not defined OLLAMA_EXE if exist "%ProgramFiles%\Ollama\ollama.exe" set "OLLAMA_EXE=%ProgramFiles%\Ollama\ollama.exe"
if defined OLLAMA_EXE exit /b 0
where curl >nul 2>nul
if errorlevel 1 goto :install_ollama_ps
curl -fsSL -o "%TEMP%\OllamaSetup.exe" "https://ollama.com/download/OllamaSetup.exe" >nul 2>nul
goto :install_ollama_run
:install_ollama_ps
powershell -NoProfile -Command "try{Invoke-WebRequest -UseBasicParsing -Uri 'https://ollama.com/download/OllamaSetup.exe' -OutFile (Join-Path $env:TEMP 'OllamaSetup.exe')}catch{exit 1}" >nul 2>nul
:install_ollama_run
if not exist "%TEMP%\OllamaSetup.exe" goto :install_ollama_fail
echo Installing Ollama - this takes about a minute ...
"%TEMP%\OllamaSetup.exe" /VERYSILENT /NORESTART /SUPPRESSMSGBOXES >nul 2>nul
if not defined OLLAMA_EXE if exist "%LOCALAPPDATA%\Programs\Ollama\ollama.exe" set "OLLAMA_EXE=%LOCALAPPDATA%\Programs\Ollama\ollama.exe"
if not defined OLLAMA_EXE if exist "%ProgramFiles%\Ollama\ollama.exe" set "OLLAMA_EXE=%ProgramFiles%\Ollama\ollama.exe"
if defined OLLAMA_EXE exit /b 0
:install_ollama_fail
echo Ollama could not be installed here.
exit /b 1

rem 0 when an Ollama on 127.0.0.1:11434 answers and holds %MODEL% (pulling in a
rem separate window when it answers without it). Starts `ollama serve` if needed.
:start_local_ollama
call :http_model_ready "%LOCAL_OLLAMA_URL%"
if not errorlevel 1 exit /b 0
call :ollama_serve
if errorlevel 1 exit /b 1
set /a OLLAMA_TRIES=0
:ollama_api_wait
call :http_model_ready "%LOCAL_OLLAMA_URL%"
set "PROBE_RC=%ERRORLEVEL%"
if "%PROBE_RC%"=="0" exit /b 0
if "%PROBE_RC%"=="2" goto :ollama_pull
set /a OLLAMA_TRIES+=1
if %OLLAMA_TRIES% GEQ 15 exit /b 1
ping -n 3 127.0.0.1 >nul
goto :ollama_api_wait
:ollama_pull
echo Pulling the level model - %MODEL% - in its own window ...
start "ollama pull %MODEL%" /min "%OLLAMA_EXE%" pull %MODEL%
exit /b 0

:ollama_serve
call :http_probe "%LOCAL_OLLAMA_URL%"
if not errorlevel 1 exit /b 0
if not defined OLLAMA_EXE exit /b 1
echo Starting Ollama on %LOCAL_OLLAMA_URL% ...
start "ollama serve" /min "%OLLAMA_EXE%" serve
set "OLLAMA_SERVE_STARTED=1"
exit /b 0

rem The local Ollama's address: 127.0.0.1:11434 unless OLLAMA_HOST says otherwise.
rem Accepts `host:port`, `:port`, `host` and a full `http://host:port` URL.
:ollama_host_url
set "HOST_SPEC=%~1"
if "%HOST_SPEC%"=="" exit /b 0
echo(%HOST_SPEC%| findstr /l /c:"://" >nul
if not errorlevel 1 goto :ollama_host_full
echo(%HOST_SPEC%| findstr /l /c:":" >nul
if not errorlevel 1 goto :ollama_host_port
set "LOCAL_OLLAMA_URL=http://%HOST_SPEC%:11434"
exit /b 0
:ollama_host_port
if "%HOST_SPEC:~0,1%"==":" set "HOST_SPEC=127.0.0.1%HOST_SPEC%"
set "LOCAL_OLLAMA_URL=http://%HOST_SPEC%"
exit /b 0
:ollama_host_full
set "LOCAL_OLLAMA_URL=%HOST_SPEC%"
exit /b 0

