@echo off
setlocal EnableExtensions
cd /d "%~dp0.."

:menu
echo.
echo ============================================================
echo   CyberTwin Lab - quick commands (cwd: %CD%)
echo ============================================================
echo   1  Stack UP - secure (simulators, normal MODE - no attacks file)
echo   2  Stack UP - WITH attacks (docker-compose.attacks.yml merged)
echo   3  Stop attacks only (recreate 5 lab devices to normal MODE)
echo   4  Stack DOWN - stop everything ^(same as: docker compose ... down^)
echo   5  Reset demo - DELETE alerts + clear isolation ^(needs backend :8000^)
echo   6  Publish ONE MQTT attack ^(lock.main / dos^) - needs mosquitto container
echo   7  Rebuild + restart mqtt_bridge only
echo   0  Exit
echo ============================================================
set /p "_choice=Enter number: "

if "%_choice%"=="1" goto up_secure
if "%_choice%"=="2" goto up_attacks
if "%_choice%"=="3" goto stop_attacks
if "%_choice%"=="4" goto down_all
if "%_choice%"=="5" goto reset_demo
if "%_choice%"=="6" goto pub_attack
if "%_choice%"=="7" goto rebuild_bridge
if "%_choice%"=="0" goto eof
echo Unknown option.
goto menu

:up_secure
echo.
echo [1] docker compose --profile simulators up -d
docker compose --profile simulators up -d
goto menu

:up_attacks
echo.
echo [2] docker compose + attacks overlay...
docker compose -f docker-compose.yml -f docker-compose.attacks.yml --profile simulators up -d
goto menu

:stop_attacks
echo.
echo [3] Recreate lab devices without attacks file...
docker compose -f docker-compose.yml --profile simulators up -d --force-recreate iot_lock iot_lock_garage iot_cam_in iot_therm1 iot_motion
goto menu

:down_all
echo.
echo [4] docker compose --profile simulators down
docker compose --profile simulators down
goto menu

:reset_demo
echo.
echo [5] POST /demo/reset-security-state...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0reset-demo-api.ps1"
goto menu

:pub_attack
echo.
echo [6] mosquitto_pub attack payload...
docker exec cybertwin-mqtt mosquitto_pub -h 127.0.0.1 -p 1883 -t cybertwin/lock/main/state -m "{\"status\":\"Attack\",\"attack_type\":\"dos\"}"
if errorlevel 1 echo Check: docker compose up -d and container name cybertwin-mqtt
goto menu

:rebuild_bridge
echo.
echo [7] rebuild mqtt_bridge...
docker compose build mqtt_bridge
docker compose up -d mqtt_bridge
goto menu

:eof
echo Bye.
endlocal
exit /b 0
