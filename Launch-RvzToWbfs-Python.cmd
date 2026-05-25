@echo off
setlocal
where py >nul 2>nul
if %errorlevel%==0 (
    py -3 -B "%~dp0Convert-RvzToWbfs.py"
) else (
    python -B "%~dp0Convert-RvzToWbfs.py"
)
endlocal
