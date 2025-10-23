@echo off
REM Compilation script for ShimCacheDatabaseParser
REM WinToolsSuite Serie 3 - Forensics Tool #22

echo ========================================
echo Building ShimCacheDatabaseParser
echo ========================================

cl.exe /nologo /W4 /EHsc /O2 /DUNICODE /D_UNICODE ^
    /Fe:ShimCacheDatabaseParser.exe ^
    ShimCacheDatabaseParser.cpp ^
    /link ^
    comctl32.lib shlwapi.lib advapi32.lib wintrust.lib user32.lib gdi32.lib shell32.lib

if %ERRORLEVEL% EQU 0 (
    echo.
    echo ========================================
    echo Build successful!
    echo Executable: ShimCacheDatabaseParser.exe
    echo ========================================
    if exist ShimCacheDatabaseParser.obj del ShimCacheDatabaseParser.obj
) else (
    echo.
    echo ========================================
    echo Build FAILED!
    echo ========================================
    exit /b 1
)
