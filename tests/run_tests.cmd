@echo off
rem Builds and runs host x64 unit tests (/W4 /WX + ASan) and CLI smoke checks.
rem Does NOT touch any phone or install any driver.
setlocal
if not defined EWDK set "EWDK=H:"
call "%EWDK%\BuildEnv\SetupBuildEnv.cmd" amd64 >nul 2>&1
@echo off
set "KIT=%EWDK%\Program Files\Windows Kits\10"
set "VER="
for /d %%V in ("%KIT%\Include\10.*") do set "VER=%%~nxV"
if not defined VER (
  echo ERROR: Windows Kit headers not found under "%KIT%\Include"
  exit /b 1
)
set "INCLUDE=%INCLUDE%;%KIT%\Include\%VER%\ucrt;%KIT%\Include\%VER%\um;%KIT%\Include\%VER%\shared"
set "LIB=%LIB%;%KIT%\Lib\%VER%\ucrt\x64;%KIT%\Lib\%VER%\um\x64"

for %%D in ("%~dp0..") do set "ROOT=%%~fD"
set "OUT=%ROOT%\build\test"
if not exist "%OUT%" mkdir "%OUT%"

echo === [1/2] ufs_guard_test (host x64, /W4 /WX, ASan) ===
cl /nologo /EHsc /W4 /WX /O2 /Zi /std:c++17 /permissive- /utf-8 /MT /fsanitize=address ^
 /Fo"%OUT%\\" /Fd"%OUT%\\" /Fe"%OUT%\ufs_guard_test.exe" "%ROOT%\tests\ufs_guard_test.cxx" ^
 /link /INCREMENTAL:NO || exit /b 1
"%OUT%\ufs_guard_test.exe" || exit /b 1

echo === [2/2] epiufsguardctl_x64 smoke checks ===
cl /nologo /EHsc /W4 /WX /O2 /std:c++17 /permissive- /utf-8 /MT /D_WIN32_WINNT=0x0A00 ^
 /Fo"%OUT%\\" /Fe"%OUT%\epiufsguardctl_x64.exe" "%ROOT%\src\cli\epiufsguardctl.cpp" kernel32.lib || exit /b 1

"%OUT%\epiufsguardctl_x64.exe" --help >"%OUT%\cli_out.txt" 2>&1 || exit /b 1
"%OUT%\epiufsguardctl_x64.exe" --bogus >"%OUT%\cli_out.txt" 2>&1
if not %errorlevel%==2 (
  echo FAILED: expected exit 2 for --bogus, got %errorlevel%
  exit /b 1
)

echo UFS_GUARD_HOST_TESTS_PASSED
exit /b 0
