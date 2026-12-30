@echo off
rem Builds, verifies (0 FP, InfVerif, Inf2Cat, inbox imports), and test-signs:
rem   build\driver\EpiUfsGuard.sys, EpiUfsGuard.inf, epiufsguard.cat, EpiUfsGuard.pdb
rem   build\arm64\epiufsguardctl.exe, epiufsguardctl.pdb
rem Set EWDK if not mounted at H:, and optionally set CERT=<SHA1> (defaults to CN=spacewar test).
setlocal
if not defined EWDK set "EWDK=H:"
set "KIT=%EWDK%\Program Files\Windows Kits\10"
set "VER="
for /d %%V in ("%KIT%\Include\10.*") do set "VER=%%~nxV"
if not defined VER (
  echo ERROR: Windows Kit not found under "%KIT%\Include"
  exit /b 1
)
set "WDF=1.33"

if not defined CERT (
  for /f "usebackq delims=" %%C in (`powershell -NoProfile -Command "$s=New-Object System.Security.Cryptography.X509Certificates.X509Store('My','CurrentUser');$s.Open('ReadOnly');$c=$s.Certificates|Where-Object{$_.HasPrivateKey -and $_.Subject -like '*spacewar test*'}|Select-Object -First 1;if($c){$c.Thumbprint};$s.Close()"`) do set "CERT=%%C"
)
if not defined CERT (
  echo ERROR: No CN=spacewar test certificate with private key found in CurrentUser\My ^(or set CERT^).
  exit /b 1
)

set "VC="
for /d %%S in ("%EWDK%\Program Files\Microsoft Visual Studio\*") do (
  for /d %%D in ("%%S\BuildTools\VC\Tools\MSVC\*") do set "VC=%%D"
)
if not defined VC (
  echo ERROR: MSVC toolset not found on %EWDK%
  exit /b 1
)

set "CL=" & set "_CL_=" & set "LINK=" & set "_LINK_=" & set "INCLUDE=" & set "LIB="
set "BIN=%VC%\bin\Hostx64\arm64"
set "HOSTBIN=%VC%\bin\Hostx64\x64"
set "PATH=%HOSTBIN%;%PATH%"
set "SIGNTOOL=%KIT%\bin\%VER%\x64\signtool.exe"
set "INF2CAT=%KIT%\bin\%VER%\x86\inf2cat.exe"
set "INFVERIF=%KIT%\Tools\%VER%\x64\infverif.exe"
for %%D in ("%~dp0.") do set "ROOT=%%~fD"
set "SRC=%ROOT%\src"
set "OUT=%ROOT%\build\driver"
set "CLIOUT=%ROOT%\build\arm64"
set "OBJ=%ROOT%\build\obj\ufs_guard_sys"
set "PKG=%OBJ%\package"
if not defined FP_CHECK set "FP_CHECK=%ROOT%\..\spacewar-sensors\tests\check_no_fp.py"

if not exist "%OUT%" mkdir "%OUT%"
if not exist "%CLIOUT%" mkdir "%CLIOUT%"
if not exist "%PKG%" mkdir "%PKG%"
del /q "%PKG%\*" "%OUT%\EpiUfsGuard.sys" "%OUT%\EpiUfsGuard.inf" "%OUT%\epiufsguard.cat" "%CLIOUT%\epiufsguardctl.exe" >nul 2>&1

set "FLAGS=/nologo /c /MP /W4 /WX /O2 /GS /Gy /Zi /utf-8 /std:c++17 /permissive- /external:W0 /D_ARM64_ /DARM64 /D_WIN64 /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 /DNTDDI_VERSION=0x0A00000C"
if /i "%~1"=="analyze" set "FLAGS=%FLAGS% /analyze /analyze:WX- /analyze:external-"

echo [1/6] Compile and link EpiUfsGuard.sys (ARM64 Release, KMDF %WDF%)
"%BIN%\cl.exe" %FLAGS% /kernel /Zc:threadSafeInit- /forceInterlockedFunctions- ^
 /DKMDF_VERSION_MAJOR=1 /DKMDF_VERSION_MINOR=33 /DPOOL_ZERO_DOWN_LEVEL_SUPPORT=0 /DDEPRECATE_DDK_FUNCTIONS=1 ^
 /external:I "%KIT%\Include\%VER%\km" /external:I "%KIT%\Include\%VER%\km\crt" /external:I "%KIT%\Include\%VER%\shared" ^
 /external:I "%KIT%\Include\wdf\kmdf\%WDF%" /external:I "%VC%\include" ^
 /Fo"%OBJ%\\" /Fd"%OBJ%\cl.pdb" "%SRC%\driver\driver.cxx" || exit /b 1

"%BIN%\link.exe" /NOLOGO /WX /MACHINE:ARM64 /DRIVER /SUBSYSTEM:NATIVE,10.00 /VERSION:10.0 /OSVERSION:10.0 /ENTRY:FxDriverEntry ^
 /INTEGRITYCHECK /NODEFAULTLIB /INCREMENTAL:NO /OPT:REF /OPT:ICF /DYNAMICBASE /NXCOMPAT /RELEASE /DEBUG ^
 /PDB:"%OUT%\EpiUfsGuard.pdb" /OUT:"%PKG%\EpiUfsGuard.sys" "%OBJ%\driver.obj" /LIBPATH:"%KIT%\Lib\%VER%\km\arm64" ^
 "%KIT%\Lib\wdf\kmdf\arm64\%WDF%\WdfLdr.lib" "%KIT%\Lib\wdf\kmdf\arm64\%WDF%\WdfDriverEntry.lib" ^
 wdmsec.lib ntoskrnl.lib hal.lib "%KIT%\Lib\%VER%\um\arm64\arm64rt.lib" BufferOverflowFastFailK.lib || exit /b 1

echo [2/6] Verify zero floating-point instructions in EpiUfsGuard.sys
"%BIN%\dumpbin.exe" /nologo /disasm:nobytes "%PKG%\EpiUfsGuard.sys" > "%OBJ%\EpiUfsGuard.asm" || exit /b 1
python "%FP_CHECK%" "%OBJ%\EpiUfsGuard.asm" || exit /b 1

echo [3/6] Compile, link, and check inbox imports of epiufsguardctl.exe (ARM64 Release)
"%BIN%\cl.exe" /nologo /c /W4 /WX /O2 /MT /Zi /utf-8 /std:c++17 /permissive- /external:W0 ^
 /D_ARM64_ /DARM64 /D_WIN64 /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 ^
 /external:I "%KIT%\Include\%VER%\ucrt" /external:I "%KIT%\Include\%VER%\um" /external:I "%KIT%\Include\%VER%\shared" /external:I "%VC%\include" ^
 /Fo"%OBJ%\epiufsguardctl.obj" /Fd"%OBJ%\ctl_cl.pdb" "%SRC%\cli\epiufsguardctl.cpp" || exit /b 1

"%BIN%\link.exe" /NOLOGO /WX /MACHINE:ARM64 /SUBSYSTEM:CONSOLE,10.00 /INCREMENTAL:NO /OPT:REF /OPT:ICF /DYNAMICBASE /NXCOMPAT /RELEASE /DEBUG ^
 /PDB:"%CLIOUT%\epiufsguardctl.pdb" /OUT:"%CLIOUT%\epiufsguardctl.exe" "%OBJ%\epiufsguardctl.obj" ^
 /LIBPATH:"%VC%\lib\arm64" /LIBPATH:"%KIT%\Lib\%VER%\ucrt\arm64" /LIBPATH:"%KIT%\Lib\%VER%\um\arm64" kernel32.lib || exit /b 1

"%BIN%\dumpbin.exe" /nologo /imports "%CLIOUT%\epiufsguardctl.exe" > "%OBJ%\epiufsguardctl_imports.txt" || exit /b 1
powershell -NoProfile -Command "$imps = @(Select-String -Path '%OBJ%\epiufsguardctl_imports.txt' -Pattern '^\s+[A-Za-z0-9_.-]+\.(dll|DLL)$' | ForEach-Object { $_.Line.Trim().ToUpperInvariant() }); Write-Host ('epiufsguardctl imports: ' + ($imps -join ', ')); if ($imps.Count -ne 1 -or $imps[0] -ne 'KERNEL32.DLL') { throw ('Unexpected imports: ' + ($imps -join ', ')) }" || exit /b 1

echo [4/6] Sign EpiUfsGuard.sys and epiufsguardctl.exe (cert %CERT%) and verify INF
"%SIGNTOOL%" sign /fd SHA256 /s My /sha1 %CERT% "%PKG%\EpiUfsGuard.sys" || exit /b 1
"%SIGNTOOL%" sign /fd SHA256 /s My /sha1 %CERT% "%CLIOUT%\epiufsguardctl.exe" || exit /b 1
copy /y "%SRC%\driver\EpiUfsGuard.inf" "%PKG%\EpiUfsGuard.inf" >nul || exit /b 1
"%INFVERIF%" /w /v "%PKG%\EpiUfsGuard.inf" || exit /b 1

echo [5/6] Generate and sign epiufsguard.cat
"%INF2CAT%" /driver:"%PKG%" /os:10_CO_ARM64,10_NI_ARM64,10_GE_ARM64 /uselocaltime || exit /b 1
"%SIGNTOOL%" sign /fd SHA256 /s My /sha1 %CERT% "%PKG%\epiufsguard.cat" || exit /b 1

echo [6/6] Copy signed package to build\driver
copy /y "%PKG%\*" "%OUT%\" >nul || exit /b 1
echo UFS_GUARD_BUILD_OK
exit /b 0
