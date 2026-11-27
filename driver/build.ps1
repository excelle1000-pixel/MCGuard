param(
    [string]$Configuration = "Release"
)

# Builds the WDM driver with the installed WDK + MSVC (no WDK MSBuild
# integration required). Output: driver/bin/MCGuardKernel.sys

$ErrorActionPreference = "Stop"
$here = $PSScriptRoot
$src = Join-Path $here "MCGuardKernel\MCGuardKernel.c"
$out = Join-Path $here "bin"
$wdk = "C:\Program Files (x86)\Windows Kits\10"
$wdkVersion = "10.0.26100.0"

$vcvars = Get-ChildItem "C:\Program Files\Microsoft Visual Studio" -Recurse -Filter vcvarsall.bat -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '\\VC\\Auxiliary\\Build\\vcvarsall\.bat$' } |
    Select-Object -First 1 -ExpandProperty FullName
if (-not $vcvars) { throw "vcvarsall.bat not found (install Visual Studio C++ tools)." }
if (-not (Test-Path -LiteralPath (Join-Path $wdk "Include\$wdkVersion\km\ntddk.h"))) {
    throw "WDK $wdkVersion headers not found under $wdk."
}

New-Item -ItemType Directory -Force -Path $out | Out-Null
$obj = Join-Path $out "MCGuardKernel.obj"
$sys = Join-Path $out "MCGuardKernel.sys"

$cmd = @"
call "$vcvars" x64
cl /nologo /c /kernel /GS- /Zl /D_AMD64_ /DAMD64 /D_WIN64 /DWIN32_LEAN_AND_MEAN /DNTDDI_VERSION=0x0A00000C /D_WIN32_WINNT=0x0A00 /I "$wdk\Include\$wdkVersion\km" /I "$wdk\Include\$wdkVersion\shared" /I "$wdk\Include\$wdkVersion\ucrt" /Fo:"$obj" "$src"
if errorlevel 1 exit /b 1
link /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /MACHINE:X64 /INTEGRITYCHECK /OUT:"$sys" /LIBPATH:"$wdk\Lib\$wdkVersion\km\x64" ntoskrnl.lib wdmsec.lib BufferOverflowK.lib "$obj"
if errorlevel 1 exit /b 1
"@

$cmdFile = Join-Path $out "build.cmd"
Set-Content -LiteralPath $cmdFile -Value $cmd -Encoding ASCII
& cmd.exe /c "`"$cmdFile`""
if ($LASTEXITCODE -ne 0) { throw "driver build failed ($LASTEXITCODE)" }

if (-not (Test-Path -LiteralPath $sys)) { throw "driver binary not produced" }
Write-Host "Built $sys"
Get-Item -LiteralPath $sys | Select-Object FullName, Length, LastWriteTime | Format-List
