# Reports whether the kernel component can be used and what is missing.
# Read-only; does not change boot or security settings.

$ErrorActionPreference = "SilentlyContinue"
$driverDir = $PSScriptRoot
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$driverFile = Join-Path $env:SystemRoot "System32\drivers\MCGuardKernel.sys"
$built = Join-Path $driverDir "bin\MCGuardKernel.sys"
$svc = Get-Service -Name MCGuardKernel

$testSigning = "unknown"
try {
    $out = & bcdedit /enum "{current}" 2>$null
    if ($LASTEXITCODE -eq 0) {
        $testSigning = if ($out -match "testsigning\s+Yes") { "on" } else { "off" }
    } else {
        $testSigning = "unknown (run elevated to read bcdedit)"
    }
} catch { $testSigning = "unknown" }

$secureBoot = "unknown"
try { $secureBoot = (Confirm-SecureBootUEFI) } catch { $secureBoot = "unknown (needs elevation)" }

$hvci = "unknown"
$dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard
if ($dg) { $hvci = if ($dg.SecurityServicesRunning -contains 2) { "running" } else { "off" } }

"Admin shell        : $isAdmin"
"Built driver       : $([bool](Test-Path -LiteralPath $built))  ($built)"
"Installed driver   : $([bool](Test-Path -LiteralPath $driverFile))  ($driverFile)"
"Service installed  : $([bool]$svc)"
"Service state      : $(if ($svc) { $svc.Status } else { 'not installed' })"
"Test signing       : $testSigning"
"Secure Boot        : $secureBoot"
"HVCI / Mem. Integ. : $hvci"

if (-not (Test-Path -LiteralPath $driverFile) -or -not $svc) {
    ""
    "NEXT STEPS (elevated shell; test machine/VM strongly recommended):"
    "  1. bcdedit /set testsigning on"
    "  2. Secure Boot must be OFF for test signing."
    "  3. If HVCI is running, disable Memory Integrity (it can block test-signed drivers)."
    "  4. Reboot."
    "  5. .\install.ps1"
    "  6. sc.exe query MCGuardKernel   (expect RUNNING)"
    "  7. Start dist2\MCGuard.Launcher.exe; expect 'Kernel protection: Active'."
    ""
    "WARNING: test signing and disabling HVCI reduce platform security."
    "Production requires an EV-signed, Microsoft-attested driver."
}
elseif ($svc.Status -ne "Running") {
    ""
    "Service is installed but not running: sc.exe start MCGuardKernel"
}
else {
    ""
    "Driver is installed and running. Start the guardian; expect 'Kernel protection: Active'."
    "If it says 'Degraded', ObRegisterCallbacks was refused (signing/ELAM policy)."
}
