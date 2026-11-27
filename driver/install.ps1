#Requires -RunAsAdministrator
param(
    [string]$Sys = (Join-Path $PSScriptRoot "bin\MCGuardKernel.sys"),
    # Matches Vanguard's Start=1 residency. Requires a signed driver + reboot.
    [switch]$SystemStart
)

$ErrorActionPreference = "Stop"
if (-not (Test-Path -LiteralPath $Sys)) {
    throw "driver not built. Run driver\build.ps1 first."
}

# The previous driver is locked while its service is running. Stop and remove
# the service before touching the file in System32.
& sc.exe stop MCGuardKernel 2>$null | Out-Null
for ($i = 0; $i -lt 20; $i++) {
    & sc.exe query MCGuardKernel 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { break }
    Start-Sleep -Milliseconds 250
}

& sc.exe delete MCGuardKernel 2>$null | Out-Null
for ($i = 0; $i -lt 20; $i++) {
    & sc.exe query MCGuardKernel 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { break }
    Start-Sleep -Milliseconds 250
}

$dest = Join-Path $env:SystemRoot "System32\drivers\MCGuardKernel.sys"
$copied = $false
for ($i = 0; $i -lt 20; $i++) {
    try {
        Copy-Item -LiteralPath $Sys -Destination $dest -Force
        $copied = $true
        break
    }
    catch {
        Start-Sleep -Milliseconds 250
    }
}
if (-not $copied) {
    throw "could not replace $dest; stop the MCGuardKernel service and retry"
}
Write-Host "installed $dest"

# ErrorControl=ignore (ErrorControl=0) mirrors Vanguard: a failed load must not
# affect boot. Start=system corresponds to SERVICE_SYSTEM_START.
$startMode = if ($SystemStart) { "system" } else { "demand" }
& sc.exe create MCGuardKernel type= kernel start= $startMode error= ignore `
    binPath= "\SystemRoot\System32\drivers\MCGuardKernel.sys" DisplayName= "MCGuard Kernel Protection" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sc create failed ($LASTEXITCODE)" }

& sc.exe start MCGuardKernel
if ($LASTEXITCODE -ne 0) {
    Write-Warning "sc start failed ($LASTEXITCODE)."
    Write-Warning "An unsigned/test driver requires test signing:"
    Write-Warning "  bcdedit /set testsigning on   (Secure Boot must be off)"
    Write-Warning "  reboot, then run this script again."
    Write-Warning "Production requires an EV certificate + Microsoft attestation signing."
}
