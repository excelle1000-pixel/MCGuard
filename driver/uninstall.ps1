#Requires -RunAsAdministrator

$ErrorActionPreference = "Continue"
& sc.exe stop MCGuardKernel 2>$null | Out-Null
& sc.exe delete MCGuardKernel 2>$null | Out-Null

$dest = Join-Path $env:SystemRoot "System32\drivers\MCGuardKernel.sys"
if (Test-Path -LiteralPath $dest) {
    Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
}

Write-Host "MCGuardKernel removed."
