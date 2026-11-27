param([string]$Dist = "dist2")

# Puts dist/ into a testing "lab" mode:
#   - disables presence-only Vape rules (artifact files, vape process names)
#   - disables generic injector-process name matching
# Injection detection stays ON: unapproved module loads, JVMTI attach blocking,
# vape-module and the other structural checks.
# Run build.ps1 to restore the strict shipping configuration.

$ErrorActionPreference = "Stop"
$root = [System.IO.Path]::GetDirectoryName($PSScriptRoot)
$distPath = if ([System.IO.Path]::IsPathRooted($Dist)) { $Dist } else { Join-Path $root $Dist }

$cfg = Join-Path $distPath "guard.config.json"
$det = Join-Path $distPath "detections.json"
if (-not (Test-Path -LiteralPath $cfg)) { throw "dist not built. Run build.ps1 first." }

$j = Get-Content -LiteralPath $cfg -Raw | ConvertFrom-Json
$j.forbiddenArtifacts = @()
$j.knownCheatProcesses = @($j.knownCheatProcesses | Where-Object { $_ -notmatch '^vape' })
$j | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $cfg -Encoding UTF8

if (Test-Path -LiteralPath $det) {
    $d = Get-Content -LiteralPath $det -Raw | ConvertFrom-Json
    foreach ($rule in $d.rules) {
        if ($rule.id -in @("injector-generic", "vape-process")) {
            $rule | Add-Member -NotePropertyName enabled -NotePropertyValue $false -Force
        }
    }
    $d | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $det -Encoding UTF8
}

Write-Host "Lab mode enabled in $distPath"
Write-Host "  presence rules (vape artifacts/processes) : OFF"
Write-Host "  injection detection (modules/attach)      : ON"
Write-Host "For the test-only --allow-attach path, set MCGUARD_DEV=1 before launching."
Write-Host "Run build.ps1 to restore strict mode."
