param(
    [ValidateSet("Debug", "Release")]
    [string]$Configuration = "Release",
    [string]$OutDir = "dist2",
    [switch]$SkipOverlayDb,
    [switch]$SkipDriver,
    [switch]$ForceDriver
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
Push-Location -LiteralPath $root

try {
    $dotnetCmd = Get-Command dotnet -ErrorAction SilentlyContinue
    if ($dotnetCmd) {
        $dotnet = $dotnetCmd.Source
    }
    elseif (Test-Path -LiteralPath "$env:ProgramFiles\dotnet\dotnet.exe") {
        $dotnet = "$env:ProgramFiles\dotnet\dotnet.exe"
    }
    else {
        throw "dotnet SDK not found. Install .NET 8 SDK: https://dotnet.microsoft.com/download/dotnet/8.0"
    }

    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

    if (-not $SkipDriver) {
        $driverBuilder = Join-Path $root "driver\build.ps1"
        if (Test-Path -LiteralPath $driverBuilder) {
            Write-Host "Building kernel driver ..."
            try { & $driverBuilder | Out-Null }
            catch { Write-Warning "kernel driver build skipped: $($_.Exception.Message)" }
        }
    }

    Write-Host "Publishing launcher ..."
    & $dotnet publish "src/MCGuard.Launcher/MCGuard.Launcher.csproj" `
        -c $Configuration -r win-x64 --self-contained false -o $OutDir
    if ($LASTEXITCODE -ne 0) { throw "launcher publish failed ($LASTEXITCODE)" }

    Write-Host "Publishing guardian ..."
    & $dotnet publish "src/MCGuard.Guardian/MCGuard.Guardian.csproj" `
        -c $Configuration -r win-x64 --self-contained false -o $OutDir
    if ($LASTEXITCODE -ne 0) { throw "guardian publish failed ($LASTEXITCODE)" }

    # Use absolute literal paths: relative Test-Path misbehaves when the working
    # directory contains bracketed segments like "E:\[04] Anticheat".
    $destDir = if ([System.IO.Path]::IsPathRooted($OutDir)) { $OutDir } else { Join-Path $root $OutDir }
    Copy-Item -LiteralPath (Join-Path $root "guard.config.json") -Destination $destDir -Force <# noqa #>

    $detections = Join-Path $root "detections.json"
    if (Test-Path -LiteralPath $detections) {
        Copy-Item -LiteralPath $detections -Destination $destDir -Force <# noqa #>
    }

    $signatures = Join-Path $root "signatures.json"
    if (Test-Path -LiteralPath $signatures) {
        Copy-Item -LiteralPath $signatures -Destination $destDir -Force <# noqa #>
    }

    $overlays = Join-Path $root "overlays.json"
    if (Test-Path -LiteralPath $overlays) {
        Copy-Item -LiteralPath $overlays -Destination $destDir -Force <# noqa #>
    }

    # Discover the installed Discord/Medal builds from the uninstall registry and
    # pin their signed overlay DLL hashes. This makes overlay allowance automatic:
    # no --overlay flags at launch. Unknown versions/hashes are denied at runtime.
    $overlayDb = Join-Path $root "overlays.db.json"
    if (-not $SkipOverlayDb) {
        $overlayDbBuilder = Join-Path $root "tools\Build-OverlayDb.ps1"
        if (-not (Test-Path -LiteralPath $overlayDbBuilder)) {
            throw "overlay database builder not found: $overlayDbBuilder"
        }
        & $overlayDbBuilder -Config $overlays -OutFile $overlayDb
    }
    if (Test-Path -LiteralPath $overlayDb) {
        Copy-Item -LiteralPath $overlayDb -Destination $destDir -Force <# noqa #>
    }
    else {
        Write-Warning "overlays.db.json not found; Discord/Medal overlays will be denied."
    }

    # Ship the built kernel component and its install/status scripts. Loading is
    # deliberately not automatic: signing/HVCI/test-signing is an explicit admin
    # decision. The guardian probes the device at runtime.
    $driverSource = Join-Path $root "driver"
    $driverSys = Join-Path $driverSource "bin\MCGuardKernel.sys"
    $driverOut = Join-Path $destDir "driver"
    $driverBin = Join-Path $driverOut "bin"
    $existingDriver = Join-Path $driverBin "MCGuardKernel.sys"
    $keepSignedDriver = $false

    if ((Test-Path -LiteralPath $existingDriver) -and -not $ForceDriver) {
        $existingSig = Get-AuthenticodeSignature -LiteralPath $existingDriver -ErrorAction SilentlyContinue
        if ($existingSig.Status -eq "Valid") {
            $keepSignedDriver = $true
            Write-Host "Keeping existing signed driver (use -ForceDriver to replace): $existingDriver"
        }
    }

    if (-not $SkipDriver -and -not $keepSignedDriver -and (Test-Path -LiteralPath $driverSys)) {
        New-Item -ItemType Directory -Force -Path $driverBin | Out-Null
        Copy-Item -LiteralPath $driverSys -Destination $driverBin -Force <# noqa #>
        Write-Host "Packaged driver: $driverBin\MCGuardKernel.sys"
    }
    elseif (-not (Test-Path -LiteralPath $existingDriver)) {
        Write-Warning "MCGuardKernel.sys not packaged; dist will not contain the optional driver."
    }

    if (Test-Path -LiteralPath $driverOut) {
        foreach ($name in @("README.md", "install.ps1", "uninstall.ps1", "status.ps1")) {
            $src = Join-Path $driverSource $name
            if (Test-Path -LiteralPath $src) {
                Copy-Item -LiteralPath $src -Destination $driverOut -Force <# noqa #>
            }
        }
    }

    # Symbols and the full launch command line are useful to attackers, not
    # players. Keep them out of release artifacts.
    if ($Configuration -eq "Release") {
        Get-ChildItem -LiteralPath $destDir -Filter "*.pdb" -File -ErrorAction SilentlyContinue |
            Remove-Item -Force -ErrorAction SilentlyContinue
    }

    # Keep the integrity manifest in sync with the files we just published.
    # SelfIntegrity now refuses to launch on a mismatch, so a stale manifest
    # would otherwise make every rebuild fail closed.
    $manifestTool = Join-Path $root "tools\New-Manifest.ps1"
    if (Test-Path -LiteralPath $manifestTool) {
        & $manifestTool -Dist $destDir
    }

    Write-Host ""
    Write-Host "Done. Run: $OutDir\MCGuard.Launcher.exe"
}
finally {
    Pop-Location
}
