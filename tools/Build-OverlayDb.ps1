param(
    [string]$Config = "",
    [string]$OutFile = "",
    [string]$Key = $env:MCGUARD_MANIFEST_KEY
)

# Builds overlays.db.json from the installed Discord/Medal overlay binaries.
#
# Discovery source: the uninstall registry entry for each rule in overlays.json
# (DisplayName match, InstallLocation, DisplayVersion). The database pins
# id + installed version -> SHA-256 of each matching overlay DLL/injector EXE,
# but only after WinVerifyTrust says the file is trusted and its signer matches
# the rule.
#
# Anything unknown is not enrolled: a new overlay version needs a new DB entry,
# and a modified signed file will fail the hash comparison at runtime.

$ErrorActionPreference = "Stop"
$root = [System.IO.Path]::GetDirectoryName($PSScriptRoot)

if (-not $Config) { $Config = Join-Path $root "overlays.json" }
if (-not $OutFile) { $OutFile = Join-Path $root "overlays.db.json" }

if (-not (Test-Path -LiteralPath $Config)) {
    throw "overlay rules not found: $Config"
}

$rules = (Get-Content -LiteralPath $Config -Raw | ConvertFrom-Json).overlays
if (-not $rules -or @($rules).Count -eq 0) {
    throw "no overlay rules in $Config"
}

function Get-RegistryOverlayInstalls {
    $found = [System.Collections.Generic.List[object]]::new()
    $hives = @(
        [Microsoft.Win32.RegistryHive]::CurrentUser,
        [Microsoft.Win32.RegistryHive]::LocalMachine
    )
    $views = @(
        [Microsoft.Win32.RegistryView]::Registry64,
        [Microsoft.Win32.RegistryView]::Registry32
    )

    foreach ($hive in $hives) {
        foreach ($view in $views) {
            $base = $null
            $uninstall = $null
            try {
                $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
                $uninstall = $base.OpenSubKey(
                    "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
                if ($null -eq $uninstall) { continue }

                foreach ($subName in $uninstall.GetSubKeyNames()) {
                    $sub = $null
                    try {
                        $sub = $uninstall.OpenSubKey($subName)
                        if ($null -eq $sub) { continue }

                        $display = [string]$sub.GetValue("DisplayName")
                        if ([string]::IsNullOrWhiteSpace($display)) { continue }

                        $version = [string]$sub.GetValue("DisplayVersion")
                        $location = [string]$sub.GetValue("InstallLocation")

                        if ([string]::IsNullOrWhiteSpace($location)) {
                            # Display names are not file names; some contain
                            # characters Join-Path rejects. The fallback is
                            # optional, so never let it abort the registry view.
                            try {
                                $fallback = Join-Path `
                                    ([Environment]::GetFolderPath("LocalApplicationData")) `
                                    $display
                                if (Test-Path -LiteralPath $fallback) {
                                    $location = $fallback
                                }
                            }
                            catch {
                                # leave location empty; rule will be skipped later
                            }
                        }

                        $found.Add([pscustomobject]@{
                            DisplayName = $display
                            Version     = $version
                            Location    = $location
                        })
                    }
                    finally {
                        if ($sub) { $sub.Dispose() }
                    }
                }
            }
            catch {
                # one registry view can be unavailable; keep scanning the others
            }
            finally {
                if ($uninstall) { $uninstall.Dispose() }
                if ($base) { $base.Dispose() }
            }
        }
    }

    return $found
}

function Get-VersionFromPath([string]$path) {
    $match = [regex]::Match($path, '\\app-([0-9][0-9.]*)\\',
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($match.Success) { return $match.Groups[1].Value }

    $match = [regex]::Match($path, '\\recorder-([0-9][0-9.]*)\\',
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($match.Success) { return $match.Groups[1].Value }

    return $null
}

function Test-NameMatch([string]$name, $patterns) {
    foreach ($pattern in $patterns) {
        if ($name -like $pattern) { return $true }
    }
    return $false
}

$installs = @(Get-RegistryOverlayInstalls)
Write-Host "uninstall entries scanned: $($installs.Count)"
$entries = [System.Collections.Generic.List[object]]::new()

foreach ($rule in @($rules)) {
    # enabled defaults to true and may be absent.
    if ($rule.enabled -eq $false) { continue }

    if ([string]::IsNullOrWhiteSpace([string]$rule.signerContains)) {
        throw "$($rule.id): rule has no signerContains"
    }

    $registryName = [string]$rule.registryName
    if ([string]::IsNullOrWhiteSpace($registryName)) {
        $registryName = ($rule.id -replace '-overlay$', '')
    }
    if ([string]::IsNullOrWhiteSpace($registryName)) {
        throw "$($rule.id): rule has no registryName and no usable id"
    }

    $candidates = @($installs | Where-Object {
        $_.DisplayName.Equals($registryName,
            [System.StringComparison]::OrdinalIgnoreCase) -or
        $_.DisplayName.IndexOf($registryName,
            [System.StringComparison]::OrdinalIgnoreCase) -ge 0
    })

    if ($candidates.Count -eq 0) {
        Write-Host "skip $($rule.id): '$registryName' is not installed"
        continue
    }

    $exact = @($candidates | Where-Object {
        $_.DisplayName.Equals($registryName,
            [System.StringComparison]::OrdinalIgnoreCase)
    })
    $install = if ($exact.Count -gt 0) { $exact[0] } else { $candidates[0] }

    if ([string]::IsNullOrWhiteSpace($install.Version)) {
        throw "$($rule.id): registry entry has no DisplayVersion"
    }
    if ([string]::IsNullOrWhiteSpace($install.Location) -or
        -not (Test-Path -LiteralPath $install.Location)) {
        throw "$($rule.id): install location not found ($($install.Location))"
    }

    $location = [System.IO.Path]::GetFullPath($install.Location).TrimEnd('\')
    $version = $install.Version
    $files = [System.Collections.Generic.SortedDictionary[string, string]]::new(
        [System.StringComparer]::Ordinal)

    $candidates = Get-ChildItem -LiteralPath $location -Recurse -File `
        -ErrorAction SilentlyContinue | Where-Object {
            $_.Extension -in @('.dll', '.exe') -and
            ((Test-NameMatch $_.Name $rule.modulePatterns) -or
             (Test-NameMatch $_.Name $rule.processPatterns))
        }

    $appVersionDir = Join-Path $location ("app-" + $version)
    $hasAppVersionDir = Test-Path -LiteralPath $appVersionDir
    $currentDir = Join-Path $location "current"
    $hasCurrentDir = Test-Path -LiteralPath $currentDir

    foreach ($file in $candidates) {
        $pathVersion = Get-VersionFromPath $file.FullName
        if ($pathVersion -and
            -not $pathVersion.Equals($version,
                [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-Host "skip $($file.Name): path version $pathVersion != installed $version"
            continue
        }

        $isProcess = Test-NameMatch $file.Name $rule.processPatterns
        if ($isProcess) {
            if ($hasCurrentDir -and
                $file.FullName.IndexOf("\current\", [System.StringComparison]::OrdinalIgnoreCase) -lt 0) {
                Write-Host "skip $($file.Name): process exe is outside current"
                continue
            }
            if (-not $hasCurrentDir -and $hasAppVersionDir -and
                $file.FullName.IndexOf("\app-$version\", [System.StringComparison]::OrdinalIgnoreCase) -lt 0) {
                Write-Host "skip $($file.Name): process exe is outside current app-$version"
                continue
            }
        }

        $signature = Get-AuthenticodeSignature -LiteralPath $file.FullName
        if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid) {
            throw "$($rule.id): $($file.FullName) is not validly signed ($($signature.Status))"
        }

        $subject = [string]$signature.SignerCertificate.Subject
        if ($subject.IndexOf([string]$rule.signerContains,
                [System.StringComparison]::OrdinalIgnoreCase) -lt 0) {
            throw "$($rule.id): $($file.FullName) signer '$subject' does not contain '$($rule.signerContains)'"
        }

        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).
            Hash.ToLowerInvariant()

        if ($files.ContainsKey($file.Name)) {
            if ($files[$file.Name] -ne $hash) {
                throw "$($rule.id): conflicting copies of $($file.Name) (same name, different hash)"
            }
            continue
        }

        $files[$file.Name] = $hash
        Write-Host "add  $($rule.id) $version  $($file.Name)  $hash"
    }

    if ($files.Count -eq 0) {
        throw "$($rule.id): installed at $location but no signed overlay DLL matched"
    }

    $entries.Add([pscustomobject]@{
        id             = [string]$rule.id
        version        = [string]$version
        signerContains = [string]$rule.signerContains
        files          = $files
    })
}

# Match OverlayDb.CanonicalPayload exactly: entries ordinal by id then version,
# file names ordinal, LF separators.
$entries.Sort([System.Comparison[object]]{
    param($a, $b)
    $byId = [System.StringComparer]::Ordinal.Compare([string]$a.id, [string]$b.id)
    if ($byId -ne 0) { return $byId }
    return [System.StringComparer]::Ordinal.Compare(
        [string]$a.version, [string]$b.version)
})
$entryArray = $entries.ToArray()

$payload = [System.Text.StringBuilder]::new()
foreach ($entry in $entryArray) {
    [void]$payload.Append($entry.id).Append('|').
        Append($entry.version).Append('|').
        Append($entry.signerContains).Append('|')

    foreach ($name in $entry.files.Keys) {
        [void]$payload.Append($name).Append(':').Append($entry.files[$name]).Append(';')
    }
    [void]$payload.Append("`n")
}

$db = [ordered]@{ overlays = @($entryArray) }
if ($Key) {
    $hmac = [System.Security.Cryptography.HMACSHA256]::new(
        [System.Text.Encoding]::UTF8.GetBytes($Key))
    try {
        $digest = $hmac.ComputeHash(
            [System.Text.Encoding]::UTF8.GetBytes($payload.ToString()))
        $db.signature = ([System.BitConverter]::ToString($digest) -replace '-', '').
            ToLowerInvariant()
    }
    finally {
        $hmac.Dispose()
    }
}

$json = $db | ConvertTo-Json -Depth 8
$outFull = [System.IO.Path]::GetFullPath($OutFile)
$utf8 = [System.Text.UTF8Encoding]::new($false)
[System.IO.File]::WriteAllText($outFull, $json + "`n", $utf8)

Write-Host "Wrote $outFull ($($entryArray.Count) overlay build(s))."
if ($Key) { Write-Host "Database signed with HMAC (MCGUARD_MANIFEST_KEY)." }
else { Write-Host "No MCGUARD_MANIFEST_KEY set; database is unsigned." }
