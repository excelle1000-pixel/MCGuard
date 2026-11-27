param(
    [string]$Dist = "dist2",
    [string]$Key = $env:MCGUARD_MANIFEST_KEY
)

$ErrorActionPreference = "Stop"
$root = [System.IO.Path]::GetDirectoryName($PSScriptRoot)
$dist = if ([System.IO.Path]::IsPathRooted($Dist)) { $Dist } else { Join-Path $root $Dist }

if (-not (Test-Path -LiteralPath $dist)) {
    throw "dist folder not found. Run build.ps1 first."
}

$files = Get-ChildItem -LiteralPath $dist -Recurse -File |
    Where-Object {
        $_.Name -ne "manifest.json" -and
        $_.Name -ne "manifest.sig" -and
        $_.Extension -ne ".log" -and
        $_.Extension -ne ".jsonl" -and
        $_.FullName -notmatch '\\logs\\'
    } |
    Sort-Object FullName

$distFull = [System.IO.Path]::GetFullPath($dist)
$list = [System.Collections.Generic.List[object]]::new()
foreach ($file in $files) {
    $relative = $file.FullName.Substring($distFull.Length).TrimStart('\').Replace('\', '/')
    $list.Add([pscustomobject]@{
        path   = $relative
        size   = [long]$file.Length
        sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash.ToLowerInvariant()
    })
}
# Match ManifestTooling.CanonicalPayload exactly: ordinal, case-insensitive by path.
$list.Sort([System.Comparison[object]]{ param($a, $b)
    [System.StringComparer]::OrdinalIgnoreCase.Compare($a.path, $b.path)
})
$entries = $list.ToArray()

$manifest = [ordered]@{
    formatVersion = 1
    createdUtc    = [DateTime]::UtcNow.ToString("O")
    files         = @($entries)
    signature     = $null
}

if ($Key) {
    $payload = ($entries | ForEach-Object { "$($_.path)|$($_.size)|$($_.sha256)" }) -join "`n"
    $payload += "`n"
    $hmac = [System.Security.Cryptography.HMACSHA256]::new(
        [System.Text.Encoding]::UTF8.GetBytes($Key))
    $hash = $hmac.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($payload))
    $manifest.signature = ([System.BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
}

$json = $manifest | ConvertTo-Json -Depth 6
Set-Content -LiteralPath (Join-Path $dist "manifest.json") -Value $json -Encoding UTF8
Write-Host "Wrote $(Join-Path $dist 'manifest.json') ($($entries.Count) files)."
if ($Key) { Write-Host "Manifest signed with HMAC." }
else { Write-Host "No MCGUARD_MANIFEST_KEY set; manifest is unsigned." }
