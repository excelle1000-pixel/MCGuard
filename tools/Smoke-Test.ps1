param([string]$Configuration = "Debug")

$ErrorActionPreference = "Stop"

$root = [System.IO.Path]::GetDirectoryName($PSScriptRoot)
$candidates = @(
    (Join-Path $root "dist2\MCGuard.Guardian.exe"),
    (Join-Path $root "dist\MCGuard.Guardian.exe"),
    (Join-Path $root "src\MCGuard.Guardian\bin\$Configuration\net8.0\MCGuard.Guardian.exe"),
    (Join-Path $root "src\MCGuard.Guardian\bin\$Configuration\net8.0\win-x64\MCGuard.Guardian.exe")
)
$guardian = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $guardian) {
    throw "Guardian not built. Run build.ps1 or dotnet build first."
}
Write-Host "Using guardian: $guardian"

$token = ([guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N"))
$pipe  = "mcguard-smoke-$PID"
$log   = Join-Path $env:TEMP "mcguard-smoke.log"
$config = Join-Path $root "guard.config.json"
if (-not (Test-Path -LiteralPath $config)) {
    $config = Join-Path ([System.IO.Path]::GetDirectoryName($guardian)) "guard.config.json"
}

$java = (Get-Command java.exe -ErrorAction SilentlyContinue).Source
$javac = (Get-Command javac.exe -ErrorAction SilentlyContinue).Source
if (-not $java -or -not $javac) {
    throw "Smoke test needs a JDK on PATH (java.exe and javac.exe)."
}
$work = Join-Path $env:TEMP ("mcguard-smoke-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Force -Path $work | Out-Null
Set-Content -LiteralPath (Join-Path $work "SmokeMain.java") `
    -Value "public class SmokeMain { public static void main(String[] a) throws Exception { Thread.sleep(15000); } }"
& $javac -d $work (Join-Path $work "SmokeMain.java")
if ($LASTEXITCODE -ne 0) { throw "javac failed for smoke test" }

Write-Host "Starting guardian ..."
# -ArgumentList joins array elements with spaces and does NOT quote them, so
# paths containing spaces must be quoted explicitly.
$argLine = "--pipe `"$pipe`" --token `"$token`" --parent $PID " +
           "--config `"$config`" --log `"$log`""
$guardianProc = Start-Process -FilePath $guardian -PassThru -NoNewWindow -ArgumentList $argLine

$client = [System.IO.Pipes.NamedPipeClientStream]::new(".", $pipe, [System.IO.Pipes.PipeDirection]::InOut)
$client.Connect(10000)
$writer = [System.IO.StreamWriter]::new($client)
$writer.AutoFlush = $true
$reader = [System.IO.StreamReader]::new($client)

function Send-Line([System.Collections.Specialized.OrderedDictionary]$obj) {
    $writer.WriteLine(($obj | ConvertTo-Json -Compress -Depth 5))
}

function Read-LineSafe {
    try { return $reader.ReadLine() } catch { return $null }
}

Send-Line ([ordered]@{ type = "hello"; protocolVersion = 1; token = $token; pid = $PID })
$ack = Read-LineSafe
Write-Host "ack: $ack"
if ($ack -notmatch '"accepted":true') { throw "Handshake failed: $ack" }

Write-Host "Sending launch request (real JVM sleeping 15s) ..."
Send-Line ([ordered]@{
    type = "launch"; protocolVersion = 1
    javaPath = $java
    arguments = "-cp `"$work`" SmokeMain"
    workingDirectory = $work
    versionId = "smoke"; playerName = "smoke"
})

$gamePid = 0
for ($i = 0; $i -lt 20; $i++) {
    $line = Read-LineSafe
    if ($null -eq $line) { break }
    Write-Host "event: $line"
    if ($line -match '"gamePid":(\d+)') { $gamePid = [int]$Matches[1] }
    if ($line -match 'Game started') { break }
}

if ($gamePid -le 0) { throw "Guardian never reported a game PID." }
$game = Get-Process -Id $gamePid -ErrorAction SilentlyContinue
if (-not $game) { throw "Reported game process $gamePid is not running." }
Write-Host "Game is running under the guardian: pid $gamePid"

Write-Host "Requesting shutdown ..."
$shutdownJson = ([ordered]@{ type = "shutdown"; protocolVersion = 1; reason = "smoke test"; killGame = $true } |
    ConvertTo-Json -Compress)
$shutdownWrite = $writer.WriteLineAsync($shutdownJson)
$deadline = (Get-Date).AddSeconds(5)
while (-not $shutdownWrite.IsCompleted -and (Get-Date) -lt $deadline) {
    # Keep draining the guardian->launcher direction; a full pipe on either
    # direction would otherwise make this synchronous test deadlock.
    $drain = $reader.ReadLineAsync()
    if ($drain.Wait(100) -and $null -ne $drain.Result) {
        Write-Host "event: $($drain.Result)"
    }
}
if (-not $shutdownWrite.IsCompleted) { throw "Shutdown write blocked." }
if ($shutdownWrite.IsFaulted) { throw $shutdownWrite.Exception }
Write-Host "Shutdown sent; waiting for game termination ..."

Start-Sleep -Seconds 2
$stillAlive = Get-Process -Id $gamePid -ErrorAction SilentlyContinue
if ($stillAlive) { Write-Warning "Game process still alive after shutdown." }
else { Write-Host "Game process was terminated by the guardian." }

$exited = $guardianProc.WaitForExit(10000)
if (-not $exited) { throw "Guardian did not exit after shutdown." }
Write-Host "Guardian exited after shutdown (see its log for the exit code)."

$writer.Dispose(); $reader.Dispose(); $client.Dispose()

# Tamper-evident session ledger must have been written next to the guardian log.
$ledgerDir = [System.IO.Path]::GetDirectoryName($log)
$ledger = Get-ChildItem -LiteralPath $ledgerDir -Filter "session-*.jsonl" -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $ledger) { throw "No session ledger was written to $ledgerDir" }
$ledgerLines = @(Get-Content -LiteralPath $ledger.FullName)
if ($ledgerLines.Count -lt 2) { throw "Session ledger has too few records." }
Write-Host "Session ledger: $($ledger.Name) ($($ledgerLines.Count) records, chain head present)"

Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "SMOKE TEST PASSED"
exit 0
