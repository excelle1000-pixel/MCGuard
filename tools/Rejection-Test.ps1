param([string]$Configuration = "Release")

# Verifies that the guardian refuses a launch with a forbidden JVM argument
# (-javaagent) and that no game process is ever created.

$ErrorActionPreference = "Stop"

$root = [System.IO.Path]::GetDirectoryName($PSScriptRoot)
$candidates = @(
    (Join-Path $root "dist2\MCGuard.Guardian.exe"),
    (Join-Path $root "dist\MCGuard.Guardian.exe"),
    (Join-Path $root "src\MCGuard.Guardian\bin\$Configuration\net8.0\MCGuard.Guardian.exe"),
    (Join-Path $root "src\MCGuard.Guardian\bin\$Configuration\net8.0\win-x64\MCGuard.Guardian.exe")
)
$guardian = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $guardian) { throw "Guardian not built." }

$token = ([guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N"))
$pipe  = "mcguard-reject-$PID"
$log   = Join-Path $env:TEMP "mcguard-reject.log"
$config = Join-Path $root "guard.config.json"
if (-not (Test-Path -LiteralPath $config)) {
    $config = Join-Path ([System.IO.Path]::GetDirectoryName($guardian)) "guard.config.json"
}

$argLine = "--pipe `"$pipe`" --token `"$token`" --parent $PID " +
           "--config `"$config`" --log `"$log`""
$guardianProc = Start-Process -FilePath $guardian -PassThru -NoNewWindow -ArgumentList $argLine

$client = [System.IO.Pipes.NamedPipeClientStream]::new(".", $pipe, [System.IO.Pipes.PipeDirection]::InOut)
$client.Connect(10000)
$writer = [System.IO.StreamWriter]::new($client); $writer.AutoFlush = $true
$reader = [System.IO.StreamReader]::new($client)

function Send-Line([System.Collections.Specialized.OrderedDictionary]$o) {
    $writer.WriteLine(($o | ConvertTo-Json -Compress -Depth 5))
}

Send-Line ([ordered]@{ type = "hello"; protocolVersion = 1; token = $token; pid = $PID })
$ack = $reader.ReadLine()
if ($ack -notmatch '"accepted":true') { throw "handshake failed: $ack" }

Write-Host "Launching with forbidden -javaagent argument ..."
Send-Line ([ordered]@{
    type = "launch"; protocolVersion = 1
    javaPath = "C:\Windows\System32\cmd.exe"
    arguments = "/c timeout 15 -javaagent:C:\evil.jar"
    workingDirectory = "C:\Windows"; versionId = "reject"; playerName = "reject"
})

$sawViolation = $false
$sawStart = $false
for ($i = 0; $i -lt 10; $i++) {
    $line = $reader.ReadLine()
    if ($null -eq $line) { break }
    Write-Host "event: $line"
    if ($line -match '"severity":"violation"') { $sawViolation = $true }
    if ($line -match 'Game started') { $sawStart = $true }
    if ($line -match 'Guardian shutting down') { break }
}

$exited = $guardianProc.WaitForExit(8000)
$writer.Dispose(); $reader.Dispose(); $client.Dispose()

if (-not $sawViolation) { throw "FAIL: no violation was reported." }
if ($sawStart) { throw "FAIL: game was spawned despite forbidden arguments." }
if (-not $exited) { throw "FAIL: guardian did not terminate." }
Write-Host "Guardian rejected the launch and terminated (see its log for the exit code)."
Write-Host "REJECTION TEST PASSED"
exit 0
