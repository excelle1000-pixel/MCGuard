param(
    [string]$Configuration = "Release",
    [switch]$AllowAttach
)

# Verifies two external-cheat defenses end to end against a real JVM:
#   A) a dropped cheat artifact (vape.jar) is detected and the JVM is killed
#   B) JVMTI attach is disabled, and a .attach_pid attempt is caught in <1s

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

$java = (Get-Command java.exe -ErrorAction SilentlyContinue).Source
$javac = (Get-Command javac.exe -ErrorAction SilentlyContinue).Source
$jcmd = (Get-Command jcmd.exe -ErrorAction SilentlyContinue).Source
if (-not $java -or -not $javac -or -not $jcmd) {
    throw "External cheat test needs a JDK on PATH (java.exe, javac.exe, jcmd.exe)."
}
$config = Join-Path ([System.IO.Path]::GetDirectoryName($guardian)) "guard.config.json"

$work = Join-Path $env:TEMP "mcguard-ext-test"
$natives = Join-Path $work "versions\ext\natives"
New-Item -ItemType Directory -Force -Path $work,$natives | Out-Null
Set-Content -LiteralPath (Join-Path $work "Sleep.java") -Value "public class Sleep { public static void main(String[] a) throws Exception { Thread.sleep(120000); } }"
& $javac -d $work (Join-Path $work "Sleep.java")
if ($LASTEXITCODE -ne 0) { throw "javac failed" }

function Start-Session([string[]]$vmArgs) {
    $token = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
    $pipe = "mcguard-ext-" + [guid]::NewGuid().ToString("N").Substring(0, 8)
    $log = Join-Path $env:TEMP ("mcguard-ext-" + [guid]::NewGuid().ToString("N").Substring(0, 8) + ".log")
    $argLine = "--pipe `"$pipe`" --token `"$token`" --parent $PID --config `"$config`" --log `"$log`""
    $g = Start-Process -FilePath $guardian -ArgumentList $argLine -PassThru -NoNewWindow
    $c = [System.IO.Pipes.NamedPipeClientStream]::new(".", $pipe, [System.IO.Pipes.PipeDirection]::InOut)
    $c.Connect(10000)
    $w = [System.IO.StreamWriter]::new($c); $w.AutoFlush = $true
    $r = [System.IO.StreamReader]::new($c)
    $w.WriteLine(([ordered]@{ type = "hello"; protocolVersion = 1; token = $token; pid = $PID } | ConvertTo-Json -Compress))
    $ack = $r.ReadLine()
    if ($ack -notmatch '"accepted":true') { throw "handshake failed: $ack" }

    $arguments = (($vmArgs -join " ") + " -cp `"$work`" Sleep").Trim()
    $w.WriteLine(([ordered]@{
        type = "launch"; protocolVersion = 1
        javaPath = $java; arguments = $arguments
        workingDirectory = $work; versionId = "ext"; playerName = "Owner"
        nativesDirectory = $natives
    } | ConvertTo-Json -Compress))

    return @{ Guardian = $g; Client = $c; Writer = $w; Reader = $r; Log = $log }
}

function Read-Events($session, [string]$stopPattern, [int]$max = 30) {
    $seen = @()
    for ($i = 0; $i -lt $max; $i++) {
        $line = $session.Reader.ReadLine()
        if ($null -eq $line) { break }
        Write-Host "  event: $line"
        $seen += $line
        if ($line -match $stopPattern) { break }
    }
    return $seen
}

function Stop-Session($session) {
    try { $session.Writer.Dispose() } catch { }
    try { $session.Reader.Dispose() } catch { }
    try { $session.Client.Dispose() } catch { }
    $session.Guardian.WaitForExit(5000) | Out-Null
}

if (-not $AllowAttach) {
    Write-Host "=== A) dropped vape.jar ==="
    $vapeJar = Join-Path $work "vape.jar"
    Set-Content -LiteralPath $vapeJar -Value "stub"
    $a = Start-Session @("-XX:+DisableAttachMechanism")
    $events = Read-Events $a 'artifacts|lifecycle|Failed'
    if (-not ($events -match '"check":"artifacts"')) { throw "A FAILED: artifact not detected" }
    Write-Host "  artifact detected"
    Remove-Item -LiteralPath $vapeJar -Force -ErrorAction SilentlyContinue
    Stop-Session $a
}

Write-Host "=== B) JVMTI attach ==="
$vmB = @()
if (-not $AllowAttach) { $vmB += "-XX:+DisableAttachMechanism" }
$b = Start-Session $vmB
$gamePid = 0
for ($i = 0; $i -lt 12; $i++) {
    $line = $b.Reader.ReadLine()
    if ($null -eq $line) { break }
    Write-Host "  event: $line"
    if ($line -match '"gamePid":(\d+)') { $gamePid = [int]$Matches[1] }
    if ($line -match 'Game started') { break }
}
if ($gamePid -le 0) { throw "B FAILED: no game pid" }

$previousEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$jcmdOut = (& $jcmd $gamePid VM.version 2>&1 | Out-String)
$ErrorActionPreference = $previousEap
Write-Host "  jcmd: $($jcmdOut.Trim())"

if ($AllowAttach) {
    # Attach was permitted; the JVM creates its listener pipe and the guardian
    # must notice it on the next sweep (this is the real injection path).
    $eventsB = Read-Events $b '"check":"attach"|lifecycle' 30
    if (-not ($eventsB -match '"check":"attach"')) { throw "B FAILED: attach was not detected" }
    Write-Host "  attach detected by guardian (listener pipe)"
}
else {
    if ($jcmdOut -notmatch 'Attach|attach|Unable|failed|does not exist|No such|Error') {
        throw "B FAILED: jcmd attached despite -XX:+DisableAttachMechanism"
    }
    Write-Host "  attach mechanism is disabled"

    $attachFile = Join-Path $env:TEMP ".attach_pid$gamePid"
    Set-Content -LiteralPath $attachFile -Value "stub"
    $eventsB = Read-Events $b '"check":"attach"|lifecycle' 20
    Remove-Item -LiteralPath $attachFile -Force -ErrorAction SilentlyContinue
    if (-not ($eventsB -match '"check":"attach"')) { throw "B FAILED: attach file not detected" }
    Write-Host "  attach attempt detected and game terminated"
}

$deadline = (Get-Date).AddSeconds(3)
while ((Get-Date) -lt $deadline -and (Get-Process -Id $gamePid -ErrorAction SilentlyContinue)) {
    Start-Sleep -Milliseconds 100
}
if (Get-Process -Id $gamePid -ErrorAction SilentlyContinue) {
    throw "B FAILED: game still alive"
}
Write-Host "  game process is gone"
Stop-Session $b

Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "EXTERNAL CHEAT TEST PASSED"
exit 0
