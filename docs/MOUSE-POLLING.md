# Mouse polling-rate analysis

MCGuard captures raw mouse movement while the **game process owns the
foreground window** and analyses packet timing. It does not inject input, hook
the game, read another process's buffers, or log cursor positions.

## Why

High polling rates are legitimate. An 8000 Hz mouse reports every 0.125 ms; a
125 Hz mouse reports every 8 ms. Treating a high rate as cheating would create
constant false positives.

The suspicious signal is not the rate. It is:

- intervals that are mathematically identical,
- bursts of packets with near-zero spacing,
- a short-window rate spike well above the session's normal cadence,
- apparent rates above what normal USB HID scheduling produces,
- packets with no physical Raw Input device handle,
- two physical mouse devices contributing at once,
- and long runs that are far more regular than a physical sensor.

Hardware injectors such as KMBox/Macku often emit perfectly spaced reports or
batched reports. A software injector using `SendInput`/`mouse_event` commonly
appears with a zero Raw Input device handle. A real mouse carries small
USB/sensor/hand jitter and a real device handle.

## Capture

`RawMouseMonitor`:

1. Creates a hidden message window on a background thread.
2. Registers mouse Raw Input with `RIDEV_INPUTSINK`.
3. Receives `WM_INPUT`, reads `RAWMOUSE.lLastX` / `lLastY` and the
   `RAWINPUTHEADER.hDevice` source handle.
4. Keeps only non-zero relative movement while the game PID owns the foreground
   window.
5. Enqueues `{ Stopwatch timestamp, device, dx, dy }`; no I/O in the input path.

Raw positions are not written to logs. Only aggregate timing, device, and
movement statistics are reported.

## Analysis

`PollingRateCheck` computes over the last 40–400 valid intervals:

| Metric | Meaning |
|---|---|
| Median interval | estimated report period |
| Effective Hz | `1000 / median` |
| Jitter | standard deviation in ms |
| Jitter ratio | `jitter / mean` |
| Burst rate | fraction of intervals below `min(0.5 ms, median × 0.5)` |
| Short rate | rate implied by the 10th-percentile interval |
| Device count | distinct non-zero Raw Input device handles |
| Synthetic rate | fraction of packets with device handle `0` |

The adaptive burst threshold avoids treating an 8000 Hz mouse's normal 0.125 ms
intervals as bursts.

A result is marked **Suspicious** when any of these holds:

- jitter ratio below `0.2%`,
- burst rate above `20%`,
- effective rate above `16000 Hz`,
- the short-interval rate is more than 1.75× the median rate,
- more than 10% of packets have no physical device handle,
- more than one physical device is contributing.

This is **warning-only**. It does not kill the game, because timing is
probabilistic, multi-device setups exist, and high-rate hardware is valid.

## Configuration

`guard.config.json`:

```json
{
  "enablePollingRateDetection": true
}
```

## Operational notes

- The monitor only collects while the game is foreground. Alt-tab or a menu
  overlay that changes the foreground window stops collection.
- `Raw Input` requires an interactive desktop. It is unavailable in some
  service/session-0 contexts and is reported as a warning.
- A sophisticated hardware emulator can add human-like jitter. This raises the
  cost; it is not proof.
- The check is intentionally not a violation. Use the telemetry for review or
  server-side scoring, not automatic bans.

## Log output

Natural movement:

```text
info: [polling] Mouse input timing looks natural
      :: ~998 Hz median=1.002 ms jitter=0.041 ms (4.09%) bursts=0.5% samples=100
```

Suspicious timing or source:

```text
warn: [polling] Mouse input stream shows injection indicators
      :: ~1000 Hz short=1000 Hz median=1.000 ms jitter=0.000 ms (0.00%)
         bursts=0.0% devices=0 synthetic=100.0% samples=100
         indicators=synthetic/no-device packets
```
