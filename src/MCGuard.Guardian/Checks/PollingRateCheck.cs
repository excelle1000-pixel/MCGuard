using System.Diagnostics;
using MCGuard.Guardian.Native;
using MCGuard.Shared;

namespace MCGuard.Guardian.Checks;

internal enum PollingRateVerdict
{
    InsufficientData,
    Natural,
    Suspicious,
}

internal sealed record PollingRateDecision(
    PollingRateVerdict Verdict,
    string Message,
    string Detail,
    double EffectiveHz,
    double MedianMs,
    double JitterMs,
    double JitterRatio,
    double BurstRate);

/// <summary>
/// Analyses raw mouse-packet intervals. High polling rates are legitimate; the
/// signal is anomalously regular timing or physically implausible sub-interval
/// bursts, not the rate itself.
/// </summary>
internal static class PollingRateCheck
{
    private const int MinIntervals = 40;
    private const int MaxIntervals = 400;

    public static PollingRateDecision Analyze(IReadOnlyList<MousePacket> packets)
    {
        if (packets.Count < MinIntervals + 1)
            return Empty();

        var intervals = new List<double>(packets.Count - 1);
        for (var i = 1; i < packets.Count; i++)
        {
            var previous = packets[i - 1].Timestamp;
            var current = packets[i].Timestamp;
            if (current <= previous)
                continue;

            var ms = (current - previous) * 1000.0 / Stopwatch.Frequency;
            if (ms < 0.005 || ms > 25)
                continue;

            intervals.Add(ms);
        }

        if (intervals.Count < MinIntervals)
            return Empty();

        if (intervals.Count > MaxIntervals)
            intervals.RemoveRange(0, intervals.Count - MaxIntervals);

        intervals.Sort();
        var median = Percentile(intervals, 0.50);
        if (median <= 0)
            return Empty();

        var mean = intervals.Average();
        var variance = intervals.Sum(value => (value - mean) * (value - mean)) / intervals.Count;
        var jitter = Math.Sqrt(variance);
        var jitterRatio = mean > 0 ? jitter / mean : 0;

        // A real 8000 Hz mouse has ~0.125 ms intervals. A 0.5 ms "burst"
        // threshold from 1000 Hz diagnostics would falsely flag it.
        var burstThreshold = Math.Min(0.5, median * 0.5);
        var bursts = intervals.Count(value => value < burstThreshold);
        var burstRate = bursts / (double)intervals.Count;
        var effectiveHz = 1000.0 / median;

        var shortHz = 1000.0 / Percentile(intervals, 0.10);
        var rateSpike = shortHz > effectiveHz * 1.75 && burstRate > 0.03;

        var physicalDevices = packets
            .Where(packet => packet.Device != IntPtr.Zero)
            .Select(packet => packet.Device)
            .Distinct()
            .Count();
        var syntheticPackets = packets.Count(packet => packet.Device == IntPtr.Zero);
        var syntheticRate = syntheticPackets / (double)packets.Count;

        var tooRegular = jitterRatio < 0.002;
        var tooBursty = burstRate > 0.20;
        var tooFast = effectiveHz > 16000;
        var synthetic = syntheticRate > 0.10;
        var multipleDevices = physicalDevices > 1;
        var suspicious = tooRegular || tooBursty || tooFast || rateSpike ||
                         synthetic || multipleDevices;

        var reasons = new List<string>();
        if (tooRegular) reasons.Add("jitter too low");
        if (tooBursty) reasons.Add("burst rate high");
        if (tooFast) reasons.Add("rate too high");
        if (rateSpike) reasons.Add("short-interval rate spike");
        if (synthetic) reasons.Add("synthetic/no-device packets");
        if (multipleDevices) reasons.Add("multiple physical devices");

        var message = suspicious
            ? "Mouse input stream shows injection indicators"
            : "Mouse input timing looks natural";
        var detail = $"~{effectiveHz:F0} Hz short={shortHz:F0} Hz " +
                     $"median={median:F3} ms jitter={jitter:F3} ms " +
                     $"({jitterRatio * 100:F2}%) bursts={burstRate * 100:F1}% " +
                     $"devices={physicalDevices} synthetic={syntheticRate * 100:F1}% " +
                     $"samples={intervals.Count}";
        if (reasons.Count > 0)
            detail += " indicators=" + string.Join(";", reasons);

        return new PollingRateDecision(
            suspicious ? PollingRateVerdict.Suspicious : PollingRateVerdict.Natural,
            message, detail, effectiveHz, median, jitter, jitterRatio, burstRate);
    }

    public static CheckResult ToCheckResult(PollingRateDecision decision) =>
        decision.Verdict == PollingRateVerdict.Suspicious
            ? new CheckResult("polling", Severity.Warn, decision.Message, decision.Detail)
            : new CheckResult("polling", Severity.Info, decision.Message, decision.Detail);

    private static PollingRateDecision Empty() =>
        new(PollingRateVerdict.InsufficientData, "", "", 0, 0, 0, 0, 0);

    private static double Percentile(List<double> sorted, double percentile)
    {
        if (sorted.Count == 0)
            return 0;
        var index = (int)Math.Round((sorted.Count - 1) * percentile);
        return sorted[Math.Clamp(index, 0, sorted.Count - 1)];
    }
}
