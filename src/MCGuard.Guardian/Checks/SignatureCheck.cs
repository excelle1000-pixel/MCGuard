using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using MCGuard.Shared;

namespace MCGuard.Guardian.Checks;

/// <summary>
/// Scans private executable memory for wildcard byte signatures. Complements
/// the PE-header check: a mapper that wipes the MZ/PE header can still leave
/// recognizable code bytes.
/// </summary>
internal static class SignatureCheck
{
    private const uint MEM_COMMIT = 0x1000;
    private const uint MEM_PRIVATE = 0x20000;
    private const uint EXEC_MASK = 0x10 | 0x20 | 0x40 | 0x80;
    private const int MaxRegionBytes = 32 * 1024 * 1024;
    private const long MaxTotalBytes = 64L * 1024 * 1024;
    private const int MaxResults = 20;

    private static readonly ConcurrentDictionary<string, Parsed?> ParsedCache = new(StringComparer.Ordinal);

    public static IEnumerable<CheckResult> Run(Process game, GuardConfig config)
    {
        var results = new List<CheckResult>();
        var rules = config.Signatures
            .Where(r => r.Enabled && !string.IsNullOrWhiteSpace(r.Pattern))
            .Select(r => (Rule: r, Parsed: ParsedCache.GetOrAdd(r.Pattern, Parse)))
            .Where(x => x.Parsed is not null)
            .ToList();

        if (rules.Count == 0)
            return results;

        var handle = game.Handle;
        if (handle == IntPtr.Zero)
            return results;

        var mbiSize = (IntPtr)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
        ulong address = 0;
        long scanned = 0;

        while (scanned < MaxTotalBytes && results.Count < MaxResults)
        {
            if (VirtualQueryEx(handle, (IntPtr)(long)address, out var mbi, mbiSize) == UIntPtr.Zero)
                break;
            if (mbi.RegionSize == 0)
                break;

            var executable = (mbi.Protect & EXEC_MASK) != 0;
            if (mbi.State == MEM_COMMIT && executable && mbi.Type == MEM_PRIVATE)
            {
                var length = (int)Math.Min(mbi.RegionSize, (ulong)MaxRegionBytes);
                var buffer = new byte[length];
                if (ReadProcessMemory(handle, mbi.BaseAddress, buffer, (IntPtr)length, out var read)
                    && read.ToInt64() > 0)
                {
                    var readable = (int)read.ToInt64();
                    scanned += readable;

                    foreach (var (rule, parsed) in rules)
                    {
                        var offset = FindFirst(buffer, readable, parsed!);
                        if (offset < 0)
                            continue;

                        results.Add(new CheckResult($"signature:{rule.Id}", rule.Severity,
                            string.IsNullOrWhiteSpace(rule.Description)
                                ? $"Signature matched: {rule.Id}"
                                : rule.Description,
                            $"base=0x{(ulong)(long)mbi.BaseAddress:X} offset=0x{offset:X}"));
                        if (results.Count >= MaxResults)
                            break;
                    }
                }
            }

            var next = (ulong)(long)mbi.BaseAddress + mbi.RegionSize;
            if (next <= (ulong)(long)mbi.BaseAddress)
                break;
            address = next;
        }

        return results;
    }

    private static int FindFirst(byte[] data, int length, Parsed pattern)
    {
        var first = Array.FindIndex(pattern.Mask, m => m != 0);
        if (first < 0)
            return -1;

        var span = data.AsSpan(0, length);
        var offset = 0;
        while (offset <= length - pattern.Value.Length)
        {
            var index = span.Slice(offset).IndexOf(pattern.Value[first]);
            if (index < 0)
                return -1;

            var start = offset + index - first;
            if (start >= 0 && start + pattern.Value.Length <= length)
            {
                var match = true;
                for (var j = 0; j < pattern.Value.Length; j++)
                {
                    if (pattern.Mask[j] != 0 && data[start + j] != pattern.Value[j])
                    {
                        match = false;
                        break;
                    }
                }
                if (match)
                    return start;
            }

            offset += index + 1;
            if (offset >= length)
                break;
        }

        return -1;
    }

    private static Parsed? Parse(string pattern)
    {
        var tokens = pattern.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length == 0 || tokens.Length > 256)
            return null;

        var value = new byte[tokens.Length];
        var mask = new byte[tokens.Length];
        for (var i = 0; i < tokens.Length; i++)
        {
            if (tokens[i] is "?" or "??")
            {
                mask[i] = 0;
                continue;
            }
            if (!byte.TryParse(tokens[i], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var b))
                return null;
            value[i] = b;
            mask[i] = 0xFF;
        }
        return new Parsed(value, mask);
    }

    private sealed record Parsed(byte[] Value, byte[] Mask);

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public ulong RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern UIntPtr VirtualQueryEx(IntPtr process, IntPtr address, out MEMORY_BASIC_INFORMATION info, IntPtr length);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(IntPtr process, IntPtr address, byte[] buffer, IntPtr size, out IntPtr read);
}
