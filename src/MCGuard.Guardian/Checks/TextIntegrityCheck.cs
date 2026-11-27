using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using MCGuard.Shared;

namespace MCGuard.Guardian.Checks;

/// <summary>
/// Compares the in-memory .text section of selected modules against the file on
/// disk. Inline hooks change those bytes.
///
/// Overlay compatibility: for modules in <c>OverlayHookableTextModules</c>, a
/// mismatch is accepted only when every patched site is a branch whose target
/// resolves inside a module that passed <see cref="OverlayAllowlist"/>
/// (signer + vendor path + name). JVM/LWJGL are deliberately not hookable.
/// </summary>
internal static class TextIntegrityCheck
{
    private static readonly ConcurrentDictionary<string, DiskText> Cache = new(StringComparer.OrdinalIgnoreCase);

    public static IEnumerable<CheckResult> Run(Process game, GuardConfig config)
    {
        var results = new List<CheckResult>();
        if (config.ProtectedTextModules.Count == 0)
            return results;

        ProcessModuleCollection modules;
        try
        {
            game.Refresh();
            modules = game.Modules;
        }
        catch (Exception ex)
        {
            results.Add(new CheckResult("text", Severity.Warn, "Could not enumerate modules for text check", ex.Message));
            return results;
        }

        var overlayRanges = new List<(ulong Start, ulong End, string Id)>();
        var overlayModules = new List<ProcessModule>();
        if (config.AllowOverlayTextHooks && config.Overlays.Count > 0)
        {
            try
            {
                foreach (var candidate in modules.Cast<ProcessModule>())
                {
                    string candidatePath;
                    try { candidatePath = candidate.FileName; } catch { continue; }
                    var decision = OverlayAllowlist.Evaluate(candidatePath, config);
                    if (decision.Verdict is not (OverlayVerdict.Allowed or OverlayVerdict.Warn))
                        continue;

                    // Attribute only to the overlay's verified .text. Using the
                    // whole module range would let a trampoline in an overlay's
                    // writable .data pass the branch-target check.
                    var overlayText = GetDiskText(candidatePath);
                    if (overlayText is null)
                        continue;

                    var start = (ulong)candidate.BaseAddress.ToInt64() + overlayText.Rva;
                    overlayRanges.Add((start, start + (ulong)overlayText.Size,
                        decision.RuleId ?? "overlay"));
                    overlayModules.Add(candidate);
                }
            }
            catch { /* attribution is best-effort; fail closed below */ }
        }

        var wanted = new HashSet<string>(config.ProtectedTextModules, StringComparer.OrdinalIgnoreCase);
        // Also verify the overlay binaries themselves, so a cheat cannot patch an
        // allowed overlay and use it as a trampoline host.
        foreach (var overlayModule in overlayModules)
        {
            try { wanted.Add(Path.GetFileName(overlayModule.FileName)); } catch { }
        }
        var hookable = new HashSet<string>(config.OverlayHookableTextModules, StringComparer.OrdinalIgnoreCase);

        foreach (ProcessModule module in modules)
        {
            string path;
            try { path = module.FileName; } catch { continue; }
            var name = Path.GetFileName(path);
            if (!wanted.Contains(name))
                continue;

            try
            {
                var disk = GetDiskText(path);
                if (disk is null)
                    continue;

                var memory = new byte[disk.Size];
                if (!ReadProcessMemory(game.Handle, IntPtr.Add(module.BaseAddress, (int)disk.Rva),
                        memory, (IntPtr)disk.Size, out var read) || read.ToInt64() <= 0)
                {
                    results.Add(new CheckResult("text", Severity.Warn,
                        $"Could not read .text of {name}", $"win32 {Marshal.GetLastWin32Error()}"));
                    continue;
                }

                var length = (int)read.ToInt64();
                var memoryHash = SHA256.HashData(memory.AsSpan(0, length));
                if (CryptographicOperations.FixedTimeEquals(memoryHash, disk.Hash))
                    continue;

                if (config.AllowOverlayTextHooks &&
                    hookable.Contains(name) &&
                    overlayRanges.Count > 0 &&
                    AttributeHooks(memory, length, disk, module, overlayRanges, game.Handle, out var overlayIds))
                {
                    results.Add(new CheckResult("overlay-hook", Severity.Info,
                        $"Overlay inline hooks allowed: {name}", overlayIds));
                    continue;
                }

                results.Add(new CheckResult("text", Severity.Violation,
                    $"Module .text modified: {name}",
                    $"base=0x{module.BaseAddress.ToInt64():X} rva=0x{disk.Rva:X} size=0x{disk.Size:X}"));
            }
            catch (Exception ex)
            {
                results.Add(new CheckResult("text", Severity.Warn,
                    $"Text integrity check failed for {name}", ex.Message));
            }
        }

        return results;
    }

    private static bool AttributeHooks(
        byte[] memory, int length, DiskText disk, ProcessModule module,
        List<(ulong Start, ulong End, string Id)> ranges, IntPtr process, out string ids)
    {
        ids = "";
        if (length < disk.Size || disk.Data.Length < disk.Size)
            return false;

        var groups = DiffGroups(memory, disk.Data, disk.Size);
        if (groups.Count == 0 || groups.Count > 64)
            return false;

        var matched = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var textBase = (ulong)module.BaseAddress.ToInt64() + disk.Rva;

        foreach (var (start, _) in groups)
        {
            if (!TryDecodeJumpTarget(memory, length, start, textBase, process, out var target))
                return false;

            var hit = ranges.FirstOrDefault(r => target >= r.Start && target < r.End);
            if (hit.Id is null)
                return false;

            matched.Add(hit.Id);
        }

        ids = string.Join(",", matched);
        return true;
    }

    private static List<(int Start, int Length)> DiffGroups(byte[] memory, byte[] disk, int length)
    {
        var groups = new List<(int Start, int Length)>();
        var i = 0;
        while (i < length)
        {
            if (memory[i] == disk[i])
            {
                i++;
                continue;
            }

            var start = i;
            var last = i;
            i++;

            while (i < length && i - last <= 8)
            {
                if (memory[i] != disk[i])
                    last = i;
                i++;
            }

            groups.Add((start, last - start + 1));
            if (groups.Count > 64)
                break;
        }
        return groups;
    }

    private static bool TryDecodeJumpTarget(
        byte[] memory, int length, int offset, ulong textBase, IntPtr process, out ulong target)
    {
        target = 0;
        if (offset < 0 || offset + 2 > length)
            return false;

        switch (memory[offset])
        {
            case 0xE9:
            case 0xE8:
                if (offset + 5 > length)
                    return false;
                target = textBase + (ulong)offset + 5 + (ulong)(long)BitConverter.ToInt32(memory, offset + 1);
                return true;

            case 0xEB:
                target = textBase + (ulong)offset + 2 + (ulong)(long)(sbyte)memory[offset + 1];
                return true;

            case 0xFF:
                if (memory[offset + 1] != 0x25 || offset + 6 > length)
                    return false;
                var ptr = textBase + (ulong)offset + 6 + (ulong)(long)BitConverter.ToInt32(memory, offset + 2);
                return ReadUInt64(process, ptr, out target);

            case 0x48:
                if (memory[offset + 1] == 0xB8 && offset + 12 <= length &&
                    memory[offset + 10] == 0xFF && memory[offset + 11] == 0xE0)
                {
                    target = BitConverter.ToUInt64(memory, offset + 2);
                    return true;
                }
                if (memory[offset + 1] == 0xFF && memory[offset + 2] == 0x25 && offset + 7 <= length)
                {
                    var rip = textBase + (ulong)offset + 7 + (ulong)(long)BitConverter.ToInt32(memory, offset + 3);
                    return ReadUInt64(process, rip, out target);
                }
                return false;

            case 0xB8:
                if (offset + 7 <= length && memory[offset + 5] == 0xFF && memory[offset + 6] == 0xE0)
                {
                    target = BitConverter.ToUInt32(memory, offset + 1);
                    return true;
                }
                return false;

            case 0x68:
                if (offset + 6 <= length && memory[offset + 5] == 0xC3)
                {
                    target = (ulong)(long)BitConverter.ToInt32(memory, offset + 1);
                    return true;
                }
                return false;
        }

        return false;
    }

    private static bool ReadUInt64(IntPtr process, ulong address, out ulong value)
    {
        var buffer = new byte[8];
        if (ReadProcessMemory(process, (IntPtr)(long)address, buffer, (IntPtr)8, out var read) &&
            read.ToInt64() == 8)
        {
            value = BitConverter.ToUInt64(buffer, 0);
            return true;
        }
        value = 0;
        return false;
    }

    private static DiskText? GetDiskText(string path)
    {
        try
        {
            var mtime = File.GetLastWriteTimeUtc(path);
            if (Cache.TryGetValue(path, out var cached) && cached.Mtime == mtime)
                return cached;

            var bytes = File.ReadAllBytes(path);
            var e = BitConverter.ToInt32(bytes, 0x3C);
            var sections = BitConverter.ToUInt16(bytes, e + 6);
            var optional = BitConverter.ToUInt16(bytes, e + 20);
            var table = e + 24 + optional;

            for (var i = 0; i < sections; i++)
            {
                var o = table + i * 40;
                var name = System.Text.Encoding.ASCII.GetString(bytes, o, 8).TrimEnd('\0');
                if (name != ".text")
                    continue;

                var virtualSize = BitConverter.ToUInt32(bytes, o + 8);
                var rva = BitConverter.ToUInt32(bytes, o + 12);
                var rawSize = BitConverter.ToUInt32(bytes, o + 16);
                var rawPtr = BitConverter.ToUInt32(bytes, o + 20);
                var size = (int)Math.Min(rawSize, virtualSize);
                if (size <= 0)
                    return null;

                var data = new byte[size];
                Array.Copy(bytes, rawPtr, data, 0, size);
                var hash = SHA256.HashData(data);
                var entry = new DiskText(mtime, rva, size, hash, data);
                Cache[path] = entry;
                return entry;
            }
        }
        catch
        {
            // unreadable module: skip
        }
        return null;
    }

    private sealed record DiskText(DateTime Mtime, uint Rva, int Size, byte[] Hash, byte[] Data);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(
        IntPtr process, IntPtr address, byte[] buffer, IntPtr size, out IntPtr read);
}
