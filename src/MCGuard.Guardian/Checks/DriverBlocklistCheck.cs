using System.Runtime.InteropServices;
using System.Text;
using MCGuard.Shared;

namespace MCGuard.Guardian.Checks;

/// <summary>
/// Flags loaded kernel drivers that expose raw memory/MSR/port/PCI access and
/// are routinely abused for BYOVD (bring-your-own-vulnerable-driver) attacks.
/// Names are from Vanguard's recovered 21-entry blocklist plus common variants.
/// Presence is a warning, not proof of cheating: hardware-monitoring tools load
/// several of these legitimately.
/// </summary>
internal static class DriverBlocklistCheck
{
    public static IEnumerable<CheckResult> Run(GuardConfig config)
    {
        var results = new List<CheckResult>();
        if (config.BlockedKernelDrivers.Count == 0)
            return results;

        foreach (var image in LoadedDriverNames())
        {
            var name = Path.GetFileNameWithoutExtension(image).ToLowerInvariant();
            if (name.Length == 0)
                continue;

            var match = config.BlockedKernelDrivers.FirstOrDefault(b =>
                name.Equals(b, StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith(b, StringComparison.OrdinalIgnoreCase));

            if (match is not null)
            {
                results.Add(new CheckResult("drivers", Severity.Warn,
                    $"Abusable kernel driver loaded: {image}", $"matched '{match}'"));
            }
        }

        return results;
    }

    private static List<string> LoadedDriverNames()
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            uint needed;
            EnumDeviceDrivers(null, 0, out needed);
            if (needed == 0)
                return names.ToList();

            var count = (int)(needed / IntPtr.Size) + 8;
            var bases = new IntPtr[count];
            if (!EnumDeviceDrivers(bases, (uint)(count * IntPtr.Size), out needed))
                return names.ToList();

            var actual = (int)(needed / IntPtr.Size);
            var buffer = new StringBuilder(260);
            for (var i = 0; i < actual && i < bases.Length; i++)
            {
                buffer.Clear();
                if (GetDeviceDriverBaseNameW(bases[i], buffer, (uint)buffer.Capacity) > 0)
                    names.Add(buffer.ToString());
            }
        }
        catch
        {
            // enumeration is best-effort
        }
        return names.ToList();
    }

    [DllImport("psapi.dll", SetLastError = true)]
    private static extern bool EnumDeviceDrivers([Out] IntPtr[]? imageBase, uint size, out uint needed);

    [DllImport("psapi.dll", CharSet = CharSet.Unicode)]
    private static extern uint GetDeviceDriverBaseNameW(IntPtr imageBase, StringBuilder name, uint size);
}
