using System.Runtime.InteropServices;
using System.Text;
using MCGuard.Shared;

namespace MCGuard.Guardian.Native;

/// <summary>
/// Weak, privacy-preserving machine fingerprint: hashed machine name, system
/// volume serial, CPU count, and OS version. Vanguard reads firmware tables
/// (GetSystemFirmwareTable / SMBIOS) for the same purpose; this stays user-mode
/// and never stores the raw values, only a hash.
/// </summary>
internal static class HardwareId
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetVolumeInformationW(
        string rootPathName,
        StringBuilder? volumeNameBuffer,
        int volumeNameSize,
        out uint volumeSerialNumber,
        out uint maximumComponentLength,
        out uint fileSystemFlags,
        StringBuilder? fileSystemNameBuffer,
        int fileSystemNameSize);

    public static string Compute()
    {
        uint serial = 0;
        try
        {
            var root = Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\";
            GetVolumeInformationW(root, null, 0, out serial, out _, out _, null, 0);
        }
        catch { /* keep zero */ }

        var raw = $"{Environment.MachineName}|{serial:X8}|{Environment.ProcessorCount}|{Environment.OSVersion.Version}";
        return Hashing.Sha256String(raw)[..32];
    }
}
