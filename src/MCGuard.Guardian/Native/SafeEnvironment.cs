using System.Collections;
using System.Runtime.InteropServices;

namespace MCGuard.Guardian.Native;

/// <summary>
/// Builds the environment block handed to CreateProcessW. The game must not
/// inherit JVM startup options or other loader-injection variables from the
/// user session; otherwise a cheat can add a startup agent without touching the
/// command line, classpath, or game modules.
/// </summary>
internal static class SafeEnvironment
{
    private static readonly string[] BlockedExact =
    {
        "CLASSPATH",
        "__COMPAT_LAYER",
    };

    private static readonly string[] BlockedPrefixes =
    {
        "JAVA_",
        "JDK_",
        "_JAVA_",
        "JRE_",
        "MCGUARD_",
        "COR_",
        "CORECLR_",
        "COMPLUS_",
        "DOTNET_",
    };

    /// <summary>Variables removed from the most recent block, for logging.</summary>
    public static IReadOnlyList<string> LastBlocked { get; private set; } = Array.Empty<string>();

    public static IntPtr CreateBlock()
    {
        var blocked = new List<string>();
        var entries = new List<string>();

        foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables())
        {
            var key = entry.Key?.ToString();
            if (string.IsNullOrEmpty(key))
                continue;

            if (IsBlocked(key))
            {
                blocked.Add(key);
                continue;
            }

            entries.Add(key + "=" + (entry.Value?.ToString() ?? ""));
        }

        entries.Sort(StringComparer.OrdinalIgnoreCase);
        LastBlocked = blocked;

        // Environment blocks are NUL-separated key=value strings followed by a
        // second NUL. StringToHGlobalUni adds its own terminator.
        var block = string.Join('\0', entries) + "\0\0";
        return Marshal.StringToHGlobalUni(block);
    }

    private static bool IsBlocked(string key)
    {
        foreach (var exact in BlockedExact)
        {
            if (key.Equals(exact, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        foreach (var prefix in BlockedPrefixes)
        {
            if (key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }
}
