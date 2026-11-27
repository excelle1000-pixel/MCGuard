using System.Runtime.Versioning;
using Microsoft.Win32;
using MCGuard.Shared;

namespace MCGuard.Guardian.Checks;

internal sealed record OverlayInstall(string Id, string DisplayName, string Version, string Location);

/// <summary>Discovers installed overlays from the uninstall registry.</summary>
[SupportedOSPlatform("windows")]
internal static class OverlayDiscovery
{
    private static readonly object Gate = new();
    private static List<OverlayInstall> _cache = new();
    private static DateTime _cacheAt = DateTime.MinValue;

    public static OverlayInstall? ForRule(OverlayRule rule, string? modulePath = null)
    {
        var installs = Find();

        // If several builds are installed (stable + Canary), prefer the one whose
        // install root actually contains the loaded module.
        if (!string.IsNullOrWhiteSpace(modulePath))
        {
            foreach (var install in installs)
            {
                if (!install.Id.Equals(rule.Id, StringComparison.OrdinalIgnoreCase) ||
                    string.IsNullOrWhiteSpace(install.Location))
                    continue;

                try
                {
                    var root = Path.GetFullPath(install.Location).TrimEnd('\\') + "\\";
                    if (Path.GetFullPath(modulePath).StartsWith(root,
                            StringComparison.OrdinalIgnoreCase))
                        return install;
                }
                catch
                {
                    // malformed path; fall through to name matching
                }
            }
        }

        // Prefer an exact DisplayName match over a prefix match.
        foreach (var install in installs)
        {
            if (!string.IsNullOrWhiteSpace(rule.RegistryName) &&
                install.DisplayName.Equals(rule.RegistryName, StringComparison.OrdinalIgnoreCase))
                return install;
        }

        foreach (var install in installs)
        {
            if (install.Id.Equals(rule.Id, StringComparison.OrdinalIgnoreCase))
                return install;
            if (!string.IsNullOrWhiteSpace(rule.RegistryName) &&
                install.DisplayName.Contains(rule.RegistryName, StringComparison.OrdinalIgnoreCase))
                return install;
        }
        return null;
    }

    public static IReadOnlyList<OverlayInstall> Find()
    {
        lock (Gate)
        {
            if (_cache.Count > 0 && DateTime.UtcNow - _cacheAt < TimeSpan.FromSeconds(60))
                return _cache;

            var found = new List<OverlayInstall>();

            foreach (var hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
            {
                foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
                {
                    try
                    {
                        using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                        using var uninstall = baseKey.OpenSubKey(
                            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
                        if (uninstall is null)
                            continue;

                        foreach (var subName in uninstall.GetSubKeyNames())
                        {
                            try
                            {
                                using var sub = uninstall.OpenSubKey(subName);
                                if (sub is null)
                                    continue;

                                if (sub.GetValue("DisplayName") is not string display ||
                                    string.IsNullOrWhiteSpace(display))
                                    continue;

                                var id = display.Contains("Discord", StringComparison.OrdinalIgnoreCase)
                                    ? "discord-overlay"
                                    : display.Contains("Medal", StringComparison.OrdinalIgnoreCase)
                                        ? "medal-overlay"
                                        : null;
                                if (id is null)
                                    continue;

                                var version = sub.GetValue("DisplayVersion") as string ?? "";
                                var location = sub.GetValue("InstallLocation") as string ?? "";

                                if (string.IsNullOrWhiteSpace(location))
                                {
                                    // DisplayName is not a file name; invalid path
                                    // characters must not abort the whole registry view.
                                    try
                                    {
                                        var fallback = Path.Combine(
                                            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                                            display);
                                        if (Directory.Exists(fallback))
                                            location = fallback;
                                    }
                                    catch
                                    {
                                        // no fallback; the install is still recorded
                                    }
                                }

                                found.Add(new OverlayInstall(id, display, version, location));
                            }
                            catch
                            {
                                // unreadable uninstall entry; keep scanning
                            }
                        }
                    }
                    catch
                    {
                        // registry view unavailable; keep looking
                    }
                }
            }

            _cache = found
                .GroupBy(i => i.Id + "|" + i.Version + "|" + i.Location,
                    StringComparer.OrdinalIgnoreCase)
                .Select(g => g.First())
                .ToList();
            _cacheAt = DateTime.UtcNow;
            return _cache;
        }
    }
}
