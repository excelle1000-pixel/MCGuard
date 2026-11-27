namespace MCGuard.Launcher;

public static class JavaLocator
{
    public static string? Find()
    {
        var javaHome = Environment.GetEnvironmentVariable("JAVA_HOME");
        if (!string.IsNullOrWhiteSpace(javaHome))
        {
            var candidate = Path.Combine(javaHome, "bin", "javaw.exe");
            if (File.Exists(candidate))
                return candidate;
        }

        foreach (var root in new[]
                 {
                     @"C:\Program Files\Eclipse Adoptium",
                     @"C:\Program Files\Java",
                     @"C:\Program Files\Microsoft",
                     @"C:\Program Files\Zulu",
                     @"C:\Program Files\BellSoft",
                 })
        {
            var found = Search(root);
            if (found is not null)
                return found;
        }

        var path = Environment.GetEnvironmentVariable("PATH") ?? "";
        foreach (var dir in path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                var candidate = Path.Combine(dir.Trim(), "javaw.exe");
                if (File.Exists(candidate))
                    return candidate;
            }
            catch { /* malformed PATH entry */ }
        }

        return null;
    }

    private static string? Search(string root)
    {
        try
        {
            if (!Directory.Exists(root))
                return null;
            foreach (var dir in Directory.EnumerateDirectories(root))
            {
                var candidate = Path.Combine(dir, "bin", "javaw.exe");
                if (File.Exists(candidate))
                    return candidate;
            }
        }
        catch { /* access denied etc. */ }
        return null;
    }
}
