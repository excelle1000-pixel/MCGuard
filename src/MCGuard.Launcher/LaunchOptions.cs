namespace MCGuard.Launcher;

/// <summary>Optional command-line overrides, including a headless-ish auto-launch
/// used for scripted testing. The UI still exists; --auto just starts the game.</summary>
public sealed class LaunchOptions
{
    public string? Version { get; private set; }
    public string? User { get; private set; }
    public string? Java { get; private set; }
    public string? Directory { get; private set; }
    public int? RamMb { get; private set; }
    public bool Auto { get; private set; }

    /// <summary>Testing only: leave the JVM attach mechanism enabled so the
    /// guardian can demonstrate detecting an attach instead of refusing it.</summary>
    public bool AllowAttach { get; private set; }

    /// <summary>Disable the staged/renamed JVM runtime (for troubleshooting).</summary>
    public bool NoCamouflage { get; private set; }

    /// <summary>Set when a test-only flag was supplied without MCGUARD_DEV=1.</summary>
    public bool TestFlagIgnored { get; private set; }

    /// <summary>This instance was restarted by the UAC elevated-supervisor fallback.</summary>
    public bool ElevatedFallback { get; private set; }

    private static bool DevMode =>
        string.Equals(Environment.GetEnvironmentVariable("MCGUARD_DEV"), "1",
            StringComparison.Ordinal);

    public static LaunchOptions Parse(string[] args)
    {
        var options = new LaunchOptions();
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--version": options.Version = Next(args, ref i); break;
                case "--user": options.User = Next(args, ref i); break;
                case "--java": options.Java = Next(args, ref i); break;
                case "--dir": options.Directory = Next(args, ref i); break;
                case "--ram":
                    if (int.TryParse(Next(args, ref i), out var mb))
                        options.RamMb = mb;
                    break;
                case "--auto": options.Auto = true; break;
                case "--elevated-fallback": options.ElevatedFallback = true; break;
                case "--allow-attach":
                    if (DevMode) options.AllowAttach = true;
                    else options.TestFlagIgnored = true;
                    break;
                case "--no-camouflage":
                    if (DevMode) options.NoCamouflage = true;
                    else options.TestFlagIgnored = true;
                    break;
            }
        }
        return options;
    }

    private static string? Next(string[] args, ref int i) =>
        i + 1 < args.Length ? args[++i] : null;
}
