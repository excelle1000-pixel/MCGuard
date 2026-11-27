using System.Diagnostics;
using MCGuard.Guardian.Checks;
using MCGuard.Shared;

namespace MCGuard.Guardian;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        // Non-destructive inspection: run checks against a live pid and print
        // the results without owning or terminating the process.
        if (args.Contains("--diagnose"))
            return Diagnose(args);

        GuardianOptions options;
        try
        {
            options = GuardianOptions.Parse(args);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("MCGuard.Guardian: " + ex.Message);
            return 64;
        }

        using var log = new GuardianLog(options.LogPath);
        log.Write($"guardian starting (pipe={options.PipeName}, parent={options.ParentPid}, config={options.ConfigPath})");

        GuardConfig config;
        try
        {
            config = GuardConfig.Load(options.ConfigPath);
        }
        catch (Exception ex)
        {
            log.Write("config load failed, using defaults: " + ex.Message);
            config = GuardConfig.Default();
        }

        log.Write($"policy: contentRules={config.Detections.Count}, " +
                  $"toolPatterns={config.KnownCheatProcesses.Count}, " +
                  $"jarHashes={config.AllowedJarHashes.Count}");

        var server = new GuardianServer(options, config, log);
        var exit = await server.RunAsync();
        log.Write($"guardian exit code {exit}");
        return exit;
    }

    private static int Diagnose(string[] args)
    {
        var pid = 0;
        var configPath = "guard.config.json";
        string? natives = null;
        var overlayPaths = new List<string>();
        var overlayProcessPaths = new List<string>();
        for (var i = 0; i < args.Length; i++)
        {
            if (args[i] == "--pid" && i + 1 < args.Length)
                int.TryParse(args[++i], out pid);
            else if (args[i] == "--config" && i + 1 < args.Length)
                configPath = args[++i];
            else if (args[i] == "--natives" && i + 1 < args.Length)
                natives = args[++i];
            else if (args[i] == "--overlay" && i + 1 < args.Length)
                overlayPaths.Add(args[++i]);
            else if (args[i] == "--overlay-process" && i + 1 < args.Length)
                overlayProcessPaths.Add(args[++i]);
        }

        if (pid <= 0)
        {
            Console.Error.WriteLine("usage: MCGuard.Guardian --diagnose --pid <pid> [--config <path>]");
            return 64;
        }

        var config = GuardConfig.Load(configPath);
        using var game = Process.GetProcessById(pid);
        var results = CheckRunner.Run(game, config, null, natives, null, includeChildChecks: false).ToList();
        if (args.Contains("--text"))
            results.AddRange(TextIntegrityCheck.Run(game, config));
        if (args.Contains("--signatures"))
            results.AddRange(SignatureCheck.Run(game, config));
        if (args.Contains("--drivers"))
            results.AddRange(DriverBlocklistCheck.Run(config));
        foreach (var result in results)
            Console.WriteLine($"{result.Severity}\t{result.Check}\t{result.Message}\t{result.Detail}");

        foreach (var path in overlayPaths)
        {
            var decision = OverlayAllowlist.Evaluate(path, config);
            Console.WriteLine($"overlay\t{decision.Verdict}\t{decision.RuleId ?? "-"}\t" +
                              $"{decision.Version ?? "-"}\t{decision.Message}\t{path}");
        }

        foreach (var path in overlayProcessPaths)
        {
            var decision = OverlayAllowlist.EvaluateProcess(path, config);
            Console.WriteLine($"overlay-process\t{decision.Verdict}\t{decision.RuleId ?? "-"}\t" +
                              $"{decision.Version ?? "-"}\t{decision.Message}\t{path}");
        }

        Console.WriteLine($"results={results.Count} violations={results.Count(r => r.IsViolation)}");
        return results.Any(r => r.IsViolation) ? 2 : 0;
    }
}
