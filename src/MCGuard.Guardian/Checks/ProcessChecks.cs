using System.Diagnostics;
using MCGuard.Guardian.Native;
using MCGuard.Shared;

namespace MCGuard.Guardian.Checks;

internal static class DebuggerCheck
{
    public static IEnumerable<CheckResult> Run(Process game)
    {
        var results = new List<CheckResult>();
        try
        {
            if (DebuggerProbe.IsBeingDebugged(game.Handle))
            {
                results.Add(new CheckResult("debugger", Severity.Violation,
                    "A debugger is attached to the game process"));
            }
        }
        catch (Exception ex)
        {
            results.Add(new CheckResult("debugger", Severity.Warn,
                "Debugger probe failed", ex.Message));
        }
        return results;
    }
}

internal static class AttachCheck
{
    private static readonly string[] ToolNames =
    {
        "jcmd", "jstack", "jmap", "jdb", "jconsole", "jvisualvm", "visualvm", "jinfo",
    };

    public static IEnumerable<CheckResult> Run(Process game, GuardConfig config)
    {
        var results = new List<CheckResult>();

        // HotSpot creates this file while a dynamic (Attach API) agent is attaching.
        var attachFile = Path.Combine(Path.GetTempPath(), $".attach_pid{game.Id}");
        if (File.Exists(attachFile))
        {
            results.Add(new CheckResult("attach", Severity.Violation,
                "JVMTI dynamic attach in progress", attachFile));
        }



        foreach (var process in ProcessSnapshot.Capture())
        {
            if (ToolNames.Contains(process.NameWithoutExtension, StringComparer.OrdinalIgnoreCase))
            {
                results.Add(new CheckResult("attach", Severity.Warn,
                    $"JVMTI tool running: {process.NameWithoutExtension} (pid {process.Pid})"));
            }
        }

        return results;
    }
}

internal static class CheatProcessCheck
{
    public static IEnumerable<CheckResult> Run(GuardConfig config)
    {
        var results = new List<CheckResult>();
        if (config.KnownCheatProcesses.Count == 0)
            return results;

        var known = new HashSet<string>(config.KnownCheatProcesses, StringComparer.OrdinalIgnoreCase);
        foreach (var process in ProcessSnapshot.Capture())
        {
            if (known.Contains(process.NameWithoutExtension))
            {
                results.Add(new CheckResult("tools", Severity.Violation,
                    $"Known cheat/tool process running: {process.NameWithoutExtension}",
                    $"pid {process.Pid}"));
            }
        }
        return results;
    }
}

internal static class ChildProcessCheck
{
    public static IEnumerable<CheckResult> Run(Process game)
    {
        var results = new List<CheckResult>();
        foreach (var child in ProcessSnapshot.Capture().Where(p => p.ParentPid == game.Id))
        {
            results.Add(new CheckResult("children", Severity.Warn,
                $"Game spawned a child process: {child.Name}", $"pid {child.Pid}"));
        }
        return results;
    }
}
