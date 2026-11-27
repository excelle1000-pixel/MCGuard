namespace MCGuard.Guardian;

public sealed class GuardianOptions
{
    public string PipeName { get; private set; } = "";
    public string Token { get; private set; } = "";
    public int ParentPid { get; private set; }
    public string ConfigPath { get; private set; } = "guard.config.json";
    public string? LogPath { get; private set; }

    public static GuardianOptions Parse(string[] args)
    {
        var o = new GuardianOptions
        {
            // Preferred channel: the launcher passes the token through the
            // child environment, not argv. --token remains for the test scripts.
            Token = Environment.GetEnvironmentVariable("MCGUARD_SESSION_TOKEN") ?? "",
        };
        for (int i = 0; i < args.Length; i++)
        {
            var key = args[i];
            string? Next() => i + 1 < args.Length ? args[++i] : null;
            switch (key)
            {
                case "--pipe": o.PipeName = Next() ?? o.PipeName; break;
                case "--token": o.Token = Next() ?? o.Token; break;
                case "--parent":
                    if (int.TryParse(Next(), out var pid)) o.ParentPid = pid;
                    break;
                case "--config": o.ConfigPath = Next() ?? o.ConfigPath; break;
                case "--log": o.LogPath = Next(); break;
            }
        }
        if (string.IsNullOrWhiteSpace(o.PipeName))
            throw new ArgumentException("missing --pipe");
        if (string.IsNullOrWhiteSpace(o.Token))
            throw new ArgumentException("missing --token");
        if (o.ParentPid <= 0)
            throw new ArgumentException("missing --parent");
        return o;
    }
}
