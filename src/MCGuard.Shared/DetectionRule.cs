namespace MCGuard.Shared;

/// <summary>
/// One data-driven detection rule. This mirrors the lesson from Vanguard's
/// section layout: most of a modern anticheat is *content* (rules/signatures)
/// evaluated by a small engine, not hard-coded checks.
/// </summary>
public sealed class DetectionRule
{
    /// <summary>Stable identifier, also used as the event check name (content:&lt;id&gt;).</summary>
    public string Id { get; set; } = "";

    /// <summary>process | module | argv</summary>
    public string Scope { get; set; } = "process";

    public string Pattern { get; set; } = "";

    /// <summary>true = whole-string equality; false = substring.</summary>
    public bool MatchExact { get; set; }

    public string Severity { get; set; } = MCGuard.Shared.Severity.Violation;

    public string Description { get; set; } = "";

    public bool Enabled { get; set; } = true;
}

public sealed class DetectionPack
{
    public List<DetectionRule> Rules { get; set; } = new();
}
