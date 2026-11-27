namespace MCGuard.Shared;

/// <summary>
/// Wildcard byte signature (TLAC-style): tokens are hex bytes or <c>??</c>.
/// Example: <c>48 89 5C 24 ? 48 89 74 24 ? 57 48 83 EC ?</c>
/// </summary>
public sealed class SignatureRule
{
    public string Id { get; set; } = "";
    public string Pattern { get; set; } = "";
    public string Severity { get; set; } = MCGuard.Shared.Severity.Violation;
    public string Description { get; set; } = "";
    public bool Enabled { get; set; } = true;
}

public sealed class SignaturePack
{
    public List<SignatureRule> Signatures { get; set; } = new();
}
