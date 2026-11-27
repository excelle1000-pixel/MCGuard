namespace MCGuard.Shared;

/// <summary>
/// A narrowly-scoped compatibility rule for a signed third-party overlay.
/// All three conditions must hold: the module lives under one of
/// <see cref="PathContains"/>, its file name matches one of
/// <see cref="ModulePatterns"/>, and its Authenticode signer contains
/// <see cref="SignerContains"/>. Name-only or path-only allowlisting would be a
/// bypass, so neither is sufficient on its own.
/// </summary>
public sealed class OverlayRule
{
    public string Id { get; set; } = "";

    /// <summary>DisplayName fragment used to find the install in the uninstall
    /// registry (e.g. "Discord", "Medal").</summary>
    public string RegistryName { get; set; } = "";

    public string SignerContains { get; set; } = "";
    public List<string> PathContains { get; set; } = new();
    public List<string> ModulePatterns { get; set; } = new();

    /// <summary>Signed vendor executables allowed to open the protected game
    /// (the overlay injector/helper processes).</summary>
    public List<string> ProcessPatterns { get; set; } = new();

    public bool Enabled { get; set; } = true;
}

public sealed class OverlayPack
{
    public List<OverlayRule> Overlays { get; set; } = new();
}
