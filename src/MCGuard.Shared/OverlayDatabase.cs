using System.Text;

namespace MCGuard.Shared;

public sealed class OverlayDbEntry
{
    public string Id { get; set; } = "";
    public string Version { get; set; } = "";
    public string SignerContains { get; set; } = "";
    public Dictionary<string, string> Files { get; set; } = new();
}

/// <summary>
/// On-machine database of known overlay builds: version → file SHA-256. Generated
/// by <c>tools/Build-OverlayDb.ps1</c> from the installed, signed binaries.
/// </summary>
public sealed class OverlayDb
{
    public List<OverlayDbEntry> Overlays { get; set; } = new();
    public string? Signature { get; set; }

    public string CanonicalPayload()
    {
        var sb = new StringBuilder();
        foreach (var entry in Overlays
                     .OrderBy(e => e.Id, StringComparer.Ordinal)
                     .ThenBy(e => e.Version, StringComparer.Ordinal))
        {
            sb.Append(entry.Id).Append('|')
              .Append(entry.Version).Append('|')
              .Append(entry.SignerContains).Append('|');

            foreach (var file in entry.Files.OrderBy(f => f.Key, StringComparer.Ordinal))
                sb.Append(file.Key).Append(':').Append(file.Value).Append(';');

            sb.Append('\n');
        }
        return sb.ToString();
    }

    public OverlayDb Sign(string key)
    {
        Signature = Hashing.HmacSha256(CanonicalPayload(), key);
        return this;
    }

    public bool VerifySignature(string key) =>
        !string.IsNullOrEmpty(Signature) &&
        Hashing.FixedTimeEquals(Hashing.HmacSha256(CanonicalPayload(), key), Signature);
}
