namespace MCGuard.Shared;

public sealed class ManifestEntry
{
    public string Path { get; set; } = "";
    public long Size { get; set; }
    public string Sha256 { get; set; } = "";
}

/// <summary>
/// File integrity manifest for the launcher's own installation. The signature is
/// an HMAC-SHA256 for this prototype; swap for RSA/ECDSA + an embedded public key
/// before shipping anything real (see docs/THREAT-MODEL.md).
/// </summary>
public sealed class FileManifest
{
    public int FormatVersion { get; set; } = 1;
    public string CreatedUtc { get; set; } = DateTime.UtcNow.ToString("O");
    public List<ManifestEntry> Files { get; set; } = new();
    public string? Signature { get; set; }

    /// <summary>Canonical, order-independent payload that the signature covers.</summary>
    public string CanonicalPayload()
    {
        var sb = new System.Text.StringBuilder();
        foreach (var e in Files.OrderBy(f => f.Path, StringComparer.OrdinalIgnoreCase))
            sb.Append(e.Path.Replace('\\', '/')).Append('|')
              .Append(e.Size).Append('|')
              .Append(e.Sha256).Append('\n');
        return sb.ToString();
    }
}

public sealed record ManifestVerifyResult(string Path, bool Ok, string? Problem);

public static class ManifestTooling
{
    public static FileManifest Build(string root)
    {
        root = Path.GetFullPath(root);
        var manifest = new FileManifest();
        foreach (var file in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
        {
            var rel = Path.GetRelativePath(root, file);
            if (ShouldSkip(rel)) continue;
            var info = new FileInfo(file);
            manifest.Files.Add(new ManifestEntry
            {
                Path = rel.Replace('\\', '/'),
                Size = info.Length,
                Sha256 = Hashing.Sha256File(file),
            });
        }
        manifest.Files.Sort((a, b) => string.Compare(a.Path, b.Path, StringComparison.OrdinalIgnoreCase));
        return manifest;
    }

    public static FileManifest Sign(FileManifest manifest, string key)
    {
        manifest.Signature = Hashing.HmacSha256(manifest.CanonicalPayload(), key);
        return manifest;
    }

    public static bool VerifySignature(FileManifest manifest, string key) =>
        !string.IsNullOrEmpty(manifest.Signature) &&
        Hashing.FixedTimeEquals(
            Hashing.HmacSha256(manifest.CanonicalPayload(), key),
            manifest.Signature);

    public static IReadOnlyList<ManifestVerifyResult> VerifyDirectory(string root, FileManifest manifest)
    {
        root = Path.GetFullPath(root);
        var results = new List<ManifestVerifyResult>();
        foreach (var entry in manifest.Files)
        {
            var full = Path.Combine(root, entry.Path.Replace('/', Path.DirectorySeparatorChar));
            if (!File.Exists(full))
            {
                results.Add(new ManifestVerifyResult(entry.Path, false, "missing"));
                continue;
            }
            var info = new FileInfo(full);
            if (info.Length != entry.Size)
            {
                results.Add(new ManifestVerifyResult(entry.Path, false, "size mismatch"));
                continue;
            }
            var hash = Hashing.Sha256File(full);
            if (!Hashing.FixedTimeEquals(hash, entry.Sha256))
            {
                results.Add(new ManifestVerifyResult(entry.Path, false, "hash mismatch"));
                continue;
            }
            results.Add(new ManifestVerifyResult(entry.Path, true, null));
        }
        return results;
    }

    public static IReadOnlyList<string> FindUnexpected(string root, FileManifest manifest)
    {
        root = Path.GetFullPath(root);
        var known = new HashSet<string>(
            manifest.Files.Select(f => f.Path.Replace('\\', '/')),
            StringComparer.OrdinalIgnoreCase);
        var extra = new List<string>();

        try
        {
            foreach (var file in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
            {
                var rel = Path.GetRelativePath(root, file).Replace('\\', '/');
                if (ShouldSkip(rel) || known.Contains(rel))
                    continue;
                extra.Add(rel);
            }
        }
        catch
        {
            // best-effort; a directory we cannot enumerate is not an add-file
        }

        return extra;
    }

    public static bool ShouldSkip(string relativePath)
    {
        var p = relativePath.Replace('\\', '/');
        return p.StartsWith("logs/", StringComparison.OrdinalIgnoreCase)
            || p.EndsWith(".log", StringComparison.OrdinalIgnoreCase)
            || p.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase)
            || p.Equals("manifest.json", StringComparison.OrdinalIgnoreCase)
            || p.Equals("manifest.sig", StringComparison.OrdinalIgnoreCase);
    }
}
