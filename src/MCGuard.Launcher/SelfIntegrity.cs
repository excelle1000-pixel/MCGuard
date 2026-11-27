using MCGuard.Shared;

namespace MCGuard.Launcher;

/// <summary>Verifies the launcher's own install against manifest.json when present.</summary>
public static class SelfIntegrity
{
    /// <summary>Returns false when a present manifest is unreadable, fails its
    /// signature, has a hash mismatch, or contains a file that was added later.</summary>
    public static bool Report(string root, Action<string> log)
    {
        var manifestPath = Path.Combine(root, "manifest.json");
        if (!File.Exists(manifestPath))
        {
            log("Self-integrity: no manifest.json (dev build)");
            return true;
        }

        FileManifest manifest;
        try
        {
            manifest = Json.Deserialize<FileManifest>(File.ReadAllText(manifestPath))
                       ?? throw new InvalidOperationException("empty manifest");
            manifest.Files ??= new();
        }
        catch (Exception ex)
        {
            log("Self-integrity: manifest unreadable — " + ex.Message);
            return false;
        }

        var key = Environment.GetEnvironmentVariable("MCGUARD_MANIFEST_KEY");
        if (!string.IsNullOrEmpty(key))
        {
            if (!ManifestTooling.VerifySignature(manifest, key))
            {
                log("Self-integrity: MANIFEST SIGNATURE INVALID");
                return false;
            }
            log("Self-integrity: manifest signature valid");
        }
        else
        {
            log("Self-integrity: no MCGUARD_MANIFEST_KEY set; skipping signature check");
        }

        var results = ManifestTooling.VerifyDirectory(root, manifest);
        var bad = results.Where(r => !r.Ok).ToList();
        var extra = ManifestTooling.FindUnexpected(root, manifest);

        if (bad.Count == 0 && extra.Count == 0)
        {
            log($"Self-integrity: {results.Count} file(s) verified");
            return true;
        }

        log($"Self-integrity: {bad.Count} of {results.Count} file(s) FAILED, " +
            $"{extra.Count} unexpected file(s)");
        foreach (var failure in bad.Take(10))
            log($"    x {failure.Path}: {failure.Problem}");
        foreach (var file in extra.Take(10))
            log($"    + unexpected: {file}");
        return false;
    }
}
