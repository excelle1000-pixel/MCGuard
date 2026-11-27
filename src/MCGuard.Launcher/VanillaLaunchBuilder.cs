using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using System.Text.Json;

namespace MCGuard.Launcher;

/// <summary>
/// Builds a modern (1.13+) vanilla command line straight from the version JSON.
/// Natives are extracted to <c>versions/&lt;id&gt;/natives</c>; assets are expected
/// to already exist in the .minecraft folder.
/// </summary>
public static class VanillaLaunchBuilder
{
    public static LaunchPlan Build(
        string minecraftDir, string versionId, string javaPath, string playerName, int ramMb,
        bool disableAttachMechanism = true, bool camouflage = true)
    {
        var warnings = new List<string>();

        // Camouflage: run from a staged runtime with a random image name so
        // name-signature scanners do not see javaw.exe/java.exe.
        var effectiveJava = javaPath;
        string? stagingDirectory = null;
        if (camouflage)
        {
            var staged = StageRuntime(javaPath);
            effectiveJava = staged.JavaPath;
            stagingDirectory = staged.StageDirectory;
            if (staged.Warning is not null)
                warnings.Add(staged.Warning);
        }

        var versionDir = Path.Combine(minecraftDir, "versions", versionId);
        var jsonPath = Path.Combine(versionDir, versionId + ".json");

        if (!File.Exists(jsonPath))
            throw new FileNotFoundException($"Version JSON not found: {jsonPath}", jsonPath);

        using var doc = JsonDocument.Parse(File.ReadAllText(jsonPath));
        var root = doc.RootElement;

        var mainClass = root.TryGetProperty("mainClass", out var mc) && mc.GetString() is { Length: > 0 } s
            ? s
            : "net.minecraft.client.main.Main";

        var assetIndex = root.TryGetProperty("assetIndex", out var ai) && ai.TryGetProperty("id", out var aiId)
            ? aiId.GetString() ?? versionId
            : versionId;

        var assetsDir = Path.Combine(minecraftDir, "assets");
        var nativesDir = Path.Combine(versionDir, "natives");
        // Start clean so a previous wrong-arch extraction can't linger.
        if (Directory.Exists(nativesDir))
        {
            try { Directory.Delete(nativesDir, recursive: true); } catch { /* in use */ }
        }
        Directory.CreateDirectory(nativesDir);

        var classpath = new List<string>();
        if (root.TryGetProperty("libraries", out var libraries) && libraries.ValueKind == JsonValueKind.Array)
        {
            foreach (var library in libraries.EnumerateArray())
            {
                if (!RuleAllows(library))
                    continue;

                var name = library.TryGetProperty("name", out var n) ? n.GetString() ?? "" : "";
                if (!library.TryGetProperty("downloads", out var downloads) ||
                    !downloads.TryGetProperty("artifact", out var artifact) ||
                    !artifact.TryGetProperty("path", out var artifactPath))
                    continue;

                var relative = artifactPath.GetString();
                if (string.IsNullOrEmpty(relative))
                    continue;

                var full = Path.Combine(minecraftDir, "libraries", relative);
                if (!File.Exists(full))
                {
                    warnings.Add($"Missing library: {name}");
                    continue;
                }

                if (name.Contains(":natives-", StringComparison.OrdinalIgnoreCase) ||
                    name.Contains(":natives_", StringComparison.OrdinalIgnoreCase))
                {
                    // The version JSON's rules only check os.name, so the x86 and
                    // arm64 variants on Windows pass the rule filter too. Only the
                    // plain x64 variant is valid for this guarded JVM.
                    if (name.EndsWith("-x86", StringComparison.OrdinalIgnoreCase) ||
                        name.EndsWith("-arm64", StringComparison.OrdinalIgnoreCase))
                        continue;

                    try { ExtractNatives(full, nativesDir); }
                    catch (Exception ex) { warnings.Add($"Native extract failed for {name}: {ex.Message}"); }
                }
                else
                {
                    classpath.Add(full);
                }
            }
        }

        var clientJar = Path.Combine(versionDir, versionId + ".jar");
        if (File.Exists(clientJar))
            classpath.Add(clientJar);
        else
            warnings.Add("Client jar missing (versions/<id>/<id>.jar)");

        if (classpath.Count == 0)
            throw new InvalidOperationException("No classpath entries resolved; is the version installed?");

        var sb = new StringBuilder();
        sb.Append($"-Xmx{ramMb}M -Xms{Math.Min(ramMb, 1024)}M ");
        // Block runtime JVMTI attach (jcmd/jdb/VirtualMachine.attach/loadAgent).
        // This is the cheapest high-value mitigation against external Java cheats.
        // --allow-attach omits it for detection testing (the guardian still watches).
        if (disableAttachMechanism)
            sb.Append("-XX:+DisableAttachMechanism ");
        sb.Append("-XX:-UsePerfData ");
        sb.Append($"-Djava.library.path=\"{nativesDir}\" ");
        sb.Append($"-Dorg.lwjgl.librarypath=\"{nativesDir}\" ");
        sb.Append($"-cp \"{string.Join(Path.PathSeparator, classpath)}\" ");
        sb.Append(mainClass).Append(' ');
        sb.Append($"--username \"{Escape(playerName)}\" ");
        sb.Append($"--version \"{Escape(versionId)}\" ");
        sb.Append($"--gameDir \"{minecraftDir}\" ");
        sb.Append($"--assetsDir \"{assetsDir}\" ");
        sb.Append($"--assetIndex \"{Escape(assetIndex!)}\" ");
        sb.Append("--uuid 00000000000000000000000000000000 --accessToken 0 --userType legacy --versionType release");

        return new LaunchPlan(effectiveJava, sb.ToString(), minecraftDir, versionId, playerName,
            nativesDir, stagingDirectory, warnings);
    }

    private static bool RuleAllows(JsonElement library)
    {
        if (!library.TryGetProperty("rules", out var rules) || rules.ValueKind != JsonValueKind.Array)
            return true;

        var allowed = false;
        foreach (var rule in rules.EnumerateArray())
        {
            var action = rule.TryGetProperty("action", out var a) ? a.GetString() : "allow";
            var matches = true;

            if (rule.TryGetProperty("os", out var os))
            {
                if (os.TryGetProperty("name", out var osName))
                    matches &= string.Equals(osName.GetString(), "windows", StringComparison.OrdinalIgnoreCase);

                if (os.TryGetProperty("arch", out var arch) &&
                    string.Equals(arch.GetString(), "x86", StringComparison.OrdinalIgnoreCase))
                    matches = false; // 32-bit-only native, not usable from a 64-bit JVM
            }

            if (matches)
                allowed = string.Equals(action, "allow", StringComparison.OrdinalIgnoreCase);
        }

        return allowed;
    }

    /// <summary>
    /// Builds a throw-away runtime view: a real copy of <c>bin</c> (so the image
    /// can be renamed) plus junctions to <c>lib</c>/<c>conf</c>. The staged
    /// executable is renamed per launch so name-signature scanners miss it, and
    /// the copy does not inherit path-based AppCompat flags (e.g. RUNASADMIN).
    /// </summary>
    private static (string JavaPath, string? StageDirectory, string? Warning) StageRuntime(string javaPath)
    {
        try
        {
            var binDir = Path.GetDirectoryName(Path.GetFullPath(javaPath));
            if (binDir is null || !string.Equals(Path.GetFileName(binDir), "bin", StringComparison.OrdinalIgnoreCase))
                return (javaPath, null, "camouflage skipped: Java path is not <jdk>/bin/java*.exe");

            var jdkHome = Path.GetDirectoryName(binDir);
            if (jdkHome is null)
                return (javaPath, null, "camouflage skipped: cannot derive JDK home");

            if (!File.Exists(Path.Combine(binDir, "server", "jvm.dll")) &&
                !File.Exists(Path.Combine(binDir, "client", "jvm.dll")))
                return (javaPath, null, "camouflage skipped: no jvm.dll under bin");

            var stage = Path.Combine(Path.GetTempPath(), "mcguard-rt-" + Guid.NewGuid().ToString("N")[..10]);
            var stageBin = Path.Combine(stage, "bin");
            CopyDirectory(binDir, stageBin);

            foreach (var name in new[] { "lib", "conf" })
            {
                var target = Path.Combine(jdkHome, name);
                if (Directory.Exists(target))
                    CreateJunction(Path.Combine(stage, name), target);
            }

            if (!File.Exists(Path.Combine(stage, "lib", "modules")))
            {
                TryDelete(stage);
                return (javaPath, null, "camouflage skipped: staged lib/modules missing");
            }

            // Prefer the windowless launcher; the staged copy carries no RUNASADMIN flag.
            var exeName = File.Exists(Path.Combine(stageBin, "javaw.exe"))
                ? "javaw.exe"
                : Path.GetFileName(javaPath);
            var sourceExe = Path.Combine(stageBin, exeName);
            if (!File.Exists(sourceExe))
            {
                TryDelete(stage);
                return (javaPath, null, "camouflage skipped: staged Java executable missing");
            }

            var camoExe = Path.Combine(stageBin, "mc" + Guid.NewGuid().ToString("N")[..8] + ".exe");
            File.Move(sourceExe, camoExe);
            return (camoExe, stage, null);
        }
        catch (Exception ex)
        {
            return (javaPath, null, "camouflage skipped: " + ex.Message);
        }
    }

    private static void CopyDirectory(string source, string destination)
    {
        Directory.CreateDirectory(destination);
        foreach (var file in Directory.GetFiles(source))
            File.Copy(file, Path.Combine(destination, Path.GetFileName(file)), overwrite: true);
        foreach (var directory in Directory.GetDirectories(source))
            CopyDirectory(directory, Path.Combine(destination, Path.GetFileName(directory)));
    }

    private static void CreateJunction(string link, string target)
    {
        try
        {
            var psi = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"")
            {
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var process = Process.Start(psi);
            process?.WaitForExit(5000);
        }
        catch
        {
            // missing lib/modules is detected by the caller
        }
    }

    private static void TryDelete(string path)
    {
        try { Directory.Delete(path, recursive: true); } catch { /* locked */ }
    }

    private static void ExtractNatives(string jarPath, string destination)
    {
        using var archive = ZipFile.OpenRead(jarPath);
        foreach (var entry in archive.Entries)
        {
            if (string.IsNullOrEmpty(entry.Name))
                continue;

            var full = entry.FullName.Replace('\\', '/');
            if (full.StartsWith("META-INF/", StringComparison.OrdinalIgnoreCase))
                continue;

            // LWJGL stores natives as windows/x64/org/lwjgl/lwjgl.dll. Flatten so
            // java.library.path (the natives dir) resolves the bare DLL name.
            var name = Path.GetFileName(full);
            if (string.IsNullOrEmpty(name))
                continue;

            entry.ExtractToFile(Path.Combine(destination, name), overwrite: true);
        }
    }

    private static string Escape(string value) => value.Replace("\"", "\\\"");
}
