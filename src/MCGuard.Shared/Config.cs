namespace MCGuard.Shared;

/// <summary>
/// Guardian policy. Loaded from <c>guard.config.json</c> next to the binaries.
/// Everything is deny-by-default where the check supports it.
/// </summary>
public sealed class GuardConfig
{
    /// <summary>Directories whose DLLs are considered legitimate to load into the JVM.</summary>
    public List<string> AllowedModuleDirectories { get; set; } = new();

    /// <summary>SHA-256 of every jar/classpath entry the launcher is allowed to run.
    /// Empty list = integrity checking disabled (warn only).</summary>
    public List<string> AllowedJarHashes { get; set; } = new();

    /// <summary>Process image names (no path, no .exe required) treated as cheats/tools.</summary>
    public List<string> KnownCheatProcesses { get; set; } = new();

    /// <summary>JVM arguments that must never appear on a guarded command line.</summary>
    public List<string> ForbiddenJvmArgs { get; set; } = new();

    /// <summary>Files/directories that indicate an installed cheat. Relative
    /// entries are resolved against the game directory; <c>*</c> is allowed.</summary>
    public List<string> ForbiddenArtifacts { get; set; } = new();

    /// <summary>Require Authenticode on every non-system module. Off by default:
    /// stock Game JVMs load unsigned jars/extracted natives.</summary>
    public bool RequireSignedModules { get; set; }

    /// <summary>Require the launcher-supplied Java executable and its jvm.dll to
    /// be trusted and to carry a known JDK vendor signature. On by default.</summary>
    public bool RequireSignedJava { get; set; } = true;

    /// <summary>Signer-subject fragments accepted for java.exe/jvm.dll. An empty
    /// list still requires a trusted signature but accepts any publisher.</summary>
    public List<string> AllowedJavaSigners { get; set; } = new()
    {
        "Eclipse.org Foundation",
        "Eclipse Foundation",
        "Eclipse Adoptium",
        "Oracle America",
        "Oracle Corporation",
        "Azul Systems",
        "BellSoft",
        "Microsoft Corporation",
        "Amazon.com",
        "Amazon Web Services",
        "Red Hat",
        "SAP SE",
        "IBM",
        "International Business Machines",
        "JetBrains",
        "GraalVM",
    };

    /// <summary>Kill the game on the first violation. If false, violations are
    /// reported but the game keeps running (useful for tuning).</summary>
    public bool TerminateOnViolation { get; set; } = true;

    /// <summary>Launcher must send a heartbeat at least this often.</summary>
    public int HeartbeatTimeoutMs { get; set; } = 15_000;

    /// <summary>Interval between full check sweeps.</summary>
    public int ScanIntervalMs { get; set; } = 2_000;

    /// <summary>Grace period after JVM start before module/child checks fire.</summary>
    public int StartupGraceMs { get; set; } = 8_000;

    /// <summary>Data-driven rules, merged from a sibling <c>detections.json</c>.</summary>
    public List<DetectionRule> Detections { get; set; } = new();

    /// <summary>Wildcard byte signatures, merged from a sibling <c>signatures.json</c>.</summary>
    public List<SignatureRule> Signatures { get; set; } = new();

    /// <summary>Signed overlay compatibility rules (Discord, Medal).</summary>
    public List<OverlayRule> Overlays { get; set; } = new()
    {
        new OverlayRule
        {
            Id = "discord-overlay",
            RegistryName = "Discord",
            SignerContains = "Discord Inc.",
            PathContains = new() { @"\Discord\" },
            ModulePatterns = new() { "DiscordHook*.dll", "discord_overlay_sdk_*.dll" },
            ProcessPatterns = new() { "Discord*.exe" },
        },
        new OverlayRule
        {
            Id = "medal-overlay",
            RegistryName = "Medal",
            // Current Medal builds use "Medal B.V."; older HookDLLs used
            // "Ferox Games B.V.". The exact file SHA-256 remains the gate.
            SignerContains = "B.V.",
            PathContains = new() { @"\Medal\" },
            ModulePatterns = new() { "medal-hook*-v2.dll", "medal-openxr*.dll", "medal-steam-hooks*.dll" },
            ProcessPatterns = new() { "Medal*.exe" },
        },
    };

    /// <summary>Modules where an inline hook originating from an allowed overlay
    /// is tolerated (rendering path). JVM/LWJGL stay strict.</summary>
    public List<string> OverlayHookableTextModules { get; set; } = new()
    {
        "glfw.dll", "vulkan-1.dll", "opengl32.dll",
    };

    /// <summary>Attribute .text patches to allowed overlays instead of killing.
    /// Disable for strict mode (overlays then trip the text check).</summary>
    public bool AllowOverlayTextHooks { get; set; } = true;

    /// <summary>On-machine version/hash database for overlays. Set by
    /// <see cref="Load"/> to the sibling <c>overlays.db.json</c>.</summary>
    public string OverlayDatabasePath { get; set; } = "";

    /// <summary>Loaded driver image names (without extension) treated as
    /// abusable BYOVD primitives. Warning by default.</summary>
    public List<string> BlockedKernelDrivers { get; set; } = new()
    {
        "winring0", "winring0x64", "winring0_1_2_0",
        "rtcore64", "gdrv", "iqvw64e",
        "inpoutx64", "inpout32", "ntiolib", "alsysio", "alsysio64",
        "cpuz", "atszio", "atszio64", "glckio2", "enetechio",
        "asusgio", "asupdateio", "bs_def", "citmdrv", "se64",
        "winiob", "aida64driver", "nvflash", "zemana", "driveragent", "genericdrv",
    };

    /// <summary>Scan private executable memory for manually mapped PE images.</summary>
    public bool DetectManualMappedImages { get; set; } = true;

    /// <summary>Flag threads whose start address is not backed by a module.</summary>
    public bool DetectUnbackedThreads { get; set; } = true;

    /// <summary>Analyse raw mouse-packet timing while the game is foreground.
    /// This is warning-only; high polling rates are legitimate.</summary>
    public bool EnablePollingRateDetection { get; set; } = true;

    /// <summary>Rewrite the game window title periodically so title-based
    /// targeting does not see "Minecraft".</summary>
    public bool CamouflageWindowTitle { get; set; } = true;

    /// <summary>Use MCGuardKernel.sys for handle-level protection when present.
    /// Falls back to user-mode only if the driver is unavailable.</summary>
    public bool UseKernelProtection { get; set; } = true;

    /// <summary>Modules whose .text is compared against disk (inline-hook
    /// detection). Empty disables the check.</summary>
    public List<string> ProtectedTextModules { get; set; } = new()
    {
        "jvm.dll", "glfw.dll", "lwjgl.dll", "vulkan-1.dll",
        "opengl32.dll", "lwjgl_opengl.dll",
    };

    public static GuardConfig Default() => new()
    {
        AllowedModuleDirectories = new List<string>
        {
            @"C:\Windows",
            @"C:\Program Files",
            @"C:\Program Files (x86)",
            @"C:\Program Files\Java",
            @"C:\Program Files\Eclipse Adoptium",
        },
        KnownCheatProcesses = new List<string>
        {
            "cheatengine", "cheatengine-x86_64", "cheatengine-i386",
            "x64dbg", "x32dbg", "ollydbg", "windbg", "ida64", "ida32",
            "processhacker", "systeminformer", "scylla", "scylla_x64",
            "frida", "frida-helper", "frida-server",
            "injector", "extremeinjector", "ghinjector",
            "vape", "vapev4", "vapeinjector", "vape-injector", "vape injector", "vape lite", "vapeclient",
            "lunarclient", "badlion", "labymod",  // third-party clients that bypass integrity
        },
        ForbiddenJvmArgs = new List<string>
        {
            "-agentlib:jdwp", "-Xrunjdwp", "-Xdebug", "-agentpath:", "-javaagent:",
            "-XX:+StartAttachListener", "-XX:-DisableAttachMechanism",
        },
        ForbiddenArtifacts = new List<string>
        {
            "vape", "vape.jar", "vape.dll", "vape.json", "vape*.jar", "vape*.dll",
            "mods/vape*", "mods/*vape*",
            "%APPDATA%\\.vape*", "%APPDATA%\\vape*",
            "%LOCALAPPDATA%\\.vape*", "%LOCALAPPDATA%\\vape*",
        },
    };

    public void Save(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        File.WriteAllText(path, Json.Serialize(this));
    }

    public static GuardConfig Load(string path)
    {
        if (!File.Exists(path))
        {
            var defaults = Default();
            defaults.Save(path);
            return defaults;
        }
        var cfg = Json.Deserialize<GuardConfig>(File.ReadAllText(path)) ?? Default();
        cfg.Normalise();

        // Detection content lives next to the policy, like Vanguard's
        // rules/signature blobs living outside the code path.
        try
        {
            var dir = Path.GetDirectoryName(Path.GetFullPath(path))!;
            var packPath = Path.Combine(dir, "detections.json");
            if (File.Exists(packPath))
            {
                var pack = Json.Deserialize<DetectionPack>(File.ReadAllText(packPath));
                if (pack?.Rules is { Count: > 0 })
                    cfg.Detections.AddRange(pack.Rules);
            }

            var sigPath = Path.Combine(dir, "signatures.json");
            if (File.Exists(sigPath))
            {
                var sigs = Json.Deserialize<SignaturePack>(File.ReadAllText(sigPath));
                if (sigs?.Signatures is { Count: > 0 })
                    cfg.Signatures.AddRange(sigs.Signatures);
            }

            var overlayPath = Path.Combine(dir, "overlays.json");
            if (File.Exists(overlayPath))
            {
                var pack = Json.Deserialize<OverlayPack>(File.ReadAllText(overlayPath));
                if (pack?.Overlays is { Count: > 0 })
                {
                    // Replace, do not merge: otherwise the compiled-in defaults
                    // would remain active after an operator narrows the policy.
                    cfg.Overlays = pack.Overlays;
                }
            }

            cfg.OverlayDatabasePath = Path.Combine(dir, "overlays.db.json");
        }
        catch
        {
            // a malformed content pack must not take the guardian down
        }

        return cfg;
    }

    private void Normalise()
    {
        AllowedModuleDirectories ??= new();
        AllowedJarHashes ??= new();
        KnownCheatProcesses ??= new();
        ForbiddenJvmArgs ??= new();
        ForbiddenArtifacts ??= new();
        Detections ??= new();
        Signatures ??= new();
        AllowedJavaSigners ??= new();
        Overlays ??= new();
        foreach (var overlay in Overlays)
        {
            overlay.PathContains ??= new();
            overlay.ModulePatterns ??= new();
            overlay.ProcessPatterns ??= new();
        }
        OverlayHookableTextModules ??= new();
        BlockedKernelDrivers ??= new();
        ProtectedTextModules ??= new();
        if (HeartbeatTimeoutMs <= 0) HeartbeatTimeoutMs = 15_000;
        if (ScanIntervalMs <= 0) ScanIntervalMs = 2_000;
        if (StartupGraceMs < 0) StartupGraceMs = 0;
    }
}
