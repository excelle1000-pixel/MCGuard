namespace MCGuard.Kernel;

public enum ProtectionState
{
    /// <summary>No driver present. User-mode checks only.</summary>
    Unsupported,

    /// <summary>Driver loaded and handle protection is live.</summary>
    Active,

    /// <summary>Driver loaded but a feature degraded (e.g. HVCI blocking callbacks).</summary>
    Degraded,
}

/// <summary>
/// The seam where the kernel component attaches. The guardian calls
/// <see cref="Protect"/> while the game is still suspended, before it runs.
/// </summary>
public interface IProcessProtection
{
    ProtectionState State { get; }
    string Description { get; }

    bool Protect(int processId, int trustedPid, out string detail);
    bool AllowPid(int processId, out string detail);
    void Release();

    IReadOnlyList<KernelViolation> PollViolations();

    /// <summary>Kernel-only: existing foreign handles to the protected process
    /// (opened before protection or via a kernel path). Empty in user mode.</summary>
    IReadOnlyList<KernelViolation> PollForeignHandles();
}
