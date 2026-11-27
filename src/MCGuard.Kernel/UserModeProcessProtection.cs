namespace MCGuard.Kernel;

/// <summary>
/// Default implementation used when no driver is installed. It intentionally
/// reports Unsupported instead of pretending to protect anything.
/// </summary>
public sealed class UserModeProcessProtection : IProcessProtection
{
    public ProtectionState State => ProtectionState.Unsupported;

    public string Description =>
        "No kernel driver installed. Handle-level protection is unavailable; " +
        "the guardian relies on process/module/memory/debugger checks only.";

    public bool Protect(int processId, int trustedPid, out string detail)
    {
        detail = Description;
        return false;
    }

    public bool AllowPid(int processId, out string detail)
    {
        detail = Description;
        return false;
    }

    public void Release()
    {
        // nothing to release
    }

    public IReadOnlyList<KernelViolation> PollViolations() => Array.Empty<KernelViolation>();

    public IReadOnlyList<KernelViolation> PollForeignHandles() => Array.Empty<KernelViolation>();
}
