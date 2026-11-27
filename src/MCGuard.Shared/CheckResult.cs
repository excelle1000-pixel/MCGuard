namespace MCGuard.Shared;

public sealed record CheckResult(string Check, string Severity, string Message, string? Detail = null)
{
    public bool IsViolation => MCGuard.Shared.Severity.IsViolation(Severity);
}
