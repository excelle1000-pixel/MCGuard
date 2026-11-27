namespace MCGuard.Guardian;

/// <summary>Timestamped logger: stderr always, optional file for post-mortems.</summary>
public sealed class GuardianLog : IDisposable
{
    private readonly object _gate = new();
    private readonly StreamWriter? _file;

    public GuardianLog(string? path)
    {
        if (!string.IsNullOrWhiteSpace(path))
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
                _file = new StreamWriter(path, append: true) { AutoFlush = true };
            }
            catch
            {
                _file = null;
            }
        }
    }

    public void Write(string message)
    {
        var line = $"[{DateTime.Now:HH:mm:ss.fff}] {message}";
        lock (_gate)
        {
            Console.Error.WriteLine(line);
            try { _file?.WriteLine(line); } catch { /* logging must never throw */ }
        }
    }

    public void Dispose() => _file?.Dispose();
}
