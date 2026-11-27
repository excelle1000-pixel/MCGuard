using System.Text;
using MCGuard.Shared;

namespace MCGuard.Guardian;

/// <summary>
/// Append-only, HMAC-chained session log. Each record commits to the previous
/// MAC, so truncation/reordering/editing is detectable. The key is the one-time
/// handshake token shared with the launcher.
///
/// This is the user-mode analogue of Vanguard's crash/forensic logging: the
/// agent leaves behind a verifiable trail even if it is terminated mid-session.
/// </summary>
public sealed class SessionLedger : IDisposable
{
    private readonly StreamWriter _writer;
    private readonly string _key;
    private readonly object _gate = new();
    private string _prev = "GENESIS";
    private long _seq;
    private bool _disposed;

    public SessionLedger(string directory, string key, object header)
    {
        Directory.CreateDirectory(directory);
        FilePath = Path.Combine(directory,
            $"session-{DateTime.UtcNow:yyyyMMdd-HHmmss}-{Environment.ProcessId}.jsonl");
        _key = key;
        _writer = new StreamWriter(FilePath, append: false, new UTF8Encoding(false)) { AutoFlush = true };
        Append(new { type = "header", header });
    }

    public string FilePath { get; }

    public string HeadHash
    {
        get { lock (_gate) return _prev; }
    }

    public void Append(object record)
    {
        lock (_gate)
        {
            if (_disposed)
                return;
            try
            {
                var seq = ++_seq;
                var utc = DateTime.UtcNow.ToString("O");
                var body = Json.Serialize(record);
                var mac = Hashing.HmacSha256($"{_prev}|{seq}|{utc}|{body}", _key);
                _prev = mac;
                _writer.WriteLine(Json.Serialize(new { seq, utc, body, mac }));
            }
            catch
            {
                // Ledger writes must never take down a monitoring sweep.
            }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
                return;
            _disposed = true;
            try { _writer.Dispose(); } catch { /* ignore */ }
        }
    }
}
