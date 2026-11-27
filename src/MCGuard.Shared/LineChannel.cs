using System.Text;

namespace MCGuard.Shared;

/// <summary>Newline-delimited JSON channel over any duplex stream (named pipe).</summary>
public sealed class LineChannel : IAsyncDisposable
{
    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false);

    private readonly Stream _stream;
    private readonly StreamReader _reader;
    private readonly StreamWriter _writer;
    private readonly SemaphoreSlim _sendLock = new(1, 1);

    public LineChannel(Stream stream)
    {
        _stream = stream;
        _reader = new StreamReader(stream, Utf8, detectEncodingFromByteOrderMarks: false,
            bufferSize: 4096, leaveOpen: true);
        _writer = new StreamWriter(stream, Utf8, bufferSize: 4096, leaveOpen: true)
        {
            AutoFlush = true,
            NewLine = "\n",
        };
    }

    public async Task SendAsync(GuardMessage message, CancellationToken ct = default)
    {
        // StreamWriter is not thread-safe; heartbeat, check events and shutdown
        // can all write concurrently.
        await _sendLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await _writer.WriteLineAsync(message.ToJson().AsMemory(), ct).ConfigureAwait(false);
        }
        finally
        {
            _sendLock.Release();
        }
    }

    public async Task<GuardMessage?> ReceiveAsync(CancellationToken ct = default)
    {
        var line = await _reader.ReadLineAsync(ct).ConfigureAwait(false);
        if (line is null)
            return null;
        if (string.IsNullOrWhiteSpace(line))
            return await ReceiveAsync(ct).ConfigureAwait(false);
        return GuardMessage.FromJson(line);
    }

    public async ValueTask DisposeAsync()
    {
        try { await _writer.DisposeAsync().ConfigureAwait(false); } catch { /* pipe already broken */ }
        try { _reader.Dispose(); } catch { /* ignore */ }
        try { await _stream.DisposeAsync().ConfigureAwait(false); } catch { /* ignore */ }
    }
}
