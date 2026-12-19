using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace SmtpTlsAnalyzer.Core.Smtp;

public sealed record SmtpReply(int Code, List<string> Lines)
{
    public string FirstLine => Lines.Count > 0 ? Lines[0] : string.Empty;
    public string CombinedText => string.Join(" | ", Lines);
    public bool IsPositiveCompletion => Code >= 200 && Code < 300;
}

/// <summary>
/// Safe, read-only SMTP diagnostic client.
/// Strictly executes ONLY Banner / EHLO / STARTTLS / Post-TLS EHLO / QUIT.
/// Never sends MAIL FROM, RCPT TO, DATA, or AUTH.
/// </summary>
public sealed class SmtpProtocolClient : IAsyncDisposable
{
    private TcpClient? _tcp;
    private Stream? _stream;
    private StreamReader? _reader;
    private StreamWriter? _writer;

    public Stream? BaseStream => _stream;

    public async Task ConnectAsync(string hostOrIp, int port, int timeoutMs, CancellationToken cancellationToken)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(Math.Max(1000, timeoutMs));

        _tcp = new TcpClient();
        if (IPAddress.TryParse(hostOrIp, out var ip))
        {
            await _tcp.ConnectAsync(ip, port, cts.Token).ConfigureAwait(false);
        }
        else
        {
            await _tcp.ConnectAsync(hostOrIp, port, cts.Token).ConfigureAwait(false);
        }

        _tcp.ReceiveTimeout = timeoutMs;
        _tcp.SendTimeout = timeoutMs;
        AttachStream(_tcp.GetStream());
    }

    public void AttachStream(Stream stream)
    {
        _stream = stream;
        _reader = new StreamReader(stream, Encoding.ASCII, detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);
        _writer = new StreamWriter(stream, new ASCIIEncoding(), bufferSize: 1024, leaveOpen: true)
        {
            NewLine = "\r\n",
            AutoFlush = true
        };
    }

    public async Task<SmtpReply> ReadReplyAsync(int timeoutMs, CancellationToken cancellationToken)
    {
        if (_reader is null)
            throw new InvalidOperationException("SMTP stream is not attached.");

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(Math.Max(1000, timeoutMs));

        var lines = new List<string>();
        var code = 0;

        while (true)
        {
            var line = await _reader.ReadLineAsync(cts.Token).ConfigureAwait(false);
            if (line is null)
            {
                if (lines.Count == 0)
                    throw new EndOfStreamException("對方伺服器在回應完成前關閉了 TCP 連線。");
                break;
            }

            lines.Add(line);
            if (line.Length >= 3 && int.TryParse(line.AsSpan(0, 3), out var parsedCode))
            {
                code = parsedCode;
                if (line.Length == 3 || line[3] == ' ')
                {
                    break;
                }
            }
            else if (lines.Count == 1)
            {
                // Non-standard single-line reply
                break;
            }

            if (lines.Count >= 64)
                break;
        }

        return new SmtpReply(code, lines);
    }

    public async Task<SmtpReply> SendCommandAsync(string command, int timeoutMs, CancellationToken cancellationToken)
    {
        if (_writer is null)
            throw new InvalidOperationException("SMTP stream is not attached.");

        // Safety guard: explicitly prohibit mail delivery or credential commands
        var verb = command.Split(' ', 2, StringSplitOptions.RemoveEmptyEntries)[0].ToUpperInvariant();
        if (verb is "MAIL" or "RCPT" or "DATA" or "AUTH" or "BDAT")
            throw new InvalidOperationException($"安全限制：診斷工具禁止發送 SMTP 指令 {verb}。");

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(Math.Max(1000, timeoutMs));

        await _writer.WriteLineAsync(command.AsMemory(), cts.Token).ConfigureAwait(false);
        await _writer.FlushAsync(cts.Token).ConfigureAwait(false);

        return await ReadReplyAsync(timeoutMs, cancellationToken).ConfigureAwait(false);
    }

    public async Task<SmtpReply> EhloAsync(string ehloHostName, int timeoutMs, CancellationToken cancellationToken)
    {
        var safeHost = string.IsNullOrWhiteSpace(ehloHostName) ? "diagnostic.local" : ehloHostName.Trim();
        return await SendCommandAsync($"EHLO {safeHost}", timeoutMs, cancellationToken).ConfigureAwait(false);
    }

    public async Task<SmtpReply> StartTlsAsync(int timeoutMs, CancellationToken cancellationToken)
    {
        return await SendCommandAsync("STARTTLS", timeoutMs, cancellationToken).ConfigureAwait(false);
    }

    public async Task TryQuitAsync(int timeoutMs)
    {
        if (_writer is null)
            return;

        try
        {
            using var cts = new CancellationTokenSource(Math.Min(2500, Math.Max(800, timeoutMs)));
            await _writer.WriteLineAsync("QUIT".AsMemory(), cts.Token).ConfigureAwait(false);
            await _writer.FlushAsync(cts.Token).ConfigureAwait(false);
            if (_reader is not null)
            {
                _ = await _reader.ReadLineAsync(cts.Token).ConfigureAwait(false);
            }
        }
        catch
        {
            // Best-effort QUIT
        }
    }

    /// <summary>
    /// Detects firewall ESMTP ALG / Cisco ASA inspection banner masking (e.g., "220 **************").
    /// </summary>
    public static bool DetectEsmtpAlgMasking(string? bannerLine)
    {
        if (string.IsNullOrWhiteSpace(bannerLine))
            return false;

        return Regex.IsMatch(bannerLine, @"\*{5,}") ||
               Regex.IsMatch(bannerLine, @"^220[- ]\s*[*#?X]{4,}\s*$", RegexOptions.IgnoreCase);
    }

    public static List<string> ParseEhloCapabilities(SmtpReply reply)
    {
        var caps = new List<string>();
        foreach (var line in reply.Lines)
        {
            if (line.Length <= 4)
                continue;
            var cap = line[4..].Trim();
            if (!string.IsNullOrEmpty(cap))
                caps.Add(cap);
        }

        // First line is typically greeting hostname, skip it if multiple lines exist
        if (caps.Count > 1)
            caps.RemoveAt(0);

        return caps;
    }

    public ValueTask DisposeAsync()
    {
        try { _writer?.Dispose(); } catch { }
        try { _reader?.Dispose(); } catch { }
        try { _stream?.Dispose(); } catch { }
        try { _tcp?.Dispose(); } catch { }
        _writer = null;
        _reader = null;
        _stream = null;
        _tcp = null;
        return ValueTask.CompletedTask;
    }
}
