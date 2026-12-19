using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using SmtpTlsAnalyzer.Core.Models;

namespace SmtpTlsAnalyzer.Core.Tls;

public enum TlsProbeProtocol
{
    Tls10 = 0x0301,
    Tls11 = 0x0302,
    Tls12 = 0x0303,
    Tls13 = 0x0304
}

/// <summary>
/// Pure C# TLS handshake wire-level prober independent of Windows Schannel policy.
/// Sends crafted ClientHello packets for TLS 1.0 / 1.1 / 1.2 / 1.3 and decodes
/// ServerHello (version, cipher suite) or exact TLS Alert codes.
/// </summary>
public static class RawTlsHandshakeProber
{
    private static readonly ushort[] Tls13Ciphers =
    [
        0x1302, // TLS_AES_256_GCM_SHA384
        0x1301, // TLS_AES_128_GCM_SHA256
        0x1303, // TLS_CHACHA20_POLY1305_SHA256
    ];

    private static readonly ushort[] Tls12Ciphers =
    [
        0xC02C, // ECDHE_ECDSA_AES_256_GCM_SHA384
        0xC02B, // ECDHE_ECDSA_AES_128_GCM_SHA256
        0xC030, // ECDHE_RSA_AES_256_GCM_SHA384
        0xC02F, // ECDHE_RSA_AES_128_GCM_SHA256
        0xCCA9, // ECDHE_ECDSA_CHACHA20_POLY1305
        0xCCA8, // ECDHE_RSA_CHACHA20_POLY1305
        0x009F, // DHE_RSA_AES_256_GCM_SHA384
        0x009E, // DHE_RSA_AES_128_GCM_SHA256
        0xC028, // ECDHE_RSA_AES_256_CBC_SHA384
        0xC027, // ECDHE_RSA_AES_128_CBC_SHA256
        0xC014, // ECDHE_RSA_AES_256_CBC_SHA
        0xC013, // ECDHE_RSA_AES_128_CBC_SHA
        0x009D, // RSA_AES_256_GCM_SHA384
        0x009C, // RSA_AES_128_GCM_SHA256
        0x003D, // RSA_AES_256_CBC_SHA256
        0x003C, // RSA_AES_128_CBC_SHA256
        0x0035, // RSA_AES_256_CBC_SHA
        0x002F, // RSA_AES_128_CBC_SHA
        0x006B, // DHE_RSA_AES_256_CBC_SHA256
        0x0067, // DHE_RSA_AES_128_CBC_SHA256
        0x0039, // DHE_RSA_AES_256_CBC_SHA
        0x0033, // DHE_RSA_AES_128_CBC_SHA
        0x000A, // RSA_3DES_EDE_CBC_SHA (legacy detect)
    ];

    private static readonly ushort[] Tls10And11Ciphers =
    [
        0xC014, // ECDHE_RSA_AES_256_CBC_SHA
        0xC013, // ECDHE_RSA_AES_128_CBC_SHA
        0xC00A, // ECDHE_ECDSA_AES_256_CBC_SHA
        0xC009, // ECDHE_ECDSA_AES_128_CBC_SHA
        0x0039, // DHE_RSA_AES_256_CBC_SHA
        0x0033, // DHE_RSA_AES_128_CBC_SHA
        0x0035, // RSA_AES_256_CBC_SHA
        0x002F, // RSA_AES_128_CBC_SHA
        0x000A, // RSA_3DES_EDE_CBC_SHA
        0x0016, // DHE_RSA_3DES_EDE_CBC_SHA
        0x0005, // RSA_RC4_128_SHA (legacy detect)
    ];

    public static string ToDisplayName(TlsProbeProtocol protocol) => protocol switch
    {
        TlsProbeProtocol.Tls10 => "TLS 1.0",
        TlsProbeProtocol.Tls11 => "TLS 1.1",
        TlsProbeProtocol.Tls12 => "TLS 1.2",
        TlsProbeProtocol.Tls13 => "TLS 1.3",
        _ => protocol.ToString()
    };

    /// <summary>
    /// Builds a valid RFC 5246 / RFC 8446 TLS ClientHello record.
    /// SNI is omitted when empty or when sniHostName is an IP literal (RFC 6066 §3).
    /// </summary>
    public static byte[] BuildClientHello(TlsProbeProtocol protocol, string? sniHostName)
    {
        var effectiveSni = NormalizeSniHostName(sniHostName);
        var extensions = BuildExtensions(protocol, effectiveSni);
        var ciphers = protocol switch
        {
            TlsProbeProtocol.Tls13 => Tls13Ciphers,
            TlsProbeProtocol.Tls12 => Tls12Ciphers,
            _ => Tls10And11Ciphers
        };

        var legacyVersion = protocol == TlsProbeProtocol.Tls13
            ? TlsWireConstants.VersionTls12
            : (ushort)protocol;

        var random = RandomNumberGenerator.GetBytes(32);
        var sessionId = protocol == TlsProbeProtocol.Tls13
            ? RandomNumberGenerator.GetBytes(32) // RFC 8446 middlebox compatibility
            : Array.Empty<byte>();

        using var body = new MemoryStream(256);
        WriteUInt16(body, legacyVersion);
        body.Write(random);
        body.WriteByte((byte)sessionId.Length);
        body.Write(sessionId);

        WriteUInt16(body, (ushort)(ciphers.Length * 2));
        foreach (var c in ciphers)
            WriteUInt16(body, c);

        // Compression methods: 1 byte length, 0x00 (null)
        body.WriteByte(1);
        body.WriteByte(0);

        if (extensions.Length > 0)
        {
            WriteUInt16(body, (ushort)extensions.Length);
            body.Write(extensions);
        }

        var bodyBytes = body.ToArray();
        var record = new byte[5 + 4 + bodyBytes.Length];

        // TLS Record Header: always 0x16, 0x03, 0x01 for maximum legacy server compatibility
        record[0] = TlsWireConstants.ContentTypeHandshake;
        record[1] = 0x03;
        record[2] = 0x01;
        BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(3, 2), (ushort)(4 + bodyBytes.Length));

        // Handshake Header
        record[5] = TlsWireConstants.HandshakeClientHello;
        record[6] = (byte)((bodyBytes.Length >> 16) & 0xFF);
        record[7] = (byte)((bodyBytes.Length >> 8) & 0xFF);
        record[8] = (byte)(bodyBytes.Length & 0xFF);
        Buffer.BlockCopy(bodyBytes, 0, record, 9, bodyBytes.Length);

        return record;
    }

    public static string? NormalizeSniHostName(string? host)
    {
        if (string.IsNullOrWhiteSpace(host))
            return null;

        var trimmed = host.Trim().TrimEnd('.');
        if (trimmed.Length == 0 || IPAddress.TryParse(trimmed, out _))
            return null;

        return trimmed;
    }

    private static byte[] BuildExtensions(TlsProbeProtocol protocol, string? sniHostName)
    {
        using var ext = new MemoryStream(192);

        // SNI (0x0000) — only when valid non-IP hostname
        if (!string.IsNullOrEmpty(sniHostName))
        {
            var hostBytes = Encoding.ASCII.GetBytes(sniHostName);
            WriteUInt16(ext, TlsWireConstants.ExtServerName);
            WriteUInt16(ext, (ushort)(hostBytes.Length + 5));
            WriteUInt16(ext, (ushort)(hostBytes.Length + 3));
            ext.WriteByte(0x00); // host_name
            WriteUInt16(ext, (ushort)hostBytes.Length);
            ext.Write(hostBytes);
        }

        // supported_groups (0x000A)
        ushort[] groups = protocol == TlsProbeProtocol.Tls13
            ? [0x0017, 0x001D, 0x0018] // secp256r1 (matches our key_share), x25519, secp384r1
            : [0x0017, 0x0018, 0x001D, 0x0019]; // secp256r1, secp384r1, x25519, secp521r1
        WriteUInt16(ext, TlsWireConstants.ExtSupportedGroups);
        WriteUInt16(ext, (ushort)(2 + groups.Length * 2));
        WriteUInt16(ext, (ushort)(groups.Length * 2));
        foreach (var g in groups)
            WriteUInt16(ext, g);

        // ec_point_formats (0x000B)
        if (protocol != TlsProbeProtocol.Tls13)
        {
            WriteUInt16(ext, TlsWireConstants.ExtEcPointFormats);
            WriteUInt16(ext, 2);
            ext.WriteByte(1);
            ext.WriteByte(0); // uncompressed
        }

        // signature_algorithms (0x000D)
        if (protocol == TlsProbeProtocol.Tls12 || protocol == TlsProbeProtocol.Tls13)
        {
            ushort[] sigAlgs = protocol == TlsProbeProtocol.Tls13
                ? [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601]
                : [0x0403, 0x0503, 0x0401, 0x0501, 0x0601, 0x0804, 0x0805, 0x0201, 0x0203];

            WriteUInt16(ext, TlsWireConstants.ExtSignatureAlgorithms);
            WriteUInt16(ext, (ushort)(2 + sigAlgs.Length * 2));
            WriteUInt16(ext, (ushort)(sigAlgs.Length * 2));
            foreach (var s in sigAlgs)
                WriteUInt16(ext, s);
        }

        // TLS 1.3 specific extensions: supported_versions (0x002B) & real P-256 key_share (0x0033)
        if (protocol == TlsProbeProtocol.Tls13)
        {
            WriteUInt16(ext, TlsWireConstants.ExtSupportedVersions);
            WriteUInt16(ext, 3);
            ext.WriteByte(2);
            WriteUInt16(ext, TlsWireConstants.VersionTls13);

            var pubPoint = GenerateEphemeralP256PublicKey();
            // key_share extension: client_shares_len(2) + group(2) + key_exchange_len(2) + pubPoint(65)
            var entryLen = 2 + 2 + pubPoint.Length;
            WriteUInt16(ext, TlsWireConstants.ExtKeyShare);
            WriteUInt16(ext, (ushort)(2 + entryLen));
            WriteUInt16(ext, (ushort)entryLen);
            WriteUInt16(ext, 0x0017); // secp256r1
            WriteUInt16(ext, (ushort)pubPoint.Length);
            ext.Write(pubPoint);
        }

        return ext.ToArray();
    }

    private static byte[] GenerateEphemeralP256PublicKey()
    {
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var q = ecdh.ExportParameters(false).Q;
        if (q.X is null || q.Y is null)
            throw new InvalidOperationException("Failed to generate P-256 ephemeral key share.");

        var uncompressed = new byte[1 + q.X.Length + q.Y.Length];
        uncompressed[0] = 0x04;
        Buffer.BlockCopy(q.X, 0, uncompressed, 1, q.X.Length);
        Buffer.BlockCopy(q.Y, 0, uncompressed, 1 + q.X.Length, q.Y.Length);
        return uncompressed;
    }

    public static TlsVersionProbeResult ParseServerResponse(
        ReadOnlySpan<byte> response,
        TlsProbeProtocol requestedProtocol,
        string? effectiveSni,
        long elapsedMs)
    {
        var result = new TlsVersionProbeResult
        {
            ProtocolName = ToDisplayName(requestedProtocol),
            WithSni = !string.IsNullOrEmpty(effectiveSni),
            SniHostName = effectiveSni,
            ElapsedMs = elapsedMs
        };

        if (response.Length == 0)
        {
            result.ErrorMessage = "伺服器在收到 ClientHello 後立即中斷連線 (EOF)。";
            return result;
        }

        var contentType = response[0];

        // Detect plaintext SMTP error replies sent instead of TLS record (middlebox/server misconfig)
        if (contentType is >= (byte)'2' and <= (byte)'5' && response.Length >= 4 &&
            response[1] is >= (byte)'0' and <= (byte)'9' &&
            response[2] is >= (byte)'0' and <= (byte)'9')
        {
            var asciiText = Encoding.ASCII.GetString(response).Trim();
            result.RawServerResponseNote = asciiText;
            result.ErrorMessage = $"伺服器未回應 TLS 紀錄，而是直接回傳明文 SMTP 訊息：{asciiText}";
            return result;
        }

        if (response.Length < 5)
        {
            result.ErrorMessage = $"收到的 TLS 紀錄標頭不完整（僅 {response.Length} 位元組）。";
            return result;
        }

        var recordLen = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(3, 2));
        if (contentType == TlsWireConstants.ContentTypeAlert)
        {
            if (response.Length < 7 || recordLen < 2)
            {
                result.ErrorMessage = "收到不完整的 TLS Alert 紀錄。";
                return result;
            }

            var alertLevel = response[5];
            var alertCode = response[6];
            result.Alert = TlsWireConstants.DecodeAlert(alertLevel, alertCode);
            result.ErrorMessage = $"TLS Alert [{result.Alert.LevelName}] {result.Alert.Name} ({result.Alert.Code})：{result.Alert.DescriptionZh}";
            return result;
        }

        if (contentType != TlsWireConstants.ContentTypeHandshake)
        {
            result.RawServerResponseNote = $"ContentType=0x{contentType:X2}, FirstBytes={Convert.ToHexString(response[..Math.Min(16, response.Length)])}";
            result.ErrorMessage = $"收到非預期的 TLS 紀錄類型 0x{contentType:X2}（可能遭防火牆或代理設備干擾）。";
            return result;
        }

        var payload = response[5..Math.Min(response.Length, 5 + recordLen)];
        if (payload.Length < 38 || payload[0] != TlsWireConstants.HandshakeServerHello)
        {
            result.ErrorMessage = $"收到非預期的 Handshake 訊息類型 0x{(payload.Length > 0 ? payload[0] : 0):X2}（預期 ServerHello 0x02）。";
            return result;
        }

        var hsLen = (payload[1] << 16) | (payload[2] << 8) | payload[3];
        var hsBody = payload[4..Math.Min(payload.Length, 4 + hsLen)];
        if (hsBody.Length < 35)
        {
            result.ErrorMessage = "ServerHello 內容長度不足，無法完整解析。";
            return result;
        }

        var legacyServerVersion = BinaryPrimitives.ReadUInt16BigEndian(hsBody[0..2]);
        var pos = 34; // version(2) + random(32)
        var sessionIdLen = hsBody[pos];
        pos += 1 + sessionIdLen;

        if (pos + 3 > hsBody.Length)
        {
            result.ErrorMessage = "ServerHello 在 cipher_suite 欄位前意外截斷。";
            return result;
        }

        var cipherId = BinaryPrimitives.ReadUInt16BigEndian(hsBody.Slice(pos, 2));
        pos += 2;
        pos += 1; // compression_method

        var negotiatedVersion = legacyServerVersion;
        if (pos + 2 <= hsBody.Length)
        {
            var extTotalLen = BinaryPrimitives.ReadUInt16BigEndian(hsBody.Slice(pos, 2));
            pos += 2;
            var extEnd = Math.Min(hsBody.Length, pos + extTotalLen);
            while (pos + 4 <= extEnd)
            {
                var extType = BinaryPrimitives.ReadUInt16BigEndian(hsBody.Slice(pos, 2));
                var extLen = BinaryPrimitives.ReadUInt16BigEndian(hsBody.Slice(pos + 2, 2));
                pos += 4;
                if (pos + extLen > extEnd)
                    break;

                if (extType == TlsWireConstants.ExtSupportedVersions && extLen == 2)
                {
                    negotiatedVersion = BinaryPrimitives.ReadUInt16BigEndian(hsBody.Slice(pos, 2));
                }

                pos += extLen;
            }
        }

        var (cipherName, cipherStrength) = TlsWireConstants.GetCipherSuiteInfo(cipherId);
        result.Succeeded = true;
        result.NegotiatedVersion = TlsWireConstants.FormatVersion(negotiatedVersion);
        result.CipherSuiteHex = $"0x{cipherId:X4}";
        result.CipherSuiteName = cipherName;
        result.CipherStrength = cipherStrength;
        return result;
    }

    public static async Task<TlsVersionProbeResult> ProbeStreamAsync(
        Stream stream,
        TlsProbeProtocol protocol,
        string? sniHostName,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        var effectiveSni = NormalizeSniHostName(sniHostName);
        var clientHello = BuildClientHello(protocol, effectiveSni);
        var sw = Stopwatch.StartNew();

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(Math.Max(1000, timeoutMs));

        try
        {
            await stream.WriteAsync(clientHello, timeoutCts.Token).ConfigureAwait(false);
            await stream.FlushAsync(timeoutCts.Token).ConfigureAwait(false);

            var buf = new byte[4096];
            var totalRead = 0;

            // Read first chunk
            var n = await stream.ReadAsync(buf.AsMemory(0, buf.Length), timeoutCts.Token).ConfigureAwait(false);
            totalRead += n;

            // If we got a TLS record header but not the full record yet, keep reading
            if (totalRead >= 5 && (buf[0] == TlsWireConstants.ContentTypeHandshake || buf[0] == TlsWireConstants.ContentTypeAlert))
            {
                var expectedTotal = 5 + BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(3, 2));
                if (expectedTotal > buf.Length)
                {
                    Array.Resize(ref buf, Math.Min(expectedTotal, 16384 + 5));
                }
                while (totalRead < expectedTotal && totalRead < buf.Length)
                {
                    var more = await stream.ReadAsync(buf.AsMemory(totalRead, buf.Length - totalRead), timeoutCts.Token).ConfigureAwait(false);
                    if (more == 0)
                        break;
                    totalRead += more;
                }
            }

            sw.Stop();
            return ParseServerResponse(buf.AsSpan(0, totalRead), protocol, effectiveSni, sw.ElapsedMilliseconds);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            sw.Stop();
            return new TlsVersionProbeResult
            {
                ProtocolName = ToDisplayName(protocol),
                WithSni = !string.IsNullOrEmpty(effectiveSni),
                SniHostName = effectiveSni,
                ErrorMessage = $"TLS 握手逾時（超過 {timeoutMs} ms 未收到 ServerHello 或 Alert）。",
                ElapsedMs = sw.ElapsedMilliseconds
            };
        }
        catch (IOException ex)
        {
            sw.Stop();
            var msg = ex.InnerException is SocketException se
                ? $"連線遭中斷 / 重置（SocketError: {se.SocketErrorCode}）：{se.Message}"
                : $"TLS 傳輸 I/O 中斷：{ex.Message}";
            return new TlsVersionProbeResult
            {
                ProtocolName = ToDisplayName(protocol),
                WithSni = !string.IsNullOrEmpty(effectiveSni),
                SniHostName = effectiveSni,
                ErrorMessage = msg,
                ElapsedMs = sw.ElapsedMilliseconds
            };
        }
        catch (SocketException se)
        {
            sw.Stop();
            return new TlsVersionProbeResult
            {
                ProtocolName = ToDisplayName(protocol),
                WithSni = !string.IsNullOrEmpty(effectiveSni),
                SniHostName = effectiveSni,
                ErrorMessage = $"Socket 錯誤 ({se.SocketErrorCode})：{se.Message}",
                ElapsedMs = sw.ElapsedMilliseconds
            };
        }
    }

    private static void WriteUInt16(Stream s, ushort v)
    {
        s.WriteByte((byte)(v >> 8));
        s.WriteByte((byte)(v & 0xFF));
    }
}
