using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using SmtpTlsAnalyzer.Core.Models;

namespace SmtpTlsAnalyzer.Core.Dns;

public enum DnsRecordType : ushort
{
    A = 1,
    MX = 15,
    AAAA = 28
}

public sealed record DnsAnswer(DnsRecordType Type, string Name, int Preference, string Value);

/// <summary>
/// Pure C# RFC 1035 DNS wire resolver supporting UDP (with TCP fallback on TC bit),
/// name compression pointers, MX sorting, and A/AAAA resolution.
/// </summary>
public sealed class DnsWireResolver
{
    public const ushort FlagRecursionDesired = 0x0100;
    public const ushort FlagTruncated = 0x0200;

    public static IReadOnlyList<string> GetSystemDnsServers()
    {
        var servers = new List<string>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up ||
                    ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                IPInterfaceProperties props;
                try
                {
                    props = ni.GetIPProperties();
                }
                catch
                {
                    continue;
                }

                foreach (var addr in props.DnsAddresses)
                {
                    // Skip Windows legacy site-local IPv6 placeholders (fec0:0:0:ffff::1..3)
                    var str = addr.ToString();
                    if (addr.AddressFamily == AddressFamily.InterNetworkV6 &&
                        str.StartsWith("fec0:", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    if (!servers.Contains(str, StringComparer.OrdinalIgnoreCase))
                    {
                        servers.Add(str);
                    }
                }
            }
        }
        catch
        {
            // Ignore platform-specific interface query errors
        }

        if (servers.Count == 0 && OperatingSystem.IsLinux() && File.Exists("/etc/resolv.conf"))
        {
            try
            {
                foreach (var line in File.ReadLines("/etc/resolv.conf"))
                {
                    var trimmed = line.Trim();
                    if (!trimmed.StartsWith("nameserver ", StringComparison.OrdinalIgnoreCase))
                        continue;
                    var ipText = trimmed["nameserver ".Length..].Trim().Split(' ', '\t')[0];
                    if (IPAddress.TryParse(ipText, out _) && !servers.Contains(ipText))
                    {
                        servers.Add(ipText);
                    }
                }
            }
            catch
            {
                // Ignore
            }
        }

        if (servers.Count == 0)
        {
            servers.Add("8.8.8.8");
            servers.Add("1.1.1.1");
        }

        return servers;
    }

    public static byte[] BuildQueryPacket(ushort transactionId, string domain, DnsRecordType qtype)
    {
        var clean = domain.Trim().TrimEnd('.');
        if (string.IsNullOrEmpty(clean))
            throw new ArgumentException("Domain name cannot be empty.", nameof(domain));

        using var ms = new MemoryStream(64);
        Span<byte> hdr = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(hdr[0..2], transactionId);
        BinaryPrimitives.WriteUInt16BigEndian(hdr[2..4], FlagRecursionDesired);
        BinaryPrimitives.WriteUInt16BigEndian(hdr[4..6], 1); // QDCOUNT
        BinaryPrimitives.WriteUInt16BigEndian(hdr[6..8], 0); // ANCOUNT
        BinaryPrimitives.WriteUInt16BigEndian(hdr[8..10], 0); // NSCOUNT
        BinaryPrimitives.WriteUInt16BigEndian(hdr[10..12], 0); // ARCOUNT
        ms.Write(hdr);

        foreach (var label in clean.Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            if (bytes.Length > 63)
                throw new ArgumentException($"DNS label exceeds 63 bytes: {label}", nameof(domain));
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }

        ms.WriteByte(0); // Root label terminator
        Span<byte> trailer = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(trailer[0..2], (ushort)qtype);
        BinaryPrimitives.WriteUInt16BigEndian(trailer[2..4], 1); // IN class
        ms.Write(trailer);
        return ms.ToArray();
    }

    public static (bool IsTruncated, int RCode, List<DnsAnswer> Answers) ParseResponsePacket(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < 12)
            throw new FormatException("DNS response packet is shorter than 12-byte header.");

        var flags = BinaryPrimitives.ReadUInt16BigEndian(packet[2..4]);
        var isTruncated = (flags & FlagTruncated) != 0;
        var rcode = flags & 0x000F;
        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(packet[4..6]);
        var anCount = BinaryPrimitives.ReadUInt16BigEndian(packet[6..8]);

        var offset = 12;
        for (var i = 0; i < qdCount; i++)
        {
            _ = ReadDomainName(packet, ref offset);
            if (offset + 4 > packet.Length)
                throw new FormatException("DNS question section truncated.");
            offset += 4;
        }

        var answers = new List<DnsAnswer>();
        for (var i = 0; i < anCount; i++)
        {
            if (offset >= packet.Length)
                break;

            var name = ReadDomainName(packet, ref offset);
            if (offset + 10 > packet.Length)
                break;

            var rtype = (DnsRecordType)BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            // var rclass = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
            // var ttl = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(offset + 4, 4));
            var rdLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 8, 2));
            offset += 10;

            if (offset + rdLength > packet.Length)
                break;

            var rdataStart = offset;
            if (rtype == DnsRecordType.MX && rdLength >= 3)
            {
                var pref = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(rdataStart, 2));
                var exchangeOffset = rdataStart + 2;
                var exchange = ReadDomainName(packet, ref exchangeOffset);
                answers.Add(new DnsAnswer(DnsRecordType.MX, name, pref, exchange));
            }
            else if (rtype == DnsRecordType.A && rdLength == 4)
            {
                var ip = new IPAddress(packet.Slice(rdataStart, 4));
                answers.Add(new DnsAnswer(DnsRecordType.A, name, 0, ip.ToString()));
            }
            else if (rtype == DnsRecordType.AAAA && rdLength == 16)
            {
                var ip = new IPAddress(packet.Slice(rdataStart, 16));
                answers.Add(new DnsAnswer(DnsRecordType.AAAA, name, 0, ip.ToString()));
            }

            offset = rdataStart + rdLength;
        }

        return (isTruncated, rcode, answers);
    }

    public static string ReadDomainName(ReadOnlySpan<byte> packet, ref int offset)
    {
        var labels = new List<string>();
        var current = offset;
        var jumped = false;
        var maxHops = 32;
        var hops = 0;

        while (true)
        {
            if (current >= packet.Length)
                throw new FormatException("DNS domain name offset out of bounds.");

            var len = packet[current];
            if (len == 0)
            {
                if (!jumped) offset = current + 1;
                break;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (current + 1 >= packet.Length)
                    throw new FormatException("DNS compression pointer truncated.");
                if (++hops > maxHops)
                    throw new FormatException("DNS compression pointer loop detected.");

                var pointer = ((len & 0x3F) << 8) | packet[current + 1];
                if (!jumped)
                {
                    offset = current + 2;
                    jumped = true;
                }
                current = pointer;
                continue;
            }

            if ((len & 0xC0) != 0)
                throw new FormatException($"Unsupported DNS label prefix: 0x{len:X2}");

            current++;
            if (current + len > packet.Length)
                throw new FormatException("DNS label extends beyond packet bounds.");

            labels.Add(Encoding.ASCII.GetString(packet.Slice(current, len)));
            current += len;
        }

        return string.Join('.', labels);
    }

    public async Task<List<DnsAnswer>> QueryAsync(
        string domain,
        DnsRecordType recordType,
        IPAddress dnsServer,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        var txId = (ushort)Random.Shared.Next(1, ushort.MaxValue);
        var query = BuildQueryPacket(txId, domain, recordType);

        var udpResponse = await SendUdpAsync(query, dnsServer, timeoutMs, cancellationToken).ConfigureAwait(false);
        var parsed = ParseResponsePacket(udpResponse);

        if (parsed.IsTruncated)
        {
            var tcpResponse = await SendTcpAsync(query, dnsServer, timeoutMs, cancellationToken).ConfigureAwait(false);
            parsed = ParseResponsePacket(tcpResponse);
        }

        if (parsed.RCode != 0 && parsed.RCode != 3) // 0=NOERROR, 3=NXDOMAIN
        {
            throw new InvalidOperationException($"DNS server {dnsServer} returned error RCODE={parsed.RCode} for {recordType} {domain}.");
        }

        return parsed.Answers;
    }

    public async Task<(string DnsServerUsed, List<MxRecordInfo> Records)> ResolveMxAndAddressesAsync(
        string domain,
        string? customDnsServer,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        var candidates = new List<IPAddress>();
        if (!string.IsNullOrWhiteSpace(customDnsServer))
        {
            if (IPAddress.TryParse(customDnsServer.Trim(), out var parsedIp))
            {
                candidates.Add(parsedIp);
            }
            else
            {
                var hostIps = await System.Net.Dns.GetHostAddressesAsync(customDnsServer.Trim(), cancellationToken).ConfigureAwait(false);
                candidates.AddRange(hostIps);
            }
        }
        else
        {
            foreach (var s in GetSystemDnsServers())
            {
                if (IPAddress.TryParse(s, out var parsedIp))
                    candidates.Add(parsedIp);
            }
        }

        if (candidates.Count == 0)
            candidates.Add(IPAddress.Parse("8.8.8.8"));

        Exception? lastEx = null;
        foreach (var dnsIp in candidates)
        {
            try
            {
                var mxAnswers = await QueryAsync(domain, DnsRecordType.MX, dnsIp, timeoutMs, cancellationToken).ConfigureAwait(false);
                var results = new List<MxRecordInfo>();

                var mxRecords = mxAnswers
                    .Where(a => a.Type == DnsRecordType.MX && !string.IsNullOrWhiteSpace(a.Value))
                    .OrderBy(a => a.Preference)
                    .ThenBy(a => a.Value, StringComparer.OrdinalIgnoreCase)
                    .ToList();

                if (mxRecords.Count > 0)
                {
                    foreach (var mx in mxRecords)
                    {
                        var ips = await ResolveHostIpsAsync(mx.Value, dnsIp, timeoutMs, cancellationToken).ConfigureAwait(false);
                        results.Add(new MxRecordInfo
                        {
                            Preference = mx.Preference,
                            Exchange = mx.Value,
                            ResolvedAddresses = ips
                        });
                    }
                }
                else
                {
                    // RFC 5321 §5.1 fallback to A/AAAA of domain itself
                    var ips = await ResolveHostIpsAsync(domain, dnsIp, timeoutMs, cancellationToken).ConfigureAwait(false);
                    if (ips.Count > 0)
                    {
                        results.Add(new MxRecordInfo
                        {
                            Preference = 0,
                            Exchange = domain.Trim().TrimEnd('.'),
                            ResolvedAddresses = ips
                        });
                    }
                }

                return (dnsIp.ToString(), results);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                lastEx = ex;
            }
        }

        throw new InvalidOperationException(
            $"無法透過 DNS 伺服器 ({string.Join(", ", candidates)}) 解析 {domain} 的 MX/A 紀錄：{lastEx?.Message}",
            lastEx);
    }

    public async Task<List<string>> ResolveHostIpsAsync(
        string host,
        IPAddress dnsServer,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        var ips = new List<string>();
        try
        {
            var aAnswers = await QueryAsync(host, DnsRecordType.A, dnsServer, timeoutMs, cancellationToken).ConfigureAwait(false);
            foreach (var a in aAnswers.Where(x => x.Type == DnsRecordType.A))
            {
                if (!ips.Contains(a.Value))
                    ips.Add(a.Value);
            }
        }
        catch
        {
            // Continue to AAAA / OS fallback
        }

        try
        {
            var aaaaAnswers = await QueryAsync(host, DnsRecordType.AAAA, dnsServer, timeoutMs, cancellationToken).ConfigureAwait(false);
            foreach (var aaaa in aaaaAnswers.Where(x => x.Type == DnsRecordType.AAAA))
            {
                if (!ips.Contains(aaaa.Value))
                    ips.Add(aaaa.Value);
            }
        }
        catch
        {
            // Ignore AAAA failures
        }

        if (ips.Count == 0)
        {
            try
            {
                var osAddrs = await System.Net.Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
                foreach (var addr in osAddrs.OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1))
                {
                    var s = addr.ToString();
                    if (!ips.Contains(s))
                        ips.Add(s);
                }
            }
            catch
            {
                // Return empty
            }
        }

        return ips;
    }

    private static async Task<byte[]> SendUdpAsync(byte[] query, IPAddress dnsServer, int timeoutMs, CancellationToken cancellationToken)
    {
        using var udp = new UdpClient(dnsServer.AddressFamily);
        var endpoint = new IPEndPoint(dnsServer, 53);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(Math.Max(1000, timeoutMs));

        await udp.SendAsync(query, endpoint, timeoutCts.Token).ConfigureAwait(false);
        var result = await udp.ReceiveAsync(timeoutCts.Token).ConfigureAwait(false);
        return result.Buffer;
    }

    private static async Task<byte[]> SendTcpAsync(byte[] query, IPAddress dnsServer, int timeoutMs, CancellationToken cancellationToken)
    {
        using var tcp = new TcpClient(dnsServer.AddressFamily);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(Math.Max(1000, timeoutMs));

        await tcp.ConnectAsync(dnsServer, 53, timeoutCts.Token).ConfigureAwait(false);
        using var stream = tcp.GetStream();

        Span<byte> lenPrefix = stackalloc byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(lenPrefix, (ushort)query.Length);
        await stream.WriteAsync(lenPrefix.ToArray(), timeoutCts.Token).ConfigureAwait(false);
        await stream.WriteAsync(query, timeoutCts.Token).ConfigureAwait(false);
        await stream.FlushAsync(timeoutCts.Token).ConfigureAwait(false);

        var respLenBuf = new byte[2];
        await stream.ReadExactlyAsync(respLenBuf, timeoutCts.Token).ConfigureAwait(false);
        var respLen = BinaryPrimitives.ReadUInt16BigEndian(respLenBuf);
        var respBuf = new byte[respLen];
        await stream.ReadExactlyAsync(respBuf, timeoutCts.Token).ConfigureAwait(false);
        return respBuf;
    }
}
