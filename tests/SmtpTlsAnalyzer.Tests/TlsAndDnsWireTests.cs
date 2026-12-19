using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SmtpTlsAnalyzer.Core.Dns;
using SmtpTlsAnalyzer.Core.Smtp;
using SmtpTlsAnalyzer.Core.Tls;

namespace SmtpTlsAnalyzer.Tests;

internal static class TlsAndDnsWireTests
{
    public static IEnumerable<(string Name, Func<Task> Action)> GetTests()
    {
        yield return ("DnsWire: build query & parse compressed MX + A response", TestDnsWireRoundTrip);
        yield return ("RawTls: ClientHello structure for TLS 1.0/1.1/1.2/1.3 & SNI rules", TestClientHelloStructure);
        yield return ("RawTls: ServerHello (TLS 1.2 & 1.3) and Alert decoding", TestServerHelloAndAlertParsing);
        yield return ("SmtpProtocol: ESMTP ALG masked banner detection", TestEsmtpAlgDetection);
        yield return ("CertificateInspector: valid SAN, expired, self-signed, mismatch, weak RSA", TestCertificateInspector);
        yield return ("SchannelPolicyAnalyzer: Win10 build 19045 & disabled TLS 1.2 warnings", TestSchannelPolicyEvaluator);
    }

    private static Task TestDnsWireRoundTrip()
    {
        var query = DnsWireResolver.BuildQueryPacket(0x1234, "nicer.com.tw", DnsRecordType.MX);
        Assert.True(query.Length > 12, "Query packet length");
        Assert.Equal((ushort)0x1234, BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(0, 2)), "TxID");

        // Build synthetic DNS response echoing question and adding compressed MX + A answer
        using var ms = new MemoryStream();
        ms.Write(query);
        var pkt = ms.ToArray();
        // Set QR=1, RD=1, RA=1, ANCOUNT=2
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), 0x8180);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(6, 2), 2);

        using var resp = new MemoryStream();
        resp.Write(pkt);

        // Answer 1: MX pointing to question name at offset 12 (0xC00C), pref 10, "mail." + pointer to offset 12
        resp.Write([0xC0, 0x0C]); // Name
        resp.Write([0x00, 0x0F]); // Type MX
        resp.Write([0x00, 0x01]); // Class IN
        resp.Write([0x00, 0x00, 0x0E, 0x10]); // TTL 3600
        resp.Write([0x00, 0x09]); // RDLENGTH: pref(2) + "\x04mail"(5) + ptr(2) = 9
        resp.Write([0x00, 0x0A]); // Pref 10
        resp.WriteByte(4);
        resp.Write(Encoding.ASCII.GetBytes("mail"));
        resp.Write([0xC0, 0x0C]); // pointer to "nicer.com.tw"

        // Answer 2: A record for mail.nicer.com.tw -> 220.134.220.102
        resp.Write([0xC0, 0x0C]);
        resp.Write([0x00, 0x01]); // Type A
        resp.Write([0x00, 0x01]); // Class IN
        resp.Write([0x00, 0x00, 0x01, 0x2C]); // TTL 300
        resp.Write([0x00, 0x04]); // RDLENGTH 4
        resp.Write([220, 134, 220, 102]);

        var (truncated, rcode, answers) = DnsWireResolver.ParseResponsePacket(resp.ToArray());
        Assert.False(truncated, "Not truncated");
        Assert.Equal(0, rcode, "NOERROR");
        Assert.Equal(2, answers.Count, "Answer count");
        Assert.Equal(DnsRecordType.MX, answers[0].Type, "First answer MX");
        Assert.Equal(10, answers[0].Preference, "MX pref");
        Assert.Equal("mail.nicer.com.tw", answers[0].Value, "Decompressed MX exchange");
        Assert.Equal("220.134.220.102", answers[1].Value, "A record IP");
        return Task.CompletedTask;
    }

    private static Task TestClientHelloStructure()
    {
        foreach (var proto in new[] { TlsProbeProtocol.Tls10, TlsProbeProtocol.Tls11, TlsProbeProtocol.Tls12, TlsProbeProtocol.Tls13 })
        {
            var helloHost = RawTlsHandshakeProber.BuildClientHello(proto, "mail.nicer.com.tw");
            Assert.Equal((byte)0x16, helloHost[0], $"{proto} record type");
            Assert.Equal((byte)0x03, helloHost[1], $"{proto} record major");
            Assert.Equal((byte)0x01, helloHost[2], $"{proto} record minor");
            Assert.Equal((byte)0x01, helloHost[5], $"{proto} ClientHello handshake type");
            var hostBytes = Encoding.ASCII.GetBytes("mail.nicer.com.tw");
            Assert.True(ContainsSequence(helloHost, hostBytes), $"{proto} should include SNI hostname");

            // RFC 6066: IP literals MUST NOT be sent as SNI
            var helloIp = RawTlsHandshakeProber.BuildClientHello(proto, "220.134.220.102");
            var ipBytes = Encoding.ASCII.GetBytes("220.134.220.102");
            Assert.False(ContainsSequence(helloIp, ipBytes), $"{proto} MUST NOT include IP literal in SNI");

            // TLS 1.3 must contain supported_versions (0x002b) and key_share (0x0033)
            if (proto == TlsProbeProtocol.Tls13)
            {
                Assert.True(ContainsSequence(helloHost, [0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]), "TLS 1.3 supported_versions 0x0304");
                Assert.True(ContainsSequence(helloHost, [0x00, 0x33]), "TLS 1.3 key_share extension");
            }
        }
        return Task.CompletedTask;
    }

    private static Task TestServerHelloAndAlertParsing()
    {
        // TLS 1.2 ServerHello
        var sh12 = BuildMockServerHello(0x0303, 0xC02F, includeTls13SupportedVersion: false);
        var p12 = RawTlsHandshakeProber.ParseServerResponse(sh12, TlsProbeProtocol.Tls12, "mail.nicer.com.tw", 12);
        Assert.True(p12.Succeeded, "TLS 1.2 ServerHello succeeded");
        Assert.Equal("TLS 1.2", p12.NegotiatedVersion, "TLS 1.2 version");
        Assert.Equal("Strong", p12.CipherStrength, "ECDHE-RSA-AES128-GCM is Strong");

        // TLS 1.3 ServerHello with supported_versions extension
        var sh13 = BuildMockServerHello(0x0303, 0x1302, includeTls13SupportedVersion: true);
        var p13 = RawTlsHandshakeProber.ParseServerResponse(sh13, TlsProbeProtocol.Tls13, "mail.nicer.com.tw", 15);
        Assert.True(p13.Succeeded, "TLS 1.3 ServerHello succeeded");
        Assert.Equal("TLS 1.3", p13.NegotiatedVersion, "TLS 1.3 negotiated via extension");
        Assert.Equal("TLS_AES_256_GCM_SHA384", p13.CipherSuiteName, "TLS 1.3 cipher");

        // Fatal Alerts: 40 (handshake_failure), 70 (protocol_version), 112 (unrecognized_name)
        foreach (var (code, expectedName) in new[] { ((byte)40, "handshake_failure"), ((byte)70, "protocol_version"), ((byte)112, "unrecognized_name") })
        {
            byte[] alertRecord = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, code];
            var pa = RawTlsHandshakeProber.ParseServerResponse(alertRecord, TlsProbeProtocol.Tls12, "mail.nicer.com.tw", 5);
            Assert.False(pa.Succeeded, $"Alert {code} fails");
            Assert.NotNull(pa.Alert, $"Alert {code} decoded");
            Assert.Equal(expectedName, pa.Alert!.Name, $"Alert {code} name");
        }
        return Task.CompletedTask;
    }

    private static Task TestEsmtpAlgDetection()
    {
        Assert.True(SmtpProtocolClient.DetectEsmtpAlgMasking("220 *********************"), "Masked asterisks");
        Assert.True(SmtpProtocolClient.DetectEsmtpAlgMasking("220 ************ ESMTP"), "Masked with suffix");
        Assert.False(SmtpProtocolClient.DetectEsmtpAlgMasking("220 mail.nicer.com.tw ESMTP Postfix"), "Normal banner");
        return Task.CompletedTask;
    }

    private static Task TestCertificateInspector()
    {
        var now = DateTimeOffset.UtcNow;

        // Valid SAN + future expiry (RSA 2048)
        using (var valid = CreateSelfSignedCert("CN=mail.nicer.com.tw", ["*.nicer.com.tw"], now.AddDays(-10), now.AddDays(180), 2048))
        {
            var r = CertificateInspector.Inspect(valid, null, "smtp.nicer.com.tw", now);
            Assert.True(r.Available, "Cert available");
            Assert.False(r.IsExpired, "Not expired");
            Assert.True(r.IsSelfSigned, "Self-signed detected");
            Assert.Equal(true, r.HostnameMatched, "Wildcard SAN should match smtp.nicer.com.tw");
            Assert.Equal(2048, r.PublicKeyBits, "Key size 2048");

            var mismatch = CertificateInspector.Inspect(valid, null, "other.example.com", now);
            Assert.Equal(false, mismatch.HostnameMatched, "Should flag mismatch");
        }

        // Expired + weak RSA 1024
        using (var expired = CreateSelfSignedCert("CN=old.nicer.com.tw", ["old.nicer.com.tw"], now.AddDays(-400), now.AddDays(-10), 1024))
        {
            var r = CertificateInspector.Inspect(expired, null, "old.nicer.com.tw", now);
            Assert.True(r.IsExpired, "Expired detected");
            Assert.True(r.Warnings.Any(w => w.Contains("過期")), "Should warn expired");
            Assert.True(r.Warnings.Any(w => w.Contains("1024")), "Should warn weak RSA 1024");
        }

        return Task.CompletedTask;
    }

    private static Task TestSchannelPolicyEvaluator()
    {
        var r = SchannelPolicyAnalyzer.Evaluate(
            isWindows: true,
            osVersionDescription: "Windows 10 Pro (Build 19045)",
            windowsBuildNumber: 19045,
            registryEntries:
            [
                ("TLS 1.0", false, true),
                ("TLS 1.1", false, true),
                ("TLS 1.2", false, true),
                ("TLS 1.3", null, null)
            ]);

        Assert.True(r.Warnings.Any(w => w.Contains("TLS 1.2")), "Should warn TLS 1.2 disabled");
        Assert.True(r.Protocols.Any(p => p.ProtocolName == "TLS 1.3" && p.EffectiveStatusZh.Contains("Windows 10")), "Should explain Win10 TLS 1.3 default");
        return Task.CompletedTask;
    }

    internal static byte[] BuildMockServerHello(ushort legacyVersion, ushort cipherSuite, bool includeTls13SupportedVersion)
    {
        using var hsBody = new MemoryStream();
        WriteUInt16(hsBody, legacyVersion);
        hsBody.Write(new byte[32]); // server random
        hsBody.WriteByte(0); // session_id len
        WriteUInt16(hsBody, cipherSuite);
        hsBody.WriteByte(0); // compression null

        if (includeTls13SupportedVersion)
        {
            WriteUInt16(hsBody, 6); // extensions length
            WriteUInt16(hsBody, 0x002B); // supported_versions
            WriteUInt16(hsBody, 2);
            WriteUInt16(hsBody, 0x0304); // TLS 1.3
        }

        var body = hsBody.ToArray();
        var record = new byte[5 + 4 + body.Length];
        record[0] = 0x16;
        record[1] = 0x03;
        record[2] = 0x03;
        BinaryPrimitives.WriteUInt16BigEndian(record.AsSpan(3, 2), (ushort)(4 + body.Length));
        record[5] = 0x02; // ServerHello
        record[6] = (byte)((body.Length >> 16) & 0xFF);
        record[7] = (byte)((body.Length >> 8) & 0xFF);
        record[8] = (byte)(body.Length & 0xFF);
        Buffer.BlockCopy(body, 0, record, 9, body.Length);
        return record;
    }

    internal static X509Certificate2 CreateSelfSignedCert(string subject, string[] dnsSans, DateTimeOffset notBefore, DateTimeOffset notAfter, int rsaBits)
    {
        using var rsa = RSA.Create(rsaBits);
        var req = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        foreach (var d in dnsSans)
            san.AddDnsName(d);
        san.AddIpAddress(IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());
        var ephemeral = req.CreateSelfSigned(notBefore, notAfter);
        if (!OperatingSystem.IsWindows())
            return ephemeral;

        using (ephemeral)
        {
            var pfxBytes = ephemeral.Export(X509ContentType.Pfx);
            return new X509Certificate2(pfxBytes, (string?)null, X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.Exportable);
        }
    }

    private static bool ContainsSequence(byte[] haystack, byte[] needle)
    {
        for (var i = 0; i <= haystack.Length - needle.Length; i++)
        {
            var match = true;
            for (var j = 0; j < needle.Length; j++)
            {
                if (haystack[i + j] != needle[j])
                {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
        return false;
    }

    private static void WriteUInt16(Stream s, ushort v)
    {
        s.WriteByte((byte)(v >> 8));
        s.WriteByte((byte)(v & 0xFF));
    }
}
