using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using SmtpTlsAnalyzer.Core.Models;

namespace SmtpTlsAnalyzer.Core.Tls;

/// <summary>
/// Extracts X.509 certificate metadata, SAN entries, hostname matching (RFC 6125),
/// chain status, expiry, self-signed status, and weak key/signature warnings.
/// </summary>
public static class CertificateInspector
{
    private const string SanOid = "2.5.29.17";

    public static CertificateInspectionResult Inspect(
        X509Certificate2 cert,
        X509Chain? chain,
        string? expectedHostName,
        DateTimeOffset? nowUtc = null)
    {
        var now = nowUtc ?? DateTimeOffset.UtcNow;
        var notBefore = new DateTimeOffset(cert.NotBefore.ToUniversalTime(), TimeSpan.Zero);
        var notAfter = new DateTimeOffset(cert.NotAfter.ToUniversalTime(), TimeSpan.Zero);
        var daysRemaining = (int)Math.Floor((notAfter - now).TotalDays);

        var (pubAlg, keyBits) = GetPublicKeyInfo(cert);
        var sans = ExtractSubjectAlternativeNames(cert);
        var isSelfSigned = IsSelfSignedCert(cert);

        var result = new CertificateInspectionResult
        {
            Available = true,
            Subject = cert.Subject,
            Issuer = cert.Issuer,
            Thumbprint = cert.Thumbprint,
            SerialNumber = cert.SerialNumber,
            NotBeforeUtc = notBefore,
            NotAfterUtc = notAfter,
            DaysRemaining = daysRemaining,
            IsExpired = now > notAfter,
            IsNotYetValid = now < notBefore,
            IsExpiringSoon = now <= notAfter && daysRemaining <= 30,
            IsSelfSigned = isSelfSigned,
            PublicKeyAlgorithm = pubAlg,
            PublicKeyBits = keyBits,
            SignatureAlgorithm = cert.SignatureAlgorithm.FriendlyName ?? cert.SignatureAlgorithm.Value ?? "Unknown",
            SubjectAlternativeNames = sans,
            ChainValid = chain is null || chain.ChainStatus.Length == 0
        };

        if (chain is not null)
        {
            foreach (var element in chain.ChainElements)
            {
                result.ChainSubjects.Add(element.Certificate.Subject);
            }

            if (chain.ChainStatus.Length > 0)
            {
                result.ChainValid = false;
                foreach (var st in chain.ChainStatus)
                {
                    if (st.Status == X509ChainStatusFlags.NoError)
                        continue;
                    result.ChainStatusMessages.Add($"{st.Status}: {st.StatusInformation?.Trim()}");
                }
            }
            else
            {
                result.ChainValid = true;
            }
        }

        if (!string.IsNullOrWhiteSpace(expectedHostName))
        {
            var host = expectedHostName.Trim().TrimEnd('.');
            var cn = ExtractCommonName(cert.Subject);
            result.HostnameMatched = MatchesHostName(host, sans, cn);
        }

        // Populate human-readable warnings
        if (result.IsExpired)
            result.Warnings.Add($"憑證已於 {notAfter:yyyy-MM-dd} UTC 過期（逾期 {Math.Abs(daysRemaining)} 天）。");
        else if (result.IsNotYetValid)
            result.Warnings.Add($"憑證尚未生效，生效時間：{notBefore:yyyy-MM-dd} UTC。");
        else if (result.IsExpiringSoon)
            result.Warnings.Add($"憑證即將在 {daysRemaining} 天後到期（{notAfter:yyyy-MM-dd} UTC）。");

        if (result.IsSelfSigned)
            result.Warnings.Add("此為自簽憑證（Subject 與 Issuer 相同），外部 SMTP 伺服器若啟用嚴格驗證將拒絕連線。");

        if (result.HostnameMatched == false)
            result.Warnings.Add($"憑證主機名稱（SAN/CN）與連線目標「{expectedHostName}」不相符。");

        if (pubAlg.Equals("RSA", StringComparison.OrdinalIgnoreCase) && keyBits > 0 && keyBits < 2048)
            result.Warnings.Add($"RSA 公鑰長度僅 {keyBits} bits（低於建議的 2048 bits），部分郵件系統可能拒絕協商。");

        var sigLower = result.SignatureAlgorithm.ToLowerInvariant();
        if (sigLower.Contains("sha1") || sigLower.Contains("md5"))
            result.Warnings.Add($"憑證使用過舊的雜湊簽章演算法（{result.SignatureAlgorithm}）。");

        if (!result.ChainValid && result.ChainStatusMessages.Count > 0)
        {
            var joined = string.Join("；", result.ChainStatusMessages);
            if (joined.Contains("PartialChain", StringComparison.OrdinalIgnoreCase))
                result.Warnings.Add("憑證鏈不完整（PartialChain），對方伺服器可能未正確送出中繼憑證 (Intermediate CA)。");
            else if (joined.Contains("UntrustedRoot", StringComparison.OrdinalIgnoreCase) && !result.IsSelfSigned)
                result.Warnings.Add("根憑證不受本機系統信任（UntrustedRoot）。");
        }

        return result;
    }

    public static List<string> ExtractSubjectAlternativeNames(X509Certificate2 cert)
    {
        var results = new List<string>();
        var ext = cert.Extensions[SanOid];
        if (ext is null)
            return results;

        try
        {
            var sanExt = new X509SubjectAlternativeNameExtension(ext.RawData, ext.Critical);
            foreach (var dns in sanExt.EnumerateDnsNames())
            {
                if (!string.IsNullOrWhiteSpace(dns) && !results.Contains(dns, StringComparer.OrdinalIgnoreCase))
                    results.Add(dns);
            }

            foreach (var ip in sanExt.EnumerateIPAddresses())
            {
                var ipStr = ip.ToString();
                if (!results.Contains(ipStr, StringComparer.OrdinalIgnoreCase))
                    results.Add($"IP:{ipStr}");
            }
        }
        catch
        {
            // Fallback ASN.1 manual parse if needed
            try
            {
                var reader = new AsnReader(ext.RawData, AsnEncodingRules.DER);
                var seq = reader.ReadSequence();
                while (seq.HasData)
                {
                    var tag = seq.PeekTag();
                    if (tag.TagClass == TagClass.ContextSpecific && tag.TagValue == 2) // dNSName
                    {
                        var dns = seq.ReadCharacterString(UniversalTagNumber.IA5String, tag);
                        if (!results.Contains(dns, StringComparer.OrdinalIgnoreCase))
                            results.Add(dns);
                    }
                    else if (tag.TagClass == TagClass.ContextSpecific && tag.TagValue == 7) // iPAddress
                    {
                        var rawIp = seq.ReadOctetString(tag);
                        if (rawIp.Length is 4 or 16)
                            results.Add($"IP:{new IPAddress(rawIp)}");
                    }
                    else
                    {
                        _ = seq.ReadEncodedValue();
                    }
                }
            }
            catch
            {
                // Ignore malformed SAN
            }
        }

        return results;
    }

    public static bool MatchesHostName(string expectedHost, IReadOnlyList<string> sans, string? commonName)
    {
        var isIp = IPAddress.TryParse(expectedHost, out var expectedIp);

        if (isIp && expectedIp is not null)
        {
            foreach (var entry in sans)
            {
                if (entry.StartsWith("IP:", StringComparison.OrdinalIgnoreCase) &&
                    IPAddress.TryParse(entry[3..], out var sanIp) &&
                    sanIp.Equals(expectedIp))
                {
                    return true;
                }
            }
            return !string.IsNullOrWhiteSpace(commonName) &&
                   IPAddress.TryParse(commonName, out var cnIp) &&
                   cnIp.Equals(expectedIp);
        }

        // RFC 6125: when DNS SANs are present, match against SANs rather than CN
        var dnsSans = sans.Where(s => !s.StartsWith("IP:", StringComparison.OrdinalIgnoreCase)).ToList();
        if (dnsSans.Count > 0)
        {
            return dnsSans.Any(pattern => MatchDnsPattern(expectedHost, pattern));
        }

        return !string.IsNullOrWhiteSpace(commonName) && MatchDnsPattern(expectedHost, commonName);
    }

    private static bool MatchDnsPattern(string host, string pattern)
    {
        host = host.Trim().TrimEnd('.').ToLowerInvariant();
        pattern = pattern.Trim().TrimEnd('.').ToLowerInvariant();

        if (host == pattern)
            return true;

        // RFC 6125 single left-most wildcard match (e.g. *.nicer.com.tw matches mail.nicer.com.tw, not a.b.nicer.com.tw or nicer.com.tw)
        if (pattern.StartsWith("*.", StringComparison.Ordinal))
        {
            var suffix = pattern[1..]; // ".nicer.com.tw"
            if (host.EndsWith(suffix, StringComparison.Ordinal) && host.Length > suffix.Length)
            {
                var leftLabel = host[..^suffix.Length];
                return !leftLabel.Contains('.');
            }
        }

        return false;
    }

    public static string? ExtractCommonName(string subject)
    {
        if (string.IsNullOrWhiteSpace(subject))
            return null;

        foreach (var part in subject.Split(',', StringSplitOptions.TrimEntries))
        {
            if (part.StartsWith("CN=", StringComparison.OrdinalIgnoreCase))
            {
                var val = part[3..].Trim();
                if (val.StartsWith('"') && val.EndsWith('"') && val.Length >= 2)
                    val = val[1..^1];
                return val;
            }
        }

        return null;
    }

    private static bool IsSelfSignedCert(X509Certificate2 cert)
    {
        if (!string.Equals(cert.SubjectName.Name, cert.IssuerName.Name, StringComparison.Ordinal))
            return false;

        try
        {
            using var testChain = new X509Chain();
            testChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            testChain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
            testChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            testChain.ChainPolicy.CustomTrustStore.Add(cert);
            return testChain.Build(cert);
        }
        catch
        {
            return true;
        }
    }

    private static (string Algorithm, int KeyBits) GetPublicKeyInfo(X509Certificate2 cert)
    {
        try
        {
            using var rsa = cert.GetRSAPublicKey();
            if (rsa is not null)
                return ("RSA", rsa.KeySize);

            using var ecdsa = cert.GetECDsaPublicKey();
            if (ecdsa is not null)
                return ("ECDSA", ecdsa.KeySize);

            using var dsa = cert.GetDSAPublicKey();
            if (dsa is not null)
                return ("DSA", dsa.KeySize);
        }
        catch
        {
            // Ignore
        }

        return (cert.PublicKey.Oid.FriendlyName ?? cert.PublicKey.Oid.Value ?? "Unknown", 0);
    }
}
