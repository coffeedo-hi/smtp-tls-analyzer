using SmtpTlsAnalyzer.Core.ErrorAnalysis;

namespace SmtpTlsAnalyzer.Tests;

internal static class ErrorAnalyzerTests
{
    public static IEnumerable<(string Name, Func<Task> Action)> GetTests()
    {
        yield return ("ErrorAnalyzer: exact nicer.com.tw 554 5.4.0 TLS case", TestNicerExactCase);
        yield return ("ErrorAnalyzer: multiple SMTP error cases", TestAdditionalErrorCases);
        yield return ("ErrorAnalyzer: .eml DSN bounce parsing", TestEmlParsing);
        yield return ("ErrorAnalyzer: .log extraction", TestLogParsing);
        yield return ("ErrorAnalyzer: reply vs enhanced class mismatch", TestClassMismatchDiscrepancy);
        yield return ("SmtpCodeCatalog: offline lookup and search", TestCodeCatalog);
    }

    private static Task TestNicerExactCase()
    {
        var result = SmtpErrorAnalyzer.Analyze(SmtpErrorAnalyzer.DefaultNicerSampleText);

        Assert.Equal("220.134.220.102", result.Target.RemoteIp, "RemoteIp");
        Assert.Equal("nicer.com.tw", result.Target.TargetDomain, "TargetDomain");

        Assert.NotNull(result.ReplyCode, "ReplyCode");
        Assert.Equal("554", result.ReplyCode!.Code, "ReplyCode.Code");
        Assert.True(result.ReplyCode.IsPermanent, "554 is permanent");

        Assert.NotNull(result.EnhancedStatus, "EnhancedStatus");
        Assert.Equal("5.4.0", result.EnhancedStatus!.Code, "EnhancedStatus.Code");
        Assert.Equal("5", result.EnhancedStatus.ClassCode, "ClassCode");
        Assert.Equal("4", result.EnhancedStatus.SubjectCode, "SubjectCode");
        Assert.Equal("0", result.EnhancedStatus.DetailCode, "DetailCode");

        Assert.True(result.SemanticMatches.Any(m => m.IsTlsRelated), "Should match TLS semantics");
        Assert.True(result.SemanticMatches.Any(m => m.SuggestsRetry), "Should match Try again later semantics");

        // Must explicitly separate 554 vs 5.4.0, permanent vs retry, and generic 5.4.0 vs TLS
        Assert.True(result.Discrepancies.Count >= 3, $"Expected >=3 discrepancies, got {result.Discrepancies.Count}");
        Assert.True(result.Discrepancies.Any(d => d.TitleZh.Contains("554") && d.TitleZh.Contains("5.4.0")), "Should call out 554 != 5.4.0");
        Assert.True(result.Discrepancies.Any(d => d.TitleZh.Contains("稍後重試")), "Should call out 5xx vs Try again later conflict");
        Assert.True(result.Discrepancies.Any(d => d.TitleZh.Contains("TLS")), "Should call out 5.4.0 routing vs TLS cause");
        Assert.True(result.Recommendations.Count >= 2, "Should include actionable recommendations");
        return Task.CompletedTask;
    }

    private static Task TestAdditionalErrorCases()
    {
        var cases = new (string Input, string Reply, string Enhanced, string ExpectedPattern)[]
        {
            ("421 4.4.2 Connection dropped by remote host", "421", "4.4.2", "CONNECTION_ROUTING"),
            ("454 4.7.5 Certificate verification failed: certificate expired", "454", "4.7.5", "TLS_CERT_ERROR"),
            ("550 5.1.1 <noone@example.com>: User unknown", "550", "5.1.1", "MAILBOX_UNAVAILABLE"),
            ("550 5.7.1 Rejected by Spamhaus RBL blocklist; SPF fail", "550", "5.7.1", "SPF_DKIM_DMARC"),
            ("451 4.7.1 Greylisted, please try again later", "451", "4.7.1", "RETRY_HINT"),
            ("552 5.2.2 Mailbox full quota exceeded", "552", "5.2.2", "QUOTA_SIZE"),
            ("535 5.7.8 Error: authentication failed", "535", "5.7.8", "AUTH_FAILED")
        };

        foreach (var (input, reply, enhanced, pattern) in cases)
        {
            var r = SmtpErrorAnalyzer.Analyze(input);
            Assert.Equal(reply, r.ReplyCode?.Code, $"Reply for '{input}'");
            Assert.Equal(enhanced, r.EnhancedStatus?.Code, $"Enhanced for '{input}'");
            Assert.True(r.SemanticMatches.Any(m => m.PatternId == pattern), $"Expected pattern {pattern} for '{input}'");
        }
        return Task.CompletedTask;
    }

    private static Task TestEmlParsing()
    {
        var samplePath = FindSamplePath("sample-ndr-bounce.eml");
        var doc = EmlAndLogParser.ParseFile(samplePath);
        Assert.Equal("EmlDsn", doc.SourceFormat, "SourceFormat");
        Assert.Equal("220.134.220.102", doc.RemoteMta, "RemoteMta");
        Assert.Equal("5.4.0", doc.DsnStatus, "DsnStatus");
        Assert.Contains(doc.DiagnosticCode ?? "", "TLS Negotiation failed", "DiagnosticCode");

        var analyzed = SmtpErrorAnalyzer.Analyze(doc.ExtractedErrorText, doc.SourceFormat, doc.ExtractedLines);
        Assert.Equal("220.134.220.102", analyzed.Target.RemoteIp, "Analyzed RemoteIp");
        Assert.Equal("nicer.com.tw", analyzed.Target.TargetDomain, "Analyzed TargetDomain");
        Assert.Equal("554", analyzed.ReplyCode?.Code, "Analyzed ReplyCode");
        Assert.Equal("5.4.0", analyzed.EnhancedStatus?.Code, "Analyzed EnhancedStatus");
        return Task.CompletedTask;
    }

    private static Task TestLogParsing()
    {
        var samplePath = FindSamplePath("sample-smtp-log.log");
        var doc = EmlAndLogParser.ParseFile(samplePath);
        Assert.Equal("SmtpLog", doc.SourceFormat, "SourceFormat");
        Assert.True(doc.ExtractedLines.Count >= 4, $"Expected >= 4 extracted lines, got {doc.ExtractedLines.Count}");
        Assert.Contains(doc.ExtractedErrorText, "TLS Negotiation failed", "Should include TLS error line");
        return Task.CompletedTask;
    }

    private static Task TestClassMismatchDiscrepancy()
    {
        var r = SmtpErrorAnalyzer.Analyze("421 5.4.0 Temporary error reported with permanent enhanced class");
        Assert.True(r.Discrepancies.Any(d => d.TitleZh.Contains("層級矛盾")), "Should detect 4xx vs 5.x.x class mismatch");
        return Task.CompletedTask;
    }

    private static Task TestCodeCatalog()
    {
        var r554 = SmtpCodeCatalog.Search("554", "ReplyCode");
        Assert.True(r554.Any(e => e.Code == "554"), "Catalog should include 554");

        var e540 = SmtpCodeCatalog.Search("5.4.0", "EnhancedCode");
        Assert.True(e540.Any(e => e.Code == "5.4.0"), "Catalog should include 5.4.0");

        var tls = SmtpCodeCatalog.Search("TLS", "All");
        Assert.True(tls.Count >= 3, "Catalog search 'TLS' should return multiple codes");
        return Task.CompletedTask;
    }

    private static string FindSamplePath(string fileName)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "samples", fileName);
            if (File.Exists(candidate))
                return candidate;
            dir = dir.Parent;
        }
        throw new FileNotFoundException($"Could not locate sample file: {fileName}");
    }
}
