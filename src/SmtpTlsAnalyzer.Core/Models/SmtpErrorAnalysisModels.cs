namespace SmtpTlsAnalyzer.Core.Models;

public sealed class ExtractedTargetInfo
{
    public string? RemoteIp { get; set; }
    public string? RemoteHost { get; set; }
    public string? TargetDomain { get; set; }
    public string SourceFormat { get; set; } = "RawText"; // RawText / EmlDsn / SmtpLog
}

public sealed class ReplyCodeInterpretation
{
    public string Code { get; set; } = string.Empty;
    public string CategoryDigit { get; set; } = string.Empty;
    public string CategoryNameZh { get; set; } = string.Empty;
    public string TitleZh { get; set; } = string.Empty;
    public string TitleEn { get; set; } = string.Empty;
    public string DescriptionZh { get; set; } = string.Empty;
    public bool IsPermanent { get; set; }
    public bool IsTransient { get; set; }
    public bool KnownInRfc5321 { get; set; }
}

public sealed class EnhancedStatusInterpretation
{
    public string Code { get; set; } = string.Empty;
    public string ClassCode { get; set; } = string.Empty;
    public string ClassNameZh { get; set; } = string.Empty;
    public string SubjectCode { get; set; } = string.Empty;
    public string SubjectNameZh { get; set; } = string.Empty;
    public string DetailCode { get; set; } = string.Empty;
    public string DetailNameZh { get; set; } = string.Empty;
    public string CombinedTitleZh { get; set; } = string.Empty;
    public string CombinedDescriptionZh { get; set; } = string.Empty;
    public bool IsPermanent { get; set; }
}

public sealed class TextSemanticMatch
{
    public string PatternId { get; set; } = string.Empty;
    public string CategoryZh { get; set; } = string.Empty;
    public string MatchedText { get; set; } = string.Empty;
    public string SummaryZh { get; set; } = string.Empty;
    public string TechnicalExplanationZh { get; set; } = string.Empty;
    public bool IsTlsRelated { get; set; }
    public bool SuggestsRetry { get; set; }
}

public sealed class DiscrepancyFinding
{
    public string TitleZh { get; set; } = string.Empty;
    public string ExplanationZh { get; set; } = string.Empty;
    public string Severity { get; set; } = "Medium"; // High / Medium / Info
}

public sealed class TroubleshootingRecommendation
{
    public string Party { get; set; } = string.Empty; // 寄件端排查 / 收件端郵件管理員排查 / 立即實測建議
    public string TitleZh { get; set; } = string.Empty;
    public List<string> Steps { get; set; } = [];
}

public sealed class SmtpErrorAnalysisResult
{
    public string AnalysisId { get; set; } = Guid.NewGuid().ToString("N")[..12];
    public DateTimeOffset AnalyzedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public string RawInput { get; set; } = string.Empty;
    public ExtractedTargetInfo Target { get; set; } = new();
    public ReplyCodeInterpretation? ReplyCode { get; set; }
    public EnhancedStatusInterpretation? EnhancedStatus { get; set; }
    public string DiagnosticTextSnippet { get; set; } = string.Empty;
    public List<TextSemanticMatch> SemanticMatches { get; set; } = [];
    public List<DiscrepancyFinding> Discrepancies { get; set; } = [];
    public string ExecutiveSummaryZh { get; set; } = string.Empty;
    public List<TroubleshootingRecommendation> Recommendations { get; set; } = [];
    public List<string> AllExtractedEntries { get; set; } = [];
}

public sealed class SmtpCodeCatalogEntry
{
    public string Kind { get; set; } = "ReplyCode"; // ReplyCode / EnhancedCode
    public string Code { get; set; } = string.Empty;
    public string TitleZh { get; set; } = string.Empty;
    public string TitleEn { get; set; } = string.Empty;
    public string CategoryZh { get; set; } = string.Empty;
    public string DescriptionZh { get; set; } = string.Empty;
    public string TypicalCausesZh { get; set; } = string.Empty;
    public string RecommendedActionZh { get; set; } = string.Empty;
}
