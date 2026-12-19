namespace SmtpTlsAnalyzer.Core.Models;

public enum HistoryEntryKind
{
    LiveProbe = 0,
    ErrorAnalysis = 1
}

public enum DiffChangeType
{
    Unchanged = 0,
    Improved = 1,
    Regressed = 2,
    Changed = 3
}

public sealed class DiagnosticHistoryEntry
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..12];
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public HistoryEntryKind Kind { get; set; }
    public string TargetLabel { get; set; } = string.Empty;
    public string OverallStatus { get; set; } = string.Empty;
    public string SummaryZh { get; set; } = string.Empty;
    public SmtpDiagnosticReport? DiagnosticReport { get; set; }
    public SmtpErrorAnalysisResult? ErrorAnalysis { get; set; }
}

public sealed class HistoryDiffItem
{
    public string Field { get; set; } = string.Empty;
    public string BeforeValue { get; set; } = string.Empty;
    public string AfterValue { get; set; } = string.Empty;
    public DiffChangeType ChangeType { get; set; }
}

public sealed class HistoryDiffResult
{
    public DiagnosticHistoryEntry BeforeEntry { get; set; } = new();
    public DiagnosticHistoryEntry AfterEntry { get; set; } = new();
    public List<HistoryDiffItem> Items { get; set; } = [];
    public string HeadlineZh { get; set; } = string.Empty;
}
