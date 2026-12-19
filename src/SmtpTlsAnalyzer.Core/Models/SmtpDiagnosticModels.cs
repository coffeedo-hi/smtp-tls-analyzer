namespace SmtpTlsAnalyzer.Core.Models;

public enum SmtpConnectionMode
{
    StartTls = 0,
    ImplicitTls = 1
}

public enum DiagnosticStatus
{
    Healthy = 0,
    Warning = 1,
    Failed = 2
}

public enum FindingSeverity
{
    Ok = 0,
    Info = 1,
    Warning = 2,
    Critical = 3
}

public enum TargetInputType
{
    DomainMx = 0,
    DirectIp = 1,
    DirectHost = 2
}

public sealed class SmtpDiagnosticRequest
{
    public string TargetInput { get; set; } = string.Empty;
    public int Port { get; set; } = 25;
    public SmtpConnectionMode Mode { get; set; } = SmtpConnectionMode.StartTls;
    public string? DnsServer { get; set; }
    public string EhloHostName { get; set; } = "diagnostic.local";
    public int TimeoutSeconds { get; set; } = 10;
    public bool TestAllMxRecords { get; set; } = true;
    public bool RunSniComparison { get; set; } = true;
}

public sealed class MxRecordInfo
{
    public int Preference { get; set; }
    public string Exchange { get; set; } = string.Empty;
    public List<string> ResolvedAddresses { get; set; } = [];
}

public sealed class SmtpTranscriptEntry
{
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string Direction { get; set; } = "Info"; // Client / Server / Tls / Info / Error
    public string Phase { get; set; } = string.Empty;
    public string Message { get; set; } = string.Empty;
}

public sealed class TlsAlertInfo
{
    public byte Level { get; set; }
    public string LevelName => Level == 2 ? "Fatal" : Level == 1 ? "Warning" : $"Unknown({Level})";
    public byte Code { get; set; }
    public string Name { get; set; } = string.Empty;
    public string DescriptionZh { get; set; } = string.Empty;
    public string DescriptionEn { get; set; } = string.Empty;
    public string CommonCauseZh { get; set; } = string.Empty;
}

public sealed class TlsVersionProbeResult
{
    public string ProtocolName { get; set; } = string.Empty;
    public bool WithSni { get; set; }
    public string? SniHostName { get; set; }
    public bool Succeeded { get; set; }
    public string? NegotiatedVersion { get; set; }
    public string? CipherSuiteHex { get; set; }
    public string? CipherSuiteName { get; set; }
    public string CipherStrength { get; set; } = "Unknown"; // Strong / Legacy / Weak / Unknown
    public TlsAlertInfo? Alert { get; set; }
    public string? RawServerResponseNote { get; set; }
    public string? ErrorMessage { get; set; }
    public long ElapsedMs { get; set; }
}

public sealed class SniComparisonResult
{
    public string TestedHostName { get; set; } = string.Empty;
    public TlsVersionProbeResult? WithSniResult { get; set; }
    public TlsVersionProbeResult? WithoutSniResult { get; set; }
    public bool HasDiscrepancy { get; set; }
    public string AnalysisZh { get; set; } = string.Empty;
}

public sealed class CertificateInspectionResult
{
    public bool Available { get; set; }
    public string Subject { get; set; } = string.Empty;
    public string Issuer { get; set; } = string.Empty;
    public string Thumbprint { get; set; } = string.Empty;
    public string SerialNumber { get; set; } = string.Empty;
    public DateTimeOffset? NotBeforeUtc { get; set; }
    public DateTimeOffset? NotAfterUtc { get; set; }
    public int? DaysRemaining { get; set; }
    public bool IsExpired { get; set; }
    public bool IsNotYetValid { get; set; }
    public bool IsExpiringSoon { get; set; }
    public bool IsSelfSigned { get; set; }
    public string PublicKeyAlgorithm { get; set; } = string.Empty;
    public int PublicKeyBits { get; set; }
    public string SignatureAlgorithm { get; set; } = string.Empty;
    public List<string> SubjectAlternativeNames { get; set; } = [];
    public bool? HostnameMatched { get; set; }
    public bool ChainValid { get; set; }
    public List<string> ChainStatusMessages { get; set; } = [];
    public List<string> ChainSubjects { get; set; } = [];
    public List<string> Warnings { get; set; } = [];
}

public sealed class SchannelProtocolPolicy
{
    public string ProtocolName { get; set; } = string.Empty;
    public bool? ClientEnabled { get; set; }
    public bool? ClientDisabledByDefault { get; set; }
    public string EffectiveStatusZh { get; set; } = string.Empty;
    public string NotesZh { get; set; } = string.Empty;
}

public sealed class SchannelPolicyReport
{
    public bool IsWindowsPlatform { get; set; }
    public string OsVersionDescription { get; set; } = string.Empty;
    public int WindowsBuildNumber { get; set; }
    public List<SchannelProtocolPolicy> Protocols { get; set; } = [];
    public List<string> Warnings { get; set; } = [];
}

public sealed class RootCauseFinding
{
    public FindingSeverity Severity { get; set; }
    public string Code { get; set; } = string.Empty;
    public string TitleZh { get; set; } = string.Empty;
    public string DetailZh { get; set; } = string.Empty;
    public string RecommendationZh { get; set; } = string.Empty;
    public string ResponsibleParty { get; set; } = "雙方確認"; // 收件端伺服器 / 寄件端本機 / 中間網路或防火牆 / 雙方確認
}

public sealed class HostDiagnosticResult
{
    public string TargetHost { get; set; } = string.Empty;
    public string ResolvedIp { get; set; } = string.Empty;
    public int? MxPreference { get; set; }
    public int Port { get; set; }
    public SmtpConnectionMode Mode { get; set; }
    public DateTimeOffset StartedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public long DurationMs { get; set; }
    public bool TcpConnected { get; set; }
    public string? BannerLine { get; set; }
    public bool SuspectedEsmtpAlgMasking { get; set; }
    public List<string> EhloCapabilities { get; set; } = [];
    public bool SupportsStartTls { get; set; }
    public bool StartTlsAccepted { get; set; }
    public string? StartTlsReplyLine { get; set; }
    public bool SchannelNegotiationSucceeded { get; set; }
    public string? SchannelNegotiatedProtocol { get; set; }
    public string? SchannelCipherSuite { get; set; }
    public string? SchannelErrorMessage { get; set; }
    public bool SchannelPostTlsEhloSucceeded { get; set; }
    public CertificateInspectionResult Certificate { get; set; } = new();
    public List<TlsVersionProbeResult> RawTlsProbes { get; set; } = [];
    public SniComparisonResult? SniComparison { get; set; }
    public List<SmtpTranscriptEntry> Transcript { get; set; } = [];
    public List<RootCauseFinding> Findings { get; set; } = [];
    public DiagnosticStatus OverallStatus { get; set; } = DiagnosticStatus.Failed;
}

public sealed class SmtpDiagnosticReport
{
    public string ReportId { get; set; } = Guid.NewGuid().ToString("N")[..12];
    public DateTimeOffset ExecutedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public SmtpDiagnosticRequest Request { get; set; } = new();
    public TargetInputType InputType { get; set; }
    public string DnsServerUsed { get; set; } = string.Empty;
    public List<MxRecordInfo> MxRecords { get; set; } = [];
    public List<HostDiagnosticResult> HostResults { get; set; } = [];
    public SchannelPolicyReport? LocalSchannelPolicy { get; set; }
    public string SummaryZh { get; set; } = string.Empty;
    public DiagnosticStatus OverallStatus { get; set; } = DiagnosticStatus.Failed;
}
