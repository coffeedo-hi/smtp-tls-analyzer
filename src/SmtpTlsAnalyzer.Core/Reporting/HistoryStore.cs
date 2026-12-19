using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using SmtpTlsAnalyzer.Core.Models;

namespace SmtpTlsAnalyzer.Core.Reporting;

public sealed class HistoryStore
{
    private const int MaxEntries = 200;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter() }
    };

    public string StorageDirectory { get; }
    public string HistoryFilePath { get; }

    public HistoryStore(string? customDirectory = null)
    {
        StorageDirectory = string.IsNullOrWhiteSpace(customDirectory)
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SmtpTlsAnalyzer")
            : customDirectory;
        HistoryFilePath = Path.Combine(StorageDirectory, "history.json");
    }

    public List<DiagnosticHistoryEntry> LoadAll()
    {
        if (!File.Exists(HistoryFilePath))
            return [];

        try
        {
            var json = File.ReadAllText(HistoryFilePath);
            var list = JsonSerializer.Deserialize<List<DiagnosticHistoryEntry>>(json, JsonOptions);
            return list?.OrderByDescending(e => e.TimestampUtc).ToList() ?? [];
        }
        catch
        {
            return [];
        }
    }

    public DiagnosticHistoryEntry AddDiagnostic(SmtpDiagnosticReport report)
    {
        var entry = new DiagnosticHistoryEntry
        {
            Id = report.ReportId,
            TimestampUtc = report.ExecutedAtUtc,
            Kind = HistoryEntryKind.LiveProbe,
            TargetLabel = $"{report.Request.TargetInput}:{report.Request.Port}",
            OverallStatus = report.OverallStatus.ToString(),
            SummaryZh = report.SummaryZh,
            DiagnosticReport = report
        };
        SaveEntry(entry);
        return entry;
    }

    public DiagnosticHistoryEntry AddErrorAnalysis(SmtpErrorAnalysisResult analysis)
    {
        var target = analysis.Target.TargetDomain ?? analysis.Target.RemoteIp ?? "(未識別目標)";
        var code = string.Join(" ", new[] { analysis.ReplyCode?.Code, analysis.EnhancedStatus?.Code }.Where(s => !string.IsNullOrEmpty(s)));
        var entry = new DiagnosticHistoryEntry
        {
            Id = analysis.AnalysisId,
            TimestampUtc = analysis.AnalyzedAtUtc,
            Kind = HistoryEntryKind.ErrorAnalysis,
            TargetLabel = string.IsNullOrEmpty(code) ? target : $"{target} ({code})",
            OverallStatus = "Analyzed",
            SummaryZh = analysis.ExecutiveSummaryZh,
            ErrorAnalysis = analysis
        };
        SaveEntry(entry);
        return entry;
    }

    public void Delete(IEnumerable<string> ids)
    {
        var idSet = new HashSet<string>(ids, StringComparer.OrdinalIgnoreCase);
        var entries = LoadAll().Where(e => !idSet.Contains(e.Id)).ToList();
        WriteAtomic(entries);
    }

    public void Clear()
    {
        WriteAtomic([]);
    }

    private void SaveEntry(DiagnosticHistoryEntry entry)
    {
        var entries = LoadAll();
        entries.RemoveAll(e => string.Equals(e.Id, entry.Id, StringComparison.OrdinalIgnoreCase));
        entries.Insert(0, entry);
        if (entries.Count > MaxEntries)
            entries = entries.Take(MaxEntries).ToList();
        WriteAtomic(entries);
    }

    private void WriteAtomic(List<DiagnosticHistoryEntry> entries)
    {
        Directory.CreateDirectory(StorageDirectory);
        var tempPath = HistoryFilePath + ".tmp";
        var json = JsonSerializer.Serialize(entries, JsonOptions);
        File.WriteAllText(tempPath, json);
        File.Move(tempPath, HistoryFilePath, overwrite: true);
    }

    public static HistoryDiffResult Compare(DiagnosticHistoryEntry entryA, DiagnosticHistoryEntry entryB)
    {
        // Order chronologically: before -> after
        var before = entryA.TimestampUtc <= entryB.TimestampUtc ? entryA : entryB;
        var after = ReferenceEquals(before, entryA) ? entryB : entryA;

        var diff = new HistoryDiffResult
        {
            BeforeEntry = before,
            AfterEntry = after
        };

        AddItem(diff, "紀錄類型", before.Kind.ToString(), after.Kind.ToString(), (b, a) => b == a ? DiffChangeType.Unchanged : DiffChangeType.Changed);
        AddItem(diff, "目標", before.TargetLabel, after.TargetLabel, (b, a) => b == a ? DiffChangeType.Unchanged : DiffChangeType.Changed);
        AddItem(diff, "整體狀態", before.OverallStatus, after.OverallStatus, CompareStatus);

        if (before.DiagnosticReport is not null && after.DiagnosticReport is not null)
        {
            var bh = before.DiagnosticReport.HostResults.FirstOrDefault();
            var ah = after.DiagnosticReport.HostResults.FirstOrDefault();
            if (bh is not null && ah is not null)
            {
                AddItem(diff, "ESMTP ALG 遮罩異常", bh.SuspectedEsmtpAlgMasking ? "是" : "否", ah.SuspectedEsmtpAlgMasking ? "是" : "否",
                    (b, a) => b == a ? DiffChangeType.Unchanged : a == "否" ? DiffChangeType.Improved : DiffChangeType.Regressed);

                AddItem(diff, "STARTTLS 支援", bh.SupportsStartTls ? "支援" : "未宣告", ah.SupportsStartTls ? "支援" : "未宣告",
                    (b, a) => b == a ? DiffChangeType.Unchanged : a == "支援" ? DiffChangeType.Improved : DiffChangeType.Regressed);

                AddItem(diff, "Windows Schannel 握手",
                    bh.SchannelNegotiationSucceeded ? (bh.SchannelNegotiatedProtocol ?? "成功") : "失敗",
                    ah.SchannelNegotiationSucceeded ? (ah.SchannelNegotiatedProtocol ?? "成功") : "失敗",
                    (b, a) => b == a ? DiffChangeType.Unchanged : b == "失敗" ? DiffChangeType.Improved : a == "失敗" ? DiffChangeType.Regressed : DiffChangeType.Changed);

                foreach (var proto in new[] { "TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0" })
                {
                    var bp = bh.RawTlsProbes.FirstOrDefault(p => p.ProtocolName == proto);
                    var ap = ah.RawTlsProbes.FirstOrDefault(p => p.ProtocolName == proto);
                    var bVal = bp is null ? "未測" : bp.Succeeded ? "支援" : bp.Alert is not null ? $"Alert {bp.Alert.Code}" : "失敗";
                    var aVal = ap is null ? "未測" : ap.Succeeded ? "支援" : ap.Alert is not null ? $"Alert {ap.Alert.Code}" : "失敗";
                    var isModern = proto is "TLS 1.2" or "TLS 1.3";
                    AddItem(diff, $"原生探針 {proto}", bVal, aVal, (b, a) =>
                    {
                        if (b == a) return DiffChangeType.Unchanged;
                        if (isModern)
                            return a == "支援" ? DiffChangeType.Improved : b == "支援" ? DiffChangeType.Regressed : DiffChangeType.Changed;
                        return b == "支援" && a != "支援" ? DiffChangeType.Improved : a == "支援" && b != "支援" ? DiffChangeType.Regressed : DiffChangeType.Changed;
                    });
                }

                AddItem(diff, "憑證鏈有效性",
                    bh.Certificate.Available ? (bh.Certificate.ChainValid ? "有效" : "異常") : "無憑證",
                    ah.Certificate.Available ? (ah.Certificate.ChainValid ? "有效" : "異常") : "無憑證",
                    (b, a) => b == a ? DiffChangeType.Unchanged : a == "有效" ? DiffChangeType.Improved : DiffChangeType.Regressed);

                AddItem(diff, "嚴重/警告發現數量",
                    bh.Findings.Count(f => f.Severity is FindingSeverity.Critical or FindingSeverity.Warning).ToString(),
                    ah.Findings.Count(f => f.Severity is FindingSeverity.Critical or FindingSeverity.Warning).ToString(),
                    (b, a) =>
                    {
                        var bi = int.Parse(b);
                        var ai = int.Parse(a);
                        return ai == bi ? DiffChangeType.Unchanged : ai < bi ? DiffChangeType.Improved : DiffChangeType.Regressed;
                    });
            }
        }

        var improved = diff.Items.Count(i => i.ChangeType == DiffChangeType.Improved);
        var regressed = diff.Items.Count(i => i.ChangeType == DiffChangeType.Regressed);
        diff.HeadlineZh = improved > 0 && regressed == 0
            ? $"修復驗證結果：共 {improved} 項指標明顯改善，無退化項目。"
            : regressed > 0 && improved == 0
                ? $"偵測到異常惡化：共 {regressed} 項指標退化。"
                : improved == 0 && regressed == 0
                    ? "前後兩筆檢測紀錄關鍵指標無明顯變化。"
                    : $"前後比對：{improved} 項改善、{regressed} 項退化。";

        return diff;
    }

    private static void AddItem(HistoryDiffResult diff, string field, string before, string after, Func<string, string, DiffChangeType> eval)
    {
        diff.Items.Add(new HistoryDiffItem
        {
            Field = field,
            BeforeValue = before,
            AfterValue = after,
            ChangeType = eval(before, after)
        });
    }

    private static DiffChangeType CompareStatus(string before, string after)
    {
        if (before == after) return DiffChangeType.Unchanged;
        static int Rank(string s) => s switch { "Healthy" => 2, "Warning" => 1, "Failed" => 0, _ => -1 };
        var br = Rank(before);
        var ar = Rank(after);
        if (br < 0 || ar < 0) return DiffChangeType.Changed;
        return ar > br ? DiffChangeType.Improved : DiffChangeType.Regressed;
    }
}
