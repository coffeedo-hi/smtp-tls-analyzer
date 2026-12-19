using System.Net;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using SmtpTlsAnalyzer.Core.Models;

namespace SmtpTlsAnalyzer.Core.Reporting;

public static class ReportGenerator
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter() }
    };

    public static string GenerateJson<T>(T model) => JsonSerializer.Serialize(model, JsonOptions);

    public static string GenerateDiagnosticHtml(SmtpDiagnosticReport report)
    {
        static string H(string? s) => WebUtility.HtmlEncode(s ?? string.Empty);

        var sb = new StringBuilder(8192);
        AppendHtmlHeader(sb, $"SMTP / TLS 診斷報告 - {report.Request.TargetInput}");

        var statusBadge = report.OverallStatus switch
        {
            DiagnosticStatus.Healthy => "<span class='badge ok'>正常 (Healthy)</span>",
            DiagnosticStatus.Warning => "<span class='badge warn'>警告 (Warning)</span>",
            _ => "<span class='badge err'>異常 / 失敗 (Failed)</span>"
        };

        sb.AppendLine($"<div class='card'><h1>SMTP / TLS 連線診斷報告 {statusBadge}</h1>");
        sb.AppendLine($"<p class='meta'>報告編號：{H(report.ReportId)} ｜ 檢測時間：{report.ExecutedAtUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss zzz} ｜ 目標：{H(report.Request.TargetInput)}:{report.Request.Port} ({report.Request.Mode}) ｜ DNS：{H(report.DnsServerUsed)}</p>");
        sb.AppendLine($"<div class='summary'>{H(report.SummaryZh)}</div></div>");

        if (report.MxRecords.Count > 0)
        {
            sb.AppendLine("<div class='card'><h2>DNS MX 紀錄</h2><table><tr><th>優先順序</th><th>MX 主機</th><th>解析 IP</th></tr>");
            foreach (var mx in report.MxRecords)
            {
                sb.AppendLine($"<tr><td>{mx.Preference}</td><td>{H(mx.Exchange)}</td><td>{H(string.Join(", ", mx.ResolvedAddresses))}</td></tr>");
            }
            sb.AppendLine("</table></div>");
        }

        foreach (var host in report.HostResults)
        {
            var hb = host.OverallStatus switch
            {
                DiagnosticStatus.Healthy => "<span class='badge ok'>正常</span>",
                DiagnosticStatus.Warning => "<span class='badge warn'>警告</span>",
                _ => "<span class='badge err'>失敗</span>"
            };
            sb.AppendLine($"<div class='card'><h2>目標主機：{H(host.TargetHost)} ({H(host.ResolvedIp)}:{host.Port}) {hb}</h2>");
            sb.AppendLine($"<p class='meta'>耗時：{host.DurationMs} ms ｜ TCP：{(host.TcpConnected ? "已連線" : "失敗")} ｜ STARTTLS 宣告：{(host.SupportsStartTls ? "支援" : "未宣告/未測試")} ｜ Schannel 握手：{(host.SchannelNegotiationSucceeded ? $"{H(host.SchannelNegotiatedProtocol)} ({H(host.SchannelCipherSuite)})" : "失敗")}</p>");
            if (!string.IsNullOrEmpty(host.BannerLine))
                sb.AppendLine($"<p><strong>Banner：</strong><code>{H(host.BannerLine)}</code></p>");

            if (host.Findings.Count > 0)
            {
                sb.AppendLine("<h3>診斷結論與根因分析</h3><table><tr><th>等級</th><th>責任方向</th><th>發現與說明</th><th>建議處置</th></tr>");
                foreach (var f in host.Findings)
                {
                    var cls = f.Severity switch
                    {
                        FindingSeverity.Critical => "err",
                        FindingSeverity.Warning => "warn",
                        FindingSeverity.Ok => "ok",
                        _ => "info"
                    };
                    sb.AppendLine($"<tr><td><span class='badge {cls}'>{f.Severity}</span></td><td>{H(f.ResponsibleParty)}</td><td><strong>{H(f.TitleZh)}</strong><br/>{H(f.DetailZh)}</td><td>{H(f.RecommendationZh)}</td></tr>");
                }
                sb.AppendLine("</table>");
            }

            if (host.RawTlsProbes.Count > 0)
            {
                sb.AppendLine("<h3>原生 TLS 版本協商矩陣</h3><table><tr><th>測試版本</th><th>SNI</th><th>結果</th><th>協商版本</th><th>Cipher Suite</th><th>強度</th><th>Alert / 錯誤訊息</th></tr>");
                foreach (var p in host.RawTlsProbes)
                {
                    var okTag = p.Succeeded ? "<span class='badge ok'>支援</span>" : "<span class='badge err'>失敗</span>";
                    sb.AppendLine($"<tr><td>{H(p.ProtocolName)}</td><td>{(p.WithSni ? H(p.SniHostName) : "無")}</td><td>{okTag}</td><td>{H(p.NegotiatedVersion ?? "-")}</td><td><code>{H(p.CipherSuiteName ?? "-")}</code></td><td>{H(p.CipherStrength)}</td><td>{H(p.ErrorMessage ?? "-")}</td></tr>");
                }
                sb.AppendLine("</table>");
            }

            if (host.SniComparison is not null)
            {
                sb.AppendLine($"<h3>SNI 開／關比對</h3><p>{H(host.SniComparison.AnalysisZh)}</p>");
            }

            if (host.Certificate.Available)
            {
                var c = host.Certificate;
                sb.AppendLine("<h3>X.509 憑證詳情</h3><table>");
                sb.AppendLine($"<tr><th>主體 (Subject)</th><td>{H(c.Subject)}</td></tr>");
                sb.AppendLine($"<tr><th>簽發者 (Issuer)</th><td>{H(c.Issuer)}</td></tr>");
                sb.AppendLine($"<tr><th>有效期限 (UTC)</th><td>{c.NotBeforeUtc:yyyy-MM-dd HH:mm} ～ {c.NotAfterUtc:yyyy-MM-dd HH:mm}（剩餘 {c.DaysRemaining} 天）</td></tr>");
                sb.AppendLine($"<tr><th>SAN 清單</th><td>{H(string.Join(", ", c.SubjectAlternativeNames))}</td></tr>");
                sb.AppendLine($"<tr><th>主機名稱相符</th><td>{(c.HostnameMatched == true ? "相符" : c.HostnameMatched == false ? "不相符" : "未比對")}</td></tr>");
                sb.AppendLine($"<tr><th>公鑰 / 簽章</th><td>{H(c.PublicKeyAlgorithm)} {c.PublicKeyBits} bits / {H(c.SignatureAlgorithm)}</td></tr>");
                sb.AppendLine($"<tr><th>憑證鏈驗證</th><td>{(c.ChainValid ? "有效" : H(string.Join("；", c.ChainStatusMessages)))}</td></tr>");
                sb.AppendLine($"<tr><th>指紋 (Thumbprint)</th><td><code>{H(c.Thumbprint)}</code></td></tr>");
                sb.AppendLine("</table>");
            }

            if (host.Transcript.Count > 0)
            {
                sb.AppendLine("<h3>原始 SMTP / TLS 交握紀錄</h3><pre class='transcript'>");
                foreach (var entry in host.Transcript)
                {
                    sb.AppendLine($"[{entry.TimestampUtc.ToLocalTime():HH:mm:ss.fff}] [{H(entry.Direction)}] {H(entry.Phase)}: {H(entry.Message)}");
                }
                sb.AppendLine("</pre>");
            }

            sb.AppendLine("</div>");
        }

        sb.AppendLine("<footer>由 SmtpTlsAnalyzer v1.0 產生（純安全探測模式：未發送 MAIL FROM / RCPT TO / DATA 或帳號密碼）</footer></body></html>");
        return sb.ToString();
    }

    public static string GenerateErrorAnalysisHtml(SmtpErrorAnalysisResult analysis)
    {
        static string H(string? s) => WebUtility.HtmlEncode(s ?? string.Empty);

        var sb = new StringBuilder(6144);
        AppendHtmlHeader(sb, $"SMTP 錯誤分析報告 - {analysis.Target.TargetDomain ?? analysis.Target.RemoteIp ?? analysis.AnalysisId}");

        sb.AppendLine("<div class='card'><h1>SMTP 錯誤原因分析報告</h1>");
        sb.AppendLine($"<p class='meta'>分析編號：{H(analysis.AnalysisId)} ｜ 時間：{analysis.AnalyzedAtUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss zzz} ｜ 來源格式：{H(analysis.Target.SourceFormat)}</p>");
        sb.AppendLine($"<p><strong>目標資訊：</strong>IP = <code>{H(analysis.Target.RemoteIp ?? "-")}</code> ｜ 網域 = <code>{H(analysis.Target.TargetDomain ?? "-")}</code> ｜ 主機 = <code>{H(analysis.Target.RemoteHost ?? "-")}</code></p>");
        sb.AppendLine($"<div class='summary'>{H(analysis.ExecutiveSummaryZh)}</div></div>");

        if (analysis.Discrepancies.Count > 0)
        {
            sb.AppendLine("<div class='card'><h2>狀態碼層級差異與矛盾提醒</h2>");
            foreach (var d in analysis.Discrepancies)
            {
                var cls = d.Severity == "High" ? "err" : d.Severity == "Medium" ? "warn" : "info";
                sb.AppendLine($"<p><span class='badge {cls}'>{H(d.Severity)}</span> <strong>{H(d.TitleZh)}</strong><br/>{H(d.ExplanationZh)}</p>");
            }
            sb.AppendLine("</div>");
        }

        sb.AppendLine("<div class='card'><h2>三層獨立拆解分析</h2><table><tr><th>分析層級</th><th>原始代碼 / 關鍵詞</th><th>標準意義與獨立說明</th></tr>");
        if (analysis.ReplyCode is not null)
        {
            sb.AppendLine($"<tr><td>1. SMTP 回應碼 (RFC 5321)</td><td><code>{H(analysis.ReplyCode.Code)}</code><br/>{H(analysis.ReplyCode.CategoryNameZh)}</td><td><strong>{H(analysis.ReplyCode.TitleZh)} ({H(analysis.ReplyCode.TitleEn)})</strong><br/>{H(analysis.ReplyCode.DescriptionZh)}</td></tr>");
        }
        if (analysis.EnhancedStatus is not null)
        {
            var e = analysis.EnhancedStatus;
            sb.AppendLine($"<tr><td>2. 增強狀態碼 (RFC 3463)</td><td><code>{H(e.Code)}</code><br/>類別 {H(e.ClassCode)} / 主題 {H(e.SubjectCode)} / 細項 {H(e.DetailCode)}</td><td><strong>{H(e.CombinedTitleZh)}</strong><br/>類別：{H(e.ClassNameZh)}<br/>主題：{H(e.SubjectNameZh)}<br/>細項：{H(e.DetailNameZh)}<br/>{H(e.CombinedDescriptionZh)}</td></tr>");
        }
        if (analysis.SemanticMatches.Count > 0)
        {
            var semHtml = string.Join("<hr/>", analysis.SemanticMatches.Select(m =>
                $"<strong>[{H(m.CategoryZh)}]</strong> 關鍵字：<code>{H(m.MatchedText)}</code><br/>{H(m.SummaryZh)}<br/>{H(m.TechnicalExplanationZh)}"));
            sb.AppendLine($"<tr><td>3. 錯誤內文語意</td><td><code>{H(analysis.DiagnosticTextSnippet)}</code></td><td>{semHtml}</td></tr>");
        }
        sb.AppendLine("</table></div>");

        if (analysis.Recommendations.Count > 0)
        {
            sb.AppendLine("<div class='card'><h2>排查建議</h2>");
            foreach (var rec in analysis.Recommendations)
            {
                sb.AppendLine($"<h3>[{H(rec.Party)}] {H(rec.TitleZh)}</h3><ul>");
                foreach (var step in rec.Steps)
                    sb.AppendLine($"<li>{H(step)}</li>");
                sb.AppendLine("</ul>");
            }
            sb.AppendLine("</div>");
        }

        sb.AppendLine($"<div class='card'><h2>原始錯誤文字</h2><pre class='transcript'>{H(analysis.RawInput)}</pre></div>");
        sb.AppendLine("<footer>由 SmtpTlsAnalyzer v1.0 產生</footer></body></html>");
        return sb.ToString();
    }

    public static string GenerateBilingualItEscalationTemplate(
        SmtpDiagnosticReport? diagnosticReport,
        SmtpErrorAnalysisResult? errorAnalysis)
    {
        var sb = new StringBuilder();
        var targetDomain = errorAnalysis?.Target.TargetDomain ?? diagnosticReport?.Request.TargetInput ?? "<TARGET_DOMAIN>";
        var targetIp = errorAnalysis?.Target.RemoteIp ?? diagnosticReport?.HostResults.FirstOrDefault()?.ResolvedIp ?? "<TARGET_IP>";
        var testTime = (diagnosticReport?.ExecutedAtUtc ?? errorAnalysis?.AnalyzedAtUtc ?? DateTimeOffset.UtcNow).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss zzz");

        sb.AppendLine("【主旨 / Subject】");
        sb.AppendLine($"[SMTP/TLS 協助排查] 寄往 {targetDomain} ({targetIp}) 出現 TLS 加密協商失敗 / TLS Negotiation Failure Investigation");
        sb.AppendLine();
        sb.AppendLine("──────────────── 中文說明 ────────────────");
        sb.AppendLine($"您好，我們在寄送郵件至貴單位網域 {targetDomain}（伺服器 IP：{targetIp}）時發生 SMTP TLS 加密協商失敗，相關資訊如下：");
        sb.AppendLine($"- 檢測／分析時間：{testTime}");

        if (errorAnalysis is not null)
        {
            if (errorAnalysis.ReplyCode is not null)
                sb.AppendLine($"- SMTP 回應碼 (RFC 5321)：{errorAnalysis.ReplyCode.Code} ({errorAnalysis.ReplyCode.TitleZh})");
            if (errorAnalysis.EnhancedStatus is not null)
                sb.AppendLine($"- 增強狀態碼 (RFC 3463)：{errorAnalysis.EnhancedStatus.Code} ({errorAnalysis.EnhancedStatus.CombinedTitleZh})");
            if (!string.IsNullOrWhiteSpace(errorAnalysis.DiagnosticTextSnippet))
                sb.AppendLine($"- 錯誤內文：<{errorAnalysis.DiagnosticTextSnippet}>");
        }

        if (diagnosticReport is not null)
        {
            foreach (var h in diagnosticReport.HostResults)
            {
                sb.AppendLine($"- 實測主機：{h.TargetHost} ({h.ResolvedIp}:{h.Port}, {h.Mode})");
                sb.AppendLine($"  - STARTTLS 宣告：{(h.SupportsStartTls ? "支援" : "未宣告")} ｜ Schannel 握手：{(h.SchannelNegotiationSucceeded ? $"{h.SchannelNegotiatedProtocol} / {h.SchannelCipherSuite}" : $"失敗 ({h.SchannelErrorMessage})")}");
                if (h.RawTlsProbes.Count > 0)
                {
                    var matrix = string.Join(", ", h.RawTlsProbes.Select(p => $"{p.ProtocolName}: {(p.Succeeded ? "OK" : p.Alert is not null ? $"Alert {p.Alert.Code}({p.Alert.Name})" : "Fail")}"));
                    sb.AppendLine($"  - TLS 版本實測：{matrix}");
                }
                if (h.Certificate.Available && h.Certificate.Warnings.Count > 0)
                {
                    sb.AppendLine($"  - 憑證異常：{string.Join(" / ", h.Certificate.Warnings)}");
                }
            }
        }

        sb.AppendLine();
        sb.AppendLine("懇請貴單位郵件／網路管理員協助確認：");
        sb.AppendLine("1. 郵件伺服器是否正常啟用 STARTTLS 與 TLS 1.2（建議同步支援 TLS 1.3）及現代 ECDHE 加密套件。");
        sb.AppendLine("2. SSL/TLS 憑證是否有效、包含完整中繼憑證鏈，且與 MX 主機名稱相符。");
        sb.AppendLine("3. 防火牆／負載平衡器是否啟用了 SMTP/ESMTP ALG 或存在 SNI 對應異常。");
        sb.AppendLine();
        sb.AppendLine("──────────────── English Summary ────────────────");
        sb.AppendLine($"Hello IT/Mail Admin Team,");
        sb.AppendLine($"We encountered an SMTP TLS negotiation failure when connecting to {targetDomain} ({targetIp}).");
        sb.AppendLine($"- Timestamp: {testTime}");
        if (errorAnalysis?.ReplyCode is not null || errorAnalysis?.EnhancedStatus is not null)
        {
            sb.AppendLine($"- SMTP Reply Code (RFC 5321): {errorAnalysis.ReplyCode?.Code ?? "N/A"} | Enhanced Status (RFC 3463): {errorAnalysis.EnhancedStatus?.Code ?? "N/A"}");
        }
        if (!string.IsNullOrWhiteSpace(errorAnalysis?.DiagnosticTextSnippet))
            sb.AppendLine($"- Diagnostic Message: <{errorAnalysis.DiagnosticTextSnippet}>");
        if (diagnosticReport is not null)
        {
            foreach (var h in diagnosticReport.HostResults)
            {
                var matrixEn = string.Join(", ", h.RawTlsProbes.Select(p => $"{p.ProtocolName}={(p.Succeeded ? "OK" : p.Alert is not null ? $"Alert({p.Alert.Code}/{p.Alert.Name})" : "FAIL")}"));
                sb.AppendLine($"- Live Probe ({h.TargetHost} / {h.ResolvedIp}:{h.Port}): STARTTLS={h.SupportsStartTls}, Schannel={(h.SchannelNegotiationSucceeded ? h.SchannelNegotiatedProtocol : "FAILED")}, Matrix=[{matrixEn}]");
            }
        }
        sb.AppendLine("Could you please verify: (1) TLS 1.2/1.3 and modern ECDHE cipher suites are enabled; (2) the TLS certificate is valid with full intermediate chain and matching SAN; (3) no firewall ESMTP ALG/inspection or SNI mismatch interferes with STARTTLS.");

        return sb.ToString();
    }

    private static void AppendHtmlHeader(StringBuilder sb, string title)
    {
        sb.AppendLine("<!DOCTYPE html><html lang='zh-Hant'><head><meta charset='utf-8'/>");
        sb.AppendLine($"<title>{WebUtility.HtmlEncode(title)}</title>");
        sb.AppendLine("<style>");
        sb.AppendLine("body{font-family:'Microsoft JhengHei','Segoe UI',sans-serif;background:#f0f0f0;color:#1f1f1f;margin:0;padding:18px;font-size:14px;line-height:1.5;}");
        sb.AppendLine(".card{background:#fff;border:1px solid #c8c8c8;border-radius:3px;padding:16px 20px;margin-bottom:14px;}");
        sb.AppendLine("h1{margin:0 0 8px 0;font-size:20px;color:#0f4c81;}h2{margin:0 0 10px 0;font-size:16px;color:#154b8a;border-bottom:1px solid #e0e0e0;padding-bottom:4px;}h3{margin:14px 0 6px 0;font-size:14px;color:#2c3e50;}");
        sb.AppendLine(".meta{color:#555;font-size:12px;margin:4px 0 10px 0;}.summary{background:#eef5fc;border-left:4px solid #1d6fd8;padding:10px 12px;}");
        sb.AppendLine("table{width:100%;border-collapse:collapse;margin-top:6px;font-size:13px;}th,td{border:1px solid #d0d0d0;padding:7px 9px;text-align:left;vertical-align:top;}th{background:#f5f7fa;color:#222;}");
        sb.AppendLine("code{font-family:Consolas,'Courier New',monospace;background:#f4f4f4;padding:1px 4px;border-radius:2px;}");
        sb.AppendLine(".transcript{font-family:Consolas,'Courier New',monospace;font-size:12px;background:#fafafa;border:1px solid #d5d5d5;padding:10px;overflow-x:auto;white-space:pre-wrap;}");
        sb.AppendLine(".badge{display:inline-block;padding:2px 7px;border-radius:2px;font-size:12px;font-weight:bold;color:#fff;}");
        sb.AppendLine(".ok{background:#107c41;}.warn{background:#c87a00;}.err{background:#c42b1c;}.info{background:#1d6fd8;}");
        sb.AppendLine("footer{text-align:center;color:#666;font-size:12px;margin-top:12px;}");
        sb.AppendLine("</style></head><body>");
    }
}
