using System.Net;
using System.Text.RegularExpressions;
using SmtpTlsAnalyzer.Core.Models;

namespace SmtpTlsAnalyzer.Core.ErrorAnalysis;

/// <summary>
/// Strictly separates SMTP error analysis into three independent layers:
///   1) SMTP 3-digit Reply Code (RFC 5321)
///   2) Enhanced Status Code X.Y.Z (RFC 3463 / 5248)
///   3) Diagnostic message text semantics
/// Then detects discrepancies/conflicts between those three layers.
/// </summary>
public static class SmtpErrorAnalyzer
{
    public const string DefaultNicerSampleText =
        "220.134.220.102\r\n" +
        "(the server for the domain nicer.com.tw.)\r\n\r\n" +
        "Remote server returned '554 5.4.0 <TLS Negotiation failed. Try again later.>'";

    private sealed record SemanticRule(
        string PatternId,
        string CategoryZh,
        Regex Pattern,
        string SummaryZh,
        string TechnicalExplanationZh,
        bool IsTlsRelated,
        bool SuggestsRetry);

    private static readonly IReadOnlyList<SemanticRule> SemanticRules =
    [
        new("TLS_NEGOTIATION_FAILED", "TLS 加密協商失敗",
            new Regex(@"TLS\s+Negotiation\s+failed|SSL/TLS\s+handshake|TLS\s+handshake\s+failed|failed\s+to\s+negotiate\s+TLS|unable\s+to\s+establish\s+TLS|STARTTLS\s+failed", RegexOptions.IgnoreCase | RegexOptions.Compiled),
            "SMTP 連線在建立 TLS 加密通道時協商失敗",
            "雙方郵件伺服器於 STARTTLS 後進行 TLS 交握時無法達成一致（常見原因：對方僅支援 TLS 1.0/1.1、無共同 Cipher Suite、憑證異常、SNI 不相容，或中間防火牆 ESMTP ALG 干擾）。",
            true, false),
        new("TLS_ALERT_DETAIL", "TLS Alert / 協定不相容",
            new Regex(@"handshake_failure|protocol_version|no\s+shared\s+cipher|unsupported\s+protocol|wrong\s+version\s+number|unrecognized_name|alert\s+number\s+\d+", RegexOptions.IgnoreCase | RegexOptions.Compiled),
            "文字包含明確的 TLS Alert 或協定/加密套件不相容線索",
            "這通常指出兩端 TLS 版本（1.0/1.1 vs 1.2/1.3）或加密套件清單沒有交集，或 SNI 虛擬主機名稱設定錯誤。",
            true, false),
        new("TLS_CERT_ERROR", "SSL/TLS 憑證驗證問題",
            new Regex(@"certificate\s+(expired|invalid|verify|verification|not\s+trusted|mismatch|revoked)|self[- ]signed|unable\s+to\s+get\s+local\s+issuer|hostname\s+mismatch", RegexOptions.IgnoreCase | RegexOptions.Compiled),
            "對方憑證驗證未通過（過期、自簽、缺中繼憑證或主機名稱不符）",
            "若寄件端啟用嚴格憑證驗證，憑證鏈缺漏或過期會直接導致連線中斷。",
            true, false),
        new("RETRY_HINT", "建議稍後重試語意",
            new Regex(@"try\s+again\s+later|temporarily\s+(deferred|unavailable|rejected)|please\s+retry|greylist(?:ed|ing)?", RegexOptions.IgnoreCase | RegexOptions.Compiled),
            "錯誤文字包含暫時性／建議稍後重試的語意",
            "文字本身暗示狀況可能是暫態的（例如伺服端忙碌、暫時性 TLS 故障或灰名單），與 5xx 永久拒絕碼搭配時需特別留意兩者並不一致。",
            false, true),
        new("SPF_DKIM_DMARC", "寄件身分驗證 (SPF/DKIM/DMARC)",
            new Regex(@"\b(SPF|DKIM|DMARC)\b|unauthenticated\s+email|sender\s+authentication", RegexOptions.IgnoreCase | RegexOptions.Compiled),
            "郵件未通過發信人網域驗證（SPF/DKIM/DMARC）",
            "收件端因無法確認發信主機授權而拒絕郵件。",
            false, false),
        new("RBL_REPUTATION", "IP 信譽／黑名單／垃圾信阻擋",
            new Regex(@"block(?:ed|list)|blacklist|RBL|Spamhaus|Barracuda|reputation|PTR|reverse\s+DNS|rDNS|spam", RegexOptions.IgnoreCase | RegexOptions.Compiled),
            "可能命中黑名單 (RBL)、反解 (PTR) 異常或反垃圾信政策",
            "收件端依據寄件 IP 信譽或 PTR 反解紀錄拒絕接收。",
            false, false),
        new("RELAY_DENIED", "轉寄權限被拒 (Relay Denied)",
            new Regex(@"relay\s+(access\s+)?denied|relaying\s+denied|not\s+permitted\s+to\s+relay", RegexOptions.IgnoreCase | RegexOptions.Compiled),
            "伺服器拒絕為此連線轉寄郵件",
            "通常發生於 MX 指向錯誤、未完成 SMTP AUTH 驗證，或伺服器未設定接收該網域。",
            false, false),
        new("AUTH_FAILED", "SMTP 認證失敗",
            new Regex(@"authentication\s+(failed|unsuccessful|required)|invalid\s+credentials|bad\s+credentials|SmtpClientAuthentication", RegexOptions.IgnoreCase | RegexOptions.Compiled),
            "帳號密碼驗證失敗或未啟用 SMTP AUTH",
            "請確認驗證帳密、應用程式密碼或租戶政策。",
            false, false),
        new("MAILBOX_UNAVAILABLE", "收件信箱不存在／已停用",
            new Regex(@"user\s+unknown|does\s+not\s+exist|no\s+such\s+user|recipient\s+not\s+found|mailbox\s+unavailable|disabled", RegexOptions.IgnoreCase | RegexOptions.Compiled),
            "目標收件者帳號不存在或無法收信",
            "請向收件者確認正確的電子郵件地址。",
            false, false),
        new("QUOTA_SIZE", "信箱空間或郵件大小超限",
            new Regex(@"mailbox\s+full|quota\s+exceeded|insufficient\s+storage|message\s+(size|length)\s+exceeds|too\s+large", RegexOptions.IgnoreCase | RegexOptions.Compiled),
            "收件信箱容量已滿或郵件附件超過限制",
            "請縮小附件或通知收件者清理信箱空間。",
            false, false),
        new("CONNECTION_ROUTING", "連線逾時／中斷／路由迴圈",
            new Regex(@"connection\s+(timed\s+out|refused|reset|dropped|lost)|hop\s+count\s+exceeded|mail\s+loop|unable\s+to\s+route", RegexOptions.IgnoreCase | RegexOptions.Compiled),
            "網路層連線異常或路由設定問題",
            "檢查 Port 25 連通性、防火牆與 DNS MX/A 紀錄。",
            false, false)
    ];

    public static SmtpErrorAnalysisResult Analyze(string rawInput, string sourceFormat = "RawText", IReadOnlyList<string>? extractedLines = null)
    {
        var input = rawInput ?? string.Empty;
        var result = new SmtpErrorAnalysisResult
        {
            AnalyzedAtUtc = DateTimeOffset.UtcNow,
            RawInput = input,
            AllExtractedEntries = extractedLines?.ToList() ?? []
        };

        result.Target = ExtractTarget(input, sourceFormat);

        // Layer 1 & Layer 2 extraction (independent parsing)
        var (replyCode, enhancedCode, snippet) = ExtractCodesAndSnippet(input);
        if (!string.IsNullOrEmpty(replyCode))
            result.ReplyCode = SmtpCodeCatalog.InterpretReplyCode(replyCode);
        if (!string.IsNullOrEmpty(enhancedCode))
            result.EnhancedStatus = SmtpCodeCatalog.InterpretEnhancedCode(enhancedCode);

        result.DiagnosticTextSnippet = snippet;

        // Layer 3: Semantic text analysis
        var textToScan = string.IsNullOrWhiteSpace(snippet) ? input : snippet;
        foreach (var rule in SemanticRules)
        {
            var m = rule.Pattern.Match(textToScan);
            if (!m.Success && !ReferenceEquals(textToScan, input))
                m = rule.Pattern.Match(input);

            if (m.Success)
            {
                result.SemanticMatches.Add(new TextSemanticMatch
                {
                    PatternId = rule.PatternId,
                    CategoryZh = rule.CategoryZh,
                    MatchedText = m.Value,
                    SummaryZh = rule.SummaryZh,
                    TechnicalExplanationZh = rule.TechnicalExplanationZh,
                    IsTlsRelated = rule.IsTlsRelated,
                    SuggestsRetry = rule.SuggestsRetry
                });
            }
        }

        // Detect discrepancies / conflicts strictly separating the 3 layers
        DetectDiscrepancies(result);

        // Executive summary
        result.ExecutiveSummaryZh = BuildExecutiveSummary(result);

        // Actionable troubleshooting recommendations
        BuildRecommendations(result);

        return result;
    }

    private static ExtractedTargetInfo ExtractTarget(string input, string sourceFormat)
    {
        var info = new ExtractedTargetInfo { SourceFormat = sourceFormat };

        // IPv4 extraction
        var ipMatches = Regex.Matches(input, @"\b((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})\b");
        foreach (Match m in ipMatches)
        {
            var candidate = m.Groups[1].Value;
            if (IPAddress.TryParse(candidate, out _))
            {
                info.RemoteIp = candidate;
                break;
            }
        }

        // Domain extraction — prioritize Exchange/M365 phrasing "(the server for the domain nicer.com.tw.)"
        var domainMatch = Regex.Match(input, @"for\s+the\s+domain\s+([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\.?", RegexOptions.IgnoreCase);
        if (domainMatch.Success)
        {
            info.TargetDomain = domainMatch.Groups[1].Value.TrimEnd('.');
        }

        // Remote-MTA DNS/hostname
        var mtaMatch = Regex.Match(input, @"Remote-MTA:\s*(?:dns;\s*)?([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|\[?[0-9a-fA-F.:]+\]?)", RegexOptions.IgnoreCase);
        if (mtaMatch.Success)
        {
            var val = mtaMatch.Groups[1].Value.Trim('[', ']', '.');
            if (IPAddress.TryParse(val, out _))
                info.RemoteIp ??= val;
            else
                info.RemoteHost = val;
        }

        // Fallback recipient email domain
        if (string.IsNullOrEmpty(info.TargetDomain))
        {
            var emailMatch = Regex.Match(input, @"[\w.+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})");
            if (emailMatch.Success)
                info.TargetDomain = emailMatch.Groups[1].Value.TrimEnd('.');
        }

        return info;
    }

    private static (string? ReplyCode, string? EnhancedCode, string Snippet) ExtractCodesAndSnippet(string input)
    {
        // Priority 1: Quoted Exchange/M365 style: Remote server returned '554 5.4.0 <TLS Negotiation failed. Try again later.>'
        var quoted = Regex.Match(input, @"returned\s+'([^']+)'", RegexOptions.IgnoreCase);
        var focus = quoted.Success ? quoted.Groups[1].Value : input;

        // Pattern: 3-digit reply code followed by X.Y.Z enhanced status code
        var combined = Regex.Match(focus, @"\b([245]\d{2})\s+([245]\.\d{1,3}\.\d{1,3})\s*(.+)?", RegexOptions.Singleline);
        if (combined.Success)
        {
            var snippet = combined.Groups[3].Value.Trim().Trim('<', '>', '\'', '"', ' ');
            return (combined.Groups[1].Value, combined.Groups[2].Value, snippet);
        }

        // Independent fallback searches across whole text
        string? reply = null;
        string? enhanced = null;

        var replyMatch = Regex.Match(focus, @"(?:^|[\s'""<:;])([45]\d{2})(?=[\s\-'""\>:;]|$)", RegexOptions.Multiline);
        if (replyMatch.Success)
            reply = replyMatch.Groups[1].Value;

        var enhMatch = Regex.Match(focus, @"\b([245]\.\d{1,3}\.\d{1,3})\b");
        if (enhMatch.Success)
            enhanced = enhMatch.Groups[1].Value;

        var angle = Regex.Match(focus, @"<([^<>]{3,})>");
        var fallbackSnippet = angle.Success ? angle.Groups[1].Value.Trim() : focus.Trim();
        if (fallbackSnippet.Length > 360)
            fallbackSnippet = fallbackSnippet[..360] + "…";

        return (reply, enhanced, fallbackSnippet);
    }

    private static void DetectDiscrepancies(SmtpErrorAnalysisResult result)
    {
        var reply = result.ReplyCode;
        var enh = result.EnhancedStatus;
        var isTls = result.SemanticMatches.Any(m => m.IsTlsRelated);
        var suggestsRetry = result.SemanticMatches.Any(m => m.SuggestsRetry);

        // Rule 1: Always explicitly emphasize Reply Code != Enhanced Status Code when both exist
        if (reply is not null && enh is not null)
        {
            result.Discrepancies.Add(new DiscrepancyFinding
            {
                Severity = "Info",
                TitleZh = $"雙層狀態碼須獨立解讀：{reply.Code}（SMTP 回應碼）≠ {enh.Code}（增強狀態碼）",
                ExplanationZh = $"「{reply.Code}」是 RFC 5321 的 3 碼 SMTP 協定回應碼（{reply.TitleZh}）；而「{enh.Code}」是 RFC 3463 的增強狀態碼，拆解為類別 {enh.ClassCode}（{enh.ClassNameZh.Split(' ')[0]}）／主題 {enh.SubjectCode}（{enh.SubjectNameZh.Split(' ')[0]}）／細項 {enh.DetailCode}（{enh.DetailNameZh}）。兩者屬於不同協定層級，不能直接當成同一個錯誤原因解讀。"
            });
        }

        // Rule 2: Reply class vs Enhanced class mismatch (e.g., 4xx vs 5.x.x or 5xx vs 4.x.x)
        if (reply is not null && enh is not null && reply.CategoryDigit != enh.ClassCode)
        {
            result.Discrepancies.Add(new DiscrepancyFinding
            {
                Severity = "High",
                TitleZh = $"層級矛盾：回應碼為 {reply.CategoryDigit}xx，但增強狀態碼卻為 {enh.ClassCode}.x.x",
                ExplanationZh = $"SMTP 回應碼 {reply.Code} 屬於 {reply.CategoryDigit}xx，而增強狀態碼 {enh.Code} 卻標示類別 {enh.ClassCode}。不同郵件系統對重試行為的判斷可能不一致，建議以實際即時連線檢測結果為準。"
            });
        }

        // Rule 3: Permanent 5xx code paired with transient retry wording ("Try again later")
        if (((reply is not null && reply.IsPermanent) || (enh is not null && enh.IsPermanent)) && suggestsRetry)
        {
            var codeLabel = string.Join(" / ", new[] { reply?.Code, enh?.Code }.Where(x => !string.IsNullOrEmpty(x)));
            result.Discrepancies.Add(new DiscrepancyFinding
            {
                Severity = "High",
                TitleZh = $"永久性代碼 ({codeLabel}) 與「建議稍後重試」文字存在語意矛盾",
                ExplanationZh = "代碼首碼為 5（永久性失敗），大部分寄件端伺服器收到 5xx 後不會自動重試而會直接退信；但錯誤文字卻提示「Try again later」（建議稍後重試）。這常見於寄件端將多次重試失敗的 TLS 錯誤轉成 554 退信，或對方郵件閘道器使用了不精確的 5xx 回應。"
            });
        }

        // Rule 4: Generic routing code (x.4.0) carrying a TLS / cryptographic root cause
        if (enh is not null && enh.SubjectCode == "4" && enh.DetailCode == "0" && isTls)
        {
            result.Discrepancies.Add(new DiscrepancyFinding
            {
                Severity = "Medium",
                TitleZh = $"增強狀態碼 {enh.Code} 僅標示「網路／路由分類」，實際根因指向 TLS 加密層",
                ExplanationZh = $"依 RFC 3463，精確描述加密或 TLS 握手失敗的增強狀態碼應為 4.7.5 / 5.7.5（安全性／加密失敗）。目前回傳 {enh.Code} 屬於籠統的網路與路由大類，因此不能單看 5.4.0 就誤判為單純的 DNS 或 IP 路由錯誤，必須依據內文與即時 TLS 探測排查。"
            });
        }
    }

    private static string BuildExecutiveSummary(SmtpErrorAnalysisResult result)
    {
        var targetDesc = !string.IsNullOrEmpty(result.Target.TargetDomain) && !string.IsNullOrEmpty(result.Target.RemoteIp)
            ? $"目標網域 {result.Target.TargetDomain}（{result.Target.RemoteIp}）"
            : !string.IsNullOrEmpty(result.Target.RemoteIp)
                ? $"目標 IP {result.Target.RemoteIp}"
                : !string.IsNullOrEmpty(result.Target.TargetDomain)
                    ? $"目標網域 {result.Target.TargetDomain}"
                    : "此筆 SMTP 錯誤";

        var isTls = result.SemanticMatches.Any(m => m.IsTlsRelated);
        if (isTls)
        {
            return $"{targetDesc} 在 SMTP 傳輸建立 TLS 加密連線時發生協商失敗。代碼 {result.ReplyCode?.Code ?? "(無)"} 與 {result.EnhancedStatus?.Code ?? "(無)"} 僅代表外層拒絕／網路路由分類，建議立即透過本工具「即時 SMTP / TLS 診斷」實測對方的 TLS 1.0～1.3、Alert 代碼與憑證狀態。";
        }

        if (result.SemanticMatches.Count > 0)
        {
            return $"{targetDesc} 發生錯誤，語意分析主要指向：{string.Join("、", result.SemanticMatches.Select(m => m.CategoryZh))}。請分別檢視下方三層獨立拆解結果與建議步驟。";
        }

        return $"{targetDesc} 已完成狀態碼結構拆解，未偵測到特定關鍵字語意，請參考下方 RFC 5321 與 RFC 3463 說明並搭配即時連線測試。";
    }

    private static void BuildRecommendations(SmtpErrorAnalysisResult result)
    {
        var isTls = result.SemanticMatches.Any(m => m.IsTlsRelated);
        var targetIpOrDomain = result.Target.RemoteIp ?? result.Target.TargetDomain ?? "目標郵件主機";

        if (isTls)
        {
            result.Recommendations.Add(new TroubleshootingRecommendation
            {
                Party = "立即實測建議",
                TitleZh = "一鍵執行即時 SMTP / TLS 雙引擎診斷",
                Steps =
                [
                    $"點擊上方「一鍵帶入即時連線診斷」直接探測 {targetIpOrDomain} (Port 25 STARTTLS)。",
                    "檢視「TLS 版本與 SNI 矩陣」：確認對方是否只支援 TLS 1.0 / 1.1、或回傳特定 TLS Alert（如 handshake_failure / protocol_version / unrecognized_name）。",
                    "若對方有回應憑證，檢視「憑證鏈詳情」是否有過期、自簽、中繼憑證缺漏或 SAN 名稱不符。"
                ]
            });

            result.Recommendations.Add(new TroubleshootingRecommendation
            {
                Party = "寄件端排查",
                TitleZh = "確認寄件端本機 TLS 原則與防火牆",
                Steps =
                [
                    "檢查本機 Windows Schannel 原則是否正常啟用 TLS 1.2（可使用診斷分頁「檢視本機 Schannel 政策」唯讀確認）。",
                    "確認公司出口防火牆／UTM 是否啟用 ESMTP ALG / SMTP Fixup（若 Banner 顯示 220 ********，請嘗試關閉或設 Bypass）。",
                    "若對方是無法短期升級的舊型主機，請與資安單位評估是否允許例外處理（非建議常態開啟 TLS 1.0/1.1）。"
                ]
            });

            result.Recommendations.Add(new TroubleshootingRecommendation
            {
                Party = "收件端郵件管理員排查",
                TitleZh = "請對方 IT 協助確認郵件主機 TLS 設定",
                Steps =
                [
                    "確認收件郵件伺服器已啟用 TLS 1.2（建議同步開啟 TLS 1.3），並支援現代 ECDHE + AES-GCM 加密套件。",
                    "確認 SSL/TLS 憑證尚未過期、包含完整中繼憑證鏈（Intermediate CA），且主機名稱與 MX 紀錄相符。",
                    "檢查郵件閘道器／負載平衡器的 SNI 設定與 TLS 握手錯誤日誌，確認是否有暫時性憑證載入或資源異常。"
                ]
            });
            return;
        }

        if (result.SemanticMatches.Any(m => m.PatternId is "SPF_DKIM_DMARC" or "RBL_REPUTATION"))
        {
            result.Recommendations.Add(new TroubleshootingRecommendation
            {
                Party = "寄件端排查",
                TitleZh = "檢查發信網域驗證與 IP 信譽",
                Steps =
                [
                    "確認寄件網域 DNS 的 SPF、DKIM、DMARC 紀錄皆已正確設定且對齊。",
                    "確認對外寄信公網 IP 具備正確的 PTR 反解紀錄，且並未出現在 Spamhaus 等主要 RBL 黑名單。"
                ]
            });
        }

        if (result.SemanticMatches.Any(m => m.PatternId is "MAILBOX_UNAVAILABLE" or "QUOTA_SIZE"))
        {
            result.Recommendations.Add(new TroubleshootingRecommendation
            {
                Party = "收件端郵件管理員排查",
                TitleZh = "核對收件者帳號與空間配額",
                Steps =
                [
                    "透過其他管道向收件者確認電子郵件地址拼字正確。",
                    "若為空間或大小超限，請縮小附件或通知對方清理信箱。"
                ]
            });
        }

        if (result.Recommendations.Count == 0)
        {
            result.Recommendations.Add(new TroubleshootingRecommendation
            {
                Party = "立即實測建議",
                TitleZh = "執行即時 SMTP 連線驗證",
                Steps =
                [
                    $"透過本工具對 {targetIpOrDomain} 進行連線測試，確認 TCP Port、Banner 與 EHLO 回應狀態。",
                    "若問題持續發生，將匯出的 HTML 報告或中英對照 IT 回報範本提供給收件端管理員查閱日誌。"
                ]
            });
        }
    }
}
