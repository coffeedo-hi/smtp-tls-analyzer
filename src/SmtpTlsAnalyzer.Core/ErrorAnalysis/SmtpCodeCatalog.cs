using SmtpTlsAnalyzer.Core.Models;

namespace SmtpTlsAnalyzer.Core.ErrorAnalysis;

/// <summary>
/// Offline knowledge base separating RFC 5321 3-digit SMTP Reply Codes
/// from RFC 3463 / 5248 Enhanced Status Codes (X.Y.Z).
/// </summary>
public static class SmtpCodeCatalog
{
    public static readonly IReadOnlyDictionary<string, string> EnhancedClasses = new Dictionary<string, string>
    {
        ["2"] = "成功 (Success)",
        ["4"] = "暫時性失敗 (Persistent Transient Failure) — 可稍後重試",
        ["5"] = "永久性失敗 (Permanent Failure) — 預設不會自動重試"
    };

    public static readonly IReadOnlyDictionary<string, string> EnhancedSubjects = new Dictionary<string, string>
    {
        ["0"] = "其他或未定義狀態 (Other or Undefined Status)",
        ["1"] = "位址狀態 (Addressing Status)",
        ["2"] = "信箱狀態 (Mailbox Status)",
        ["3"] = "郵件系統狀態 (Mail System Status)",
        ["4"] = "網路與路由狀態 (Network and Routing Status)",
        ["5"] = "郵件傳輸協定狀態 (Mail Delivery Protocol Status)",
        ["6"] = "郵件內容或媒體狀態 (Message Content or Media Status)",
        ["7"] = "安全性或原則狀態 (Security or Policy Status)"
    };

    public static readonly IReadOnlyList<SmtpCodeCatalogEntry> ReplyCodes =
    [
        new() { Kind = "ReplyCode", Code = "211", TitleZh = "系統狀態或說明回應", TitleEn = "System status", CategoryZh = "2xx 正向完成", DescriptionZh = "伺服器回傳系統狀態或說明資訊。", TypicalCausesZh = "一般查詢指令回應。", RecommendedActionZh = "屬正常回應，無需處理。" },
        new() { Kind = "ReplyCode", Code = "214", TitleZh = "說明訊息", TitleEn = "Help message", CategoryZh = "2xx 正向完成", DescriptionZh = "回覆 HELP 指令的說明內容。", TypicalCausesZh = "手動測試查詢。", RecommendedActionZh = "屬正常回應。" },
        new() { Kind = "ReplyCode", Code = "220", TitleZh = "服務就緒 / 可以開始 TLS", TitleEn = "Service ready / Ready to start TLS", CategoryZh = "2xx 正向完成", DescriptionZh = "SMTP 連線歡迎訊息 (Banner)，或回應 STARTTLS 代表伺服器準備好進行 TLS 握手。", TypicalCausesZh = "正常連線建立或允許 TLS 升級。", RecommendedActionZh = "若 Banner 出現連續星號 (220 ******)，請懷疑防火牆 ESMTP ALG 遮罩。" },
        new() { Kind = "ReplyCode", Code = "221", TitleZh = "關閉傳輸通道", TitleEn = "Service closing transmission channel", CategoryZh = "2xx 正向完成", DescriptionZh = "收到 QUIT 後正常關閉連線。", TypicalCausesZh = "工作階段結束。", RecommendedActionZh = "屬正常回應。" },
        new() { Kind = "ReplyCode", Code = "250", TitleZh = "要求的郵件操作已完成", TitleEn = "Requested mail action okay, completed", CategoryZh = "2xx 正向完成", DescriptionZh = "EHLO/HELO/MAIL/RCPT/DATA 等指令成功執行。", TypicalCausesZh = "正常處理。", RecommendedActionZh = "檢查 EHLO 回應中是否包含 STARTTLS。" },
        new() { Kind = "ReplyCode", Code = "251", TitleZh = "非本機使用者，將轉寄", TitleEn = "User not local; will forward", CategoryZh = "2xx 正向完成", DescriptionZh = "伺服器將協助轉寄給目標地址。", TypicalCausesZh = "郵件閘道轉送。", RecommendedActionZh = "屬正常回應。" },
        new() { Kind = "ReplyCode", Code = "252", TitleZh = "無法驗證使用者但會嘗試投遞", TitleEn = "Cannot VRFY user", CategoryZh = "2xx 正向完成", DescriptionZh = "基於安全政策不直接回應帳號是否存在。", TypicalCausesZh = "VRFY 防探測保護。", RecommendedActionZh = "屬正常安全設定。" },
        new() { Kind = "ReplyCode", Code = "354", TitleZh = "開始輸入郵件內容", TitleEn = "Start mail input", CategoryZh = "3xx 中間回應", DescriptionZh = "伺服器已準備好接收 DATA 內容。", TypicalCausesZh = "正常寄信流程。", RecommendedActionZh = "屬正常回應。" },
        new() { Kind = "ReplyCode", Code = "421", TitleZh = "服務暫時無法使用，即將關閉連線", TitleEn = "Service not available, closing transmission channel", CategoryZh = "4xx 暫時性失敗", DescriptionZh = "伺服器暫時無法提供服務（例如過載、維護、連線數上限或暫時性 TLS/網路問題）。", TypicalCausesZh = "連線過量、限流、伺服端重啟或暫時性閘道異常。", RecommendedActionZh = "通常寄件伺服器會自動重試；若持續發生請檢查對方頻率限制與服務狀態。" },
        new() { Kind = "ReplyCode", Code = "450", TitleZh = "信箱暫時無法使用", TitleEn = "Mailbox unavailable (transient)", CategoryZh = "4xx 暫時性失敗", DescriptionZh = "目標信箱暫時忙碌、鎖定或套用 Greylisting 防護。", TypicalCausesZh = "Greylisting 灰名單、信箱鎖定、政策暫拒。", RecommendedActionZh = "等待郵件佇列自動重試。" },
        new() { Kind = "ReplyCode", Code = "451", TitleZh = "本機處理錯誤，要求中止", TitleEn = "Local error in processing", CategoryZh = "4xx 暫時性失敗", DescriptionZh = "對方伺服器處理時發生暫時性內部錯誤。", TypicalCausesZh = "防毒/反垃圾掃描逾時、Greylisting、DNS 查詢逾時。", RecommendedActionZh = "稍後自動重試；若長期發生請聯繫收件端網管查閱日誌。" },
        new() { Kind = "ReplyCode", Code = "452", TitleZh = "系統儲存空間不足", TitleEn = "Insufficient system storage", CategoryZh = "4xx 暫時性失敗", DescriptionZh = "收件伺服器磁碟或暫存空間暫時不足，或超過單次收件人數限制。", TypicalCausesZh = "磁碟已滿、佇列壅塞。", RecommendedActionZh = "通知收件端檢查硬碟空間或減少單封收件人數。" },
        new() { Kind = "ReplyCode", Code = "454", TitleZh = "暫時性驗證失敗 / TLS 無法啟動", TitleEn = "Temporary authentication failure / TLS not available", CategoryZh = "4xx 暫時性失敗", DescriptionZh = "在 RFC 3207 (STARTTLS) 中，454 代表「TLS 因暫時性原因目前無法使用」。", TypicalCausesZh = "伺服器 TLS 憑證載入失敗、私鑰權限問題、加密模組異常。", RecommendedActionZh = "使用本工具即時診斷 TLS 握手，並通知收件端檢查 TLS 憑證與服務設定。" },
        new() { Kind = "ReplyCode", Code = "455", TitleZh = "伺服器暫時無法接受參數", TitleEn = "Server unable to accommodate parameters", CategoryZh = "4xx 暫時性失敗", DescriptionZh = "暫時無法處理指令中的附加參數。", TypicalCausesZh = "資源限制或設定暫態異常。", RecommendedActionZh = "稍後重試。" },
        new() { Kind = "ReplyCode", Code = "500", TitleZh = "語法錯誤，無法辨識指令", TitleEn = "Syntax error, command unrecognized", CategoryZh = "5xx 永久性失敗", DescriptionZh = "指令格式無效或防火牆 ESMTP ALG 破壞了指令內容。", TypicalCausesZh = "指令遭竄改、不支援該擴充指令（如防火牆攔截 STARTTLS）。", RecommendedActionZh = "檢查是否有 Cisco ASA 等防火牆把指令遮蔽成 XXXX。" },
        new() { Kind = "ReplyCode", Code = "501", TitleZh = "參數語法錯誤", TitleEn = "Syntax error in parameters or arguments", CategoryZh = "5xx 永久性失敗", DescriptionZh = "指令參數格式不合法。", TypicalCausesZh = "不合法的信箱位址格式或主機名稱。", RecommendedActionZh = "檢查 EHLO 主機名稱與寄收件者位址格式。" },
        new() { Kind = "ReplyCode", Code = "502", TitleZh = "未實作此指令", TitleEn = "Command not implemented", CategoryZh = "5xx 永久性失敗", DescriptionZh = "對方 SMTP 伺服器不支援此指令。", TypicalCausesZh = "老舊郵件主機未實作 STARTTLS 或特定 ESMTP 指令。", RecommendedActionZh = "確認伺服器軟體版本是否支援 STARTTLS。" },
        new() { Kind = "ReplyCode", Code = "503", TitleZh = "指令順序錯誤", TitleEn = "Bad sequence of commands", CategoryZh = "5xx 永久性失敗", DescriptionZh = "SMTP 狀態機順序不合法（例如未 EHLO 就送指令或重複 STARTTLS）。", TypicalCausesZh = "客戶端或代理設備交握順序錯誤。", RecommendedActionZh = "檢視原始 SMTP 交握紀錄確認指令先後順序。" },
        new() { Kind = "ReplyCode", Code = "504", TitleZh = "未實作此參數", TitleEn = "Command parameter not implemented", CategoryZh = "5xx 永久性失敗", DescriptionZh = "不支援指令的特定參數或認證機制。", TypicalCausesZh = "不支援的 AUTH 類型。", RecommendedActionZh = "確認雙方協商參數是否相容。" },
        new() { Kind = "ReplyCode", Code = "521", TitleZh = "主機不接受郵件（RFC 7504）", TitleEn = "Host does not accept mail", CategoryZh = "5xx 永久性失敗", DescriptionZh = "網域明確宣告不接收任何郵件 (Null MX)。", TypicalCausesZh = "網域無郵件服務。", RecommendedActionZh = "確認收件網域是否正確。" },
        new() { Kind = "ReplyCode", Code = "530", TitleZh = "必須先驗證身分或啟動 TLS", TitleEn = "Authentication or STARTTLS required", CategoryZh = "5xx 永久性失敗", DescriptionZh = "伺服器要求必須先通過 AUTH 驗證或建立 STARTTLS 加密後才允許操作。", TypicalCausesZh = "未啟用 SMTP 驗證或未加密連線。", RecommendedActionZh = "確認已啟用 STARTTLS 與正確認證。" },
        new() { Kind = "ReplyCode", Code = "534", TitleZh = "驗證機制太弱", TitleEn = "Authentication mechanism too weak", CategoryZh = "5xx 永久性失敗", DescriptionZh = "不允許使用過弱的認證方式。", TypicalCausesZh = "伺服器政策禁用明文登入。", RecommendedActionZh = "改用 TLS 加密後的現代認證機制。" },
        new() { Kind = "ReplyCode", Code = "535", TitleZh = "SMTP 帳號或密碼驗證失敗", TitleEn = "Authentication credentials invalid", CategoryZh = "5xx 永久性失敗", DescriptionZh = "提供的帳號、密碼或應用程式密碼錯誤。", TypicalCausesZh = "密碼變更、未啟用 SMTP AUTH、需用應用程式密碼。", RecommendedActionZh = "確認帳密與寄件伺服器驗證設定。" },
        new() { Kind = "ReplyCode", Code = "538", TitleZh = "所選驗證機制需要加密連線", TitleEn = "Encryption required for requested authentication mechanism", CategoryZh = "5xx 永久性失敗", DescriptionZh = "必須先完成 STARTTLS 才能執行該認證機制。", TypicalCausesZh = "未啟用 TLS。", RecommendedActionZh = "先啟用 TLS 加密。" },
        new() { Kind = "ReplyCode", Code = "550", TitleZh = "信箱無法使用或被政策拒絕", TitleEn = "Requested action not taken: mailbox unavailable / policy rejected", CategoryZh = "5xx 永久性失敗", DescriptionZh = "常見於查無收件人、SPF/DKIM/DMARC 驗證失敗、IP 命中黑名單 (RBL) 或政策阻擋。", TypicalCausesZh = "收件人不存在、Relay 被拒、信譽/SPF/DMARC 失敗。", RecommendedActionZh = "結合增強狀態碼與內文文字確認是帳號問題還是安全性政策問題。" },
        new() { Kind = "ReplyCode", Code = "551", TitleZh = "非本機使用者", TitleEn = "User not local", CategoryZh = "5xx 永久性失敗", DescriptionZh = "收件人不屬於此郵件伺服器。", TypicalCausesZh = "MX 指向錯誤或信箱遷移中。", RecommendedActionZh = "確認收件網域 MX 紀錄。" },
        new() { Kind = "ReplyCode", Code = "552", TitleZh = "超出儲存空間配額", TitleEn = "Exceeded storage allocation", CategoryZh = "5xx 永久性失敗", DescriptionZh = "收件信箱已滿或單封郵件大小超過上限。", TypicalCausesZh = "附件過大、信箱爆滿。", RecommendedActionZh = "縮小附件或通知收件者清理信箱。" },
        new() { Kind = "ReplyCode", Code = "553", TitleZh = "信箱名稱不合法", TitleEn = "Mailbox name not allowed", CategoryZh = "5xx 永久性失敗", DescriptionZh = "不允許使用該電子郵件位址格式。", TypicalCausesZh = "拼字或格式錯誤。", RecommendedActionZh = "檢查寄/收件者信箱地址。" },
        new() { Kind = "ReplyCode", Code = "554", TitleZh = "交易失敗（通用永久拒絕碼）", TitleEn = "Transaction failed", CategoryZh = "5xx 永久性失敗", DescriptionZh = "RFC 5321 的通用「交易失敗／拒絕」回應碼。它本身並未限定唯一原因，實務上常被不同系統拿來回報垃圾信阻擋、政策拒絕，或是 TLS 協商失敗；必須獨立搭配增強狀態碼與錯誤內文解讀。", TypicalCausesZh = "TLS 協商失敗、黑名單 (RBL)、反垃圾信政策、或伺服端內部拒絕。", RecommendedActionZh = "切勿將 554 直接等同於增強狀態碼（如 5.4.0）！請分別對照三層訊息並執行即時 TLS 連線測試。" },
        new() { Kind = "ReplyCode", Code = "555", TitleZh = "MAIL FROM / RCPT TO 參數無法辨識或未實作", TitleEn = "MAIL FROM/RCPT TO parameters not recognized", CategoryZh = "5xx 永久性失敗", DescriptionZh = "SMTP 擴充參數不被接受。", TypicalCausesZh = "不支援 SMTPUTF8 或 SIZE 參數。", RecommendedActionZh = "確認寄件系統發送參數相容性。" },
        new() { Kind = "ReplyCode", Code = "556", TitleZh = "網域不接受郵件（Null MX）", TitleEn = "Domain does not accept mail", CategoryZh = "5xx 永久性失敗", DescriptionZh = "目標網域已透過 RFC 7505 Null MX 宣告不收信。", TypicalCausesZh = "錯誤的收件網域。", RecommendedActionZh = "確認收件者網域名稱。" }
    ];

    public static readonly IReadOnlyList<SmtpCodeCatalogEntry> EnhancedCodes =
    [
        new() { Kind = "EnhancedCode", Code = "X.0.0", TitleZh = "其他未定義狀態", TitleEn = "Other undefined status", CategoryZh = "x.0 其他", DescriptionZh = "未提供更精確分類的通用增強狀態碼。", TypicalCausesZh = "各類系統自訂訊息。", RecommendedActionZh = "主要依據診斷文字判斷。" },
        new() { Kind = "EnhancedCode", Code = "5.1.0", TitleZh = "其他位址狀態錯誤", TitleEn = "Other address status", CategoryZh = "x.1 位址", DescriptionZh = "與寄件或收件位址相關的永久失敗。", TypicalCausesZh = "地址錯誤或無法轉寄。", RecommendedActionZh = "檢查收件者信箱是否正確。" },
        new() { Kind = "EnhancedCode", Code = "5.1.1", TitleZh = "收件人信箱不存在", TitleEn = "Bad destination mailbox address", CategoryZh = "x.1 位址", DescriptionZh = "目標網域存在，但找不到指定的收件者帳號。", TypicalCausesZh = "拼錯帳號、員工離職已刪除。", RecommendedActionZh = "向對方確認正確電子郵件地址。" },
        new() { Kind = "EnhancedCode", Code = "5.1.2", TitleZh = "目標網域系統錯誤或不存在", TitleEn = "Bad destination system address", CategoryZh = "x.1 位址", DescriptionZh = "DNS 查無目標網域或無法定位接收主機。", TypicalCausesZh = "網域拼錯、DNS MX/A 異常。", RecommendedActionZh = "檢查網域拼字與 MX 紀錄。" },
        new() { Kind = "EnhancedCode", Code = "5.1.3", TitleZh = "收件位址語法錯誤", TitleEn = "Bad destination mailbox address syntax", CategoryZh = "x.1 位址", DescriptionZh = "收件者格式不符合標準。", TypicalCausesZh = "多餘空白、全形符號。", RecommendedActionZh = "修正位址格式。" },
        new() { Kind = "EnhancedCode", Code = "5.1.10", TitleZh = "收件人不存在（Exchange/M365 常見）", TitleEn = "Recipient not found", CategoryZh = "x.1 位址", DescriptionZh = "Microsoft 365 / Exchange 確認查無此收件者。", TypicalCausesZh = "帳號未建立或未指派信箱授權。", RecommendedActionZh = "聯繫收件端確認帳號與別名。" },
        new() { Kind = "EnhancedCode", Code = "4.2.2", TitleZh = "信箱已滿（暫時）", TitleEn = "Mailbox full (transient)", CategoryZh = "x.2 信箱", DescriptionZh = "收件者信箱暫時超過配額。", TypicalCausesZh = "收件者未清理郵件。", RecommendedActionZh = "以其他管道提醒收件者清理空間。" },
        new() { Kind = "EnhancedCode", Code = "5.2.2", TitleZh = "信箱已滿（永久）", TitleEn = "Mailbox full (permanent)", CategoryZh = "x.2 信箱", DescriptionZh = "收件者配額已滿，直接退信。", TypicalCausesZh = "信箱空間爆滿。", RecommendedActionZh = "請收件者刪除舊郵件或擴充容量。" },
        new() { Kind = "EnhancedCode", Code = "5.2.3", TitleZh = "郵件長度超過系統上限", TitleEn = "Message length exceeds administrative limit", CategoryZh = "x.2 信箱", DescriptionZh = "郵件含附件大小超過限制。", TypicalCausesZh = "大型附件。", RecommendedActionZh = "改用雲端連結寄送檔案。" },
        new() { Kind = "EnhancedCode", Code = "4.3.1", TitleZh = "系統資源暫時不足", TitleEn = "Mail system full", CategoryZh = "x.3 郵件系統", DescriptionZh = "郵件伺服器磁碟或記憶體不足。", TypicalCausesZh = "伺服器負載過高或硬碟滿。", RecommendedActionZh = "通知對方網管檢查資源狀態。" },
        new() { Kind = "EnhancedCode", Code = "4.3.2", TitleZh = "系統暫時不接受網路訊息", TitleEn = "System not accepting network messages", CategoryZh = "x.3 郵件系統", DescriptionZh = "系統維護中或服務重啟。", TypicalCausesZh = "排程維護或服務暫停。", RecommendedActionZh = "稍後自動重試。" },
        new() { Kind = "EnhancedCode", Code = "5.4.0", TitleZh = "其他或未定義的網路／路由失敗", TitleEn = "Other or undefined network or routing status", CategoryZh = "x.4 網路與路由", DescriptionZh = "RFC 3463 中 `5` = 永久性失敗、`4` = 網路與路由狀態、`0` = 未定義細項。實務上不少系統（如部分閘道器、Exchange 或代管主機）在 TLS 交握失敗時會將錯誤歸類為 5.4.0，而非更精確的 4.7.5 / 5.7.5。", TypicalCausesZh = "TLS 協商失敗、網路路由異常、連線中斷、對方閘道器 TLS 設定異常。", RecommendedActionZh = "因 5.4.0 僅為「網路與路由」大類，必須另外檢視錯誤內文（例如 TLS Negotiation failed）並實測 TLS 1.0～1.3 與憑證。" },
        new() { Kind = "EnhancedCode", Code = "4.4.0", TitleZh = "暫時性網路／路由狀態錯誤", TitleEn = "Other or undefined network or routing status (transient)", CategoryZh = "x.4 網路與路由", DescriptionZh = "暫時性的網路或路由錯誤，系統將自動重試。", TypicalCausesZh = "暫時斷線、TLS 握手逾時。", RecommendedActionZh = "持續觀察並進行即時連線測試。" },
        new() { Kind = "EnhancedCode", Code = "4.4.1", TitleZh = "無回應（連線逾時）", TitleEn = "No answer from host", CategoryZh = "x.4 網路與路由", DescriptionZh = "無法建立 TCP 連線或等待回應逾時。", TypicalCausesZh = "防火牆阻擋、對方伺服器離線。", RecommendedActionZh = "檢查 Port 25 連通性與 DNS MX。" },
        new() { Kind = "EnhancedCode", Code = "4.4.2", TitleZh = "網路連線異常中斷", TitleEn = "Bad connection", CategoryZh = "x.4 網路與路由", DescriptionZh = "SMTP 傳輸或 TLS 握手途中連線遭重置或中斷。", TypicalCausesZh = "防火牆 ESMTP ALG、MTU 問題、對方重置連線。", RecommendedActionZh = "檢查中間防火牆紀錄並以本工具測試 TLS 版本與 SNI。" },
        new() { Kind = "EnhancedCode", Code = "5.4.1", TitleZh = "收件人拒絕存取（Directory-Based Edge Blocking）", TitleEn = "Recipient address rejected: Access denied", CategoryZh = "x.4 網路與路由", DescriptionZh = "Microsoft 365 常見的目錄驗證拒絕。", TypicalCausesZh = "收件人不存在或尚未同步至目錄。", RecommendedActionZh = "請收件端確認帳號設定。" },
        new() { Kind = "EnhancedCode", Code = "4.4.7", TitleZh = "郵件在佇列中逾時", TitleEn = "Delivery time expired (transient)", CategoryZh = "x.4 網路與路由", DescriptionZh = "長時間重試仍無法送達（常與 4.4.1/TLS 失敗併發）。", TypicalCausesZh = "對方持續無法建立連線或 TLS 握手一直失敗。", RecommendedActionZh = "往前追查最初的連線或 TLS 錯誤原因。" },
        new() { Kind = "EnhancedCode", Code = "5.4.4", TitleZh = "無法路由至此主機", TitleEn = "Unable to route", CategoryZh = "x.4 網路與路由", DescriptionZh = "DNS 無法解析目標 MX 或指向無效 IP。", TypicalCausesZh = "MX 設定錯誤或內網 IP 外洩。", RecommendedActionZh = "檢查公網 DNS MX 與 A 紀錄。" },
        new() { Kind = "EnhancedCode", Code = "5.4.6", TitleZh = "偵測到郵件迴圈", TitleEn = "Routing loop detected", CategoryZh = "x.4 網路與路由", DescriptionZh = "郵件經過過多伺服器跳點 (Hop count exceeded)。", TypicalCausesZh = "轉寄設定互相指向。", RecommendedActionZh = "檢視 Received 標頭找出迴圈主機。" },
        new() { Kind = "EnhancedCode", Code = "5.4.14", TitleZh = "郵件迴圈（Exchange/M365 Hop count exceeded）", TitleEn = "Hop count exceeded - possible mail loop", CategoryZh = "x.4 網路與路由", DescriptionZh = "Microsoft 365 偵測到郵件轉送超過跳點上限。", TypicalCausesZh = "連接器或 MX 錯誤循環。", RecommendedActionZh = "檢查 MX 與郵件流轉連接器。" },
        new() { Kind = "EnhancedCode", Code = "5.5.0", TitleZh = "其他或未定義的 SMTP 協定狀態錯誤", TitleEn = "Other or undefined protocol status", CategoryZh = "x.5 協定", DescriptionZh = "SMTP 對話協定層級錯誤。", TypicalCausesZh = "不合規範的 SMTP 指令或中間設備干擾。", RecommendedActionZh = "檢視原始 SMTP 交握紀錄。" },
        new() { Kind = "EnhancedCode", Code = "5.7.0", TitleZh = "其他或未定義的安全性狀態錯誤", TitleEn = "Other or undefined security status", CategoryZh = "x.7 安全與原則", DescriptionZh = "未細分的安全性或加密政策拒絕。", TypicalCausesZh = "TLS、認證或防濫發原則擋信。", RecommendedActionZh = "檢視詳細錯誤內文。" },
        new() { Kind = "EnhancedCode", Code = "4.7.1", TitleZh = "暫時性政策／Greylisting 拒絕", TitleEn = "Policy / Greylisting deferral", CategoryZh = "x.7 安全與原則", DescriptionZh = "對方啟用灰名單或暫時性速率限制。", TypicalCausesZh = "初次寄信或流量突增。", RecommendedActionZh = "等待自動重試即可通過。" },
        new() { Kind = "EnhancedCode", Code = "5.7.1", TitleZh = "投遞未經授權或遭安全政策拒絕", TitleEn = "Delivery not authorized, message refused", CategoryZh = "x.7 安全與原則", DescriptionZh = "非常常見於 RBL 黑名單、SPF/DMARC 驗證失敗、Relay 被拒或存取限制。", TypicalCausesZh = "IP 信譽不佳、缺少 PTR 反解、SPF/DKIM/DMARC 未過。", RecommendedActionZh = "檢查寄件 IP 的 RBL、PTR、SPF、DKIM 與 DMARC 設定。" },
        new() { Kind = "EnhancedCode", Code = "4.7.5", TitleZh = "暫時性加密／憑證驗證失敗", TitleEn = "Cryptographic failure (transient)", CategoryZh = "x.7 安全與原則", DescriptionZh = "RFC 3463 中專門標記加密演算法、憑證鏈或 TLS 協商失敗的暫時性增強碼。", TypicalCausesZh = "對方憑證過期、自簽、缺乏共同 Cipher Suite 或 TLS 1.0/1.1 不相容。", RecommendedActionZh = "立即執行即時 TLS 與憑證鏈診斷。" },
        new() { Kind = "EnhancedCode", Code = "5.7.5", TitleZh = "永久性加密／TLS 驗證失敗", TitleEn = "Cryptographic failure (permanent)", CategoryZh = "x.7 安全與原則", DescriptionZh = "RFC 3463 定義的加密層失敗，嚴格要求 TLS/DANE/MTA-STS 卻無法通過驗證。", TypicalCausesZh = "TLS 版本不合、憑證過期／不符、DANE TLSA 不符。", RecommendedActionZh = "比對雙方 TLS 支援版本與 X.509 憑證內容。" },
        new() { Kind = "EnhancedCode", Code = "5.7.8", TitleZh = "認證憑證無效", TitleEn = "Authentication credentials invalid", CategoryZh = "x.7 安全與原則", DescriptionZh = "SMTP AUTH 帳密驗證失敗。", TypicalCausesZh = "密碼錯誤或帳號停用。", RecommendedActionZh = "更新寄件帳密設定。" },
        new() { Kind = "EnhancedCode", Code = "5.7.139", TitleZh = "SMTP AUTH 已被停用（M365）", TitleEn = "SmtpClientAuthentication is disabled", CategoryZh = "x.7 安全與原則", DescriptionZh = "Microsoft 365 租戶或信箱已停用基本 SMTP 驗證。", TypicalCausesZh = "安全預設值關閉 SMTP AUTH。", RecommendedActionZh = "改用 OAuth2 或於 M365 管理中心視需要調整。" },
        new() { Kind = "EnhancedCode", Code = "5.7.26", TitleZh = "未通過 SPF/DKIM/DMARC 驗證（Gmail 等常見）", TitleEn = "Unauthenticated email rejected", CategoryZh = "x.7 安全與原則", DescriptionZh = "寄件網域未通過發信人身分驗證。", TypicalCausesZh = "缺少 SPF 或 DKIM 紀錄。", RecommendedActionZh = "補齊 SPF、DKIM 與 DMARC DNS 紀錄。" }
    ];

    public static IReadOnlyDictionary<string, string> DetailDescriptions { get; } = new Dictionary<string, string>
    {
        ["0.0"] = "其他或未定義狀態",
        ["1.0"] = "其他位址狀態",
        ["1.1"] = "無此收件信箱位址",
        ["1.2"] = "目標主機/網域系統位址錯誤",
        ["1.3"] = "目標位址語法錯誤",
        ["1.4"] = "目標位址模糊不清",
        ["1.5"] = "目標位址有效",
        ["1.6"] = "信箱已搬移且不再轉寄",
        ["1.7"] = "寄件者位址語法錯誤",
        ["1.8"] = "寄件者網域不存在",
        ["2.0"] = "其他或未定義信箱狀態",
        ["2.1"] = "信箱已停用",
        ["2.2"] = "信箱空間已滿",
        ["2.3"] = "郵件長度超過系統上限",
        ["2.4"] = "群組展開失敗",
        ["3.0"] = "其他或未定義郵件系統狀態",
        ["3.1"] = "郵件系統儲存空間已滿",
        ["3.2"] = "系統暫時不接受網路訊息",
        ["3.3"] = "系統不支援此郵件功能",
        ["3.4"] = "郵件過大超出系統上限",
        ["3.5"] = "系統設定錯誤",
        ["4.0"] = "其他或未定義的網路／路由狀態",
        ["4.1"] = "主機無回應（逾時或無法連線）",
        ["4.2"] = "網路連線不良或中斷",
        ["4.3"] = "目錄伺服器失敗",
        ["4.4"] = "無法路由至目標",
        ["4.5"] = "郵件系統壅塞",
        ["4.6"] = "偵測到路由迴圈",
        ["4.7"] = "投遞重試時間已到期",
        ["5.0"] = "其他或未定義協定狀態",
        ["5.1"] = "無效的協定指令",
        ["5.2"] = "指令語法錯誤",
        ["5.3"] = "收件者數量超過上限",
        ["5.4"] = "無效的指令參數",
        ["5.5"] = "協定版本錯誤",
        ["6.0"] = "其他或未定義內容/媒體狀態",
        ["6.1"] = "不支援的媒體類型",
        ["6.2"] = "內容轉換被禁止",
        ["6.3"] = "內容轉換不支援",
        ["6.4"] = "內容轉換可能失真",
        ["6.5"] = "內容轉換失敗",
        ["7.0"] = "其他或未定義安全性狀態",
        ["7.1"] = "投遞未經授權，訊息被拒",
        ["7.2"] = "不允許使用群組清單",
        ["7.3"] = "安全性轉換不可能",
        ["7.4"] = "不支援的安全功能",
        ["7.5"] = "加密驗證／TLS 失敗 (Cryptographic failure)",
        ["7.6"] = "不支援的加密演算法",
        ["7.7"] = "訊息完整性驗證失敗",
        ["7.8"] = "驗證憑證無效"
    };

    public static ReplyCodeInterpretation InterpretReplyCode(string code)
    {
        var digit = code.Length > 0 ? code[0].ToString() : "?";
        var categoryName = digit switch
        {
            "2" => "2xx 正向完成 (Positive Completion)",
            "3" => "3xx 中間回應 (Positive Intermediate)",
            "4" => "4xx 暫時性失敗 (Transient Negative Completion)",
            "5" => "5xx 永久性失敗 (Permanent Negative Completion)",
            _ => $"{digit}xx 未知類別"
        };

        var known = ReplyCodes.FirstOrDefault(r => r.Code == code);
        if (known is not null)
        {
            return new ReplyCodeInterpretation
            {
                Code = code,
                CategoryDigit = digit,
                CategoryNameZh = categoryName,
                TitleZh = known.TitleZh,
                TitleEn = known.TitleEn,
                DescriptionZh = known.DescriptionZh,
                IsPermanent = digit == "5",
                IsTransient = digit == "4",
                KnownInRfc5321 = true
            };
        }

        return new ReplyCodeInterpretation
        {
            Code = code,
            CategoryDigit = digit,
            CategoryNameZh = categoryName,
            TitleZh = digit == "5" ? "未列舉之永久性拒絕回應" : digit == "4" ? "未列舉之暫時性錯誤回應" : "自訂 SMTP 回應碼",
            TitleEn = $"SMTP {code}",
            DescriptionZh = "此 3 碼回應碼不在 RFC 5321 常見預設條目中，請搭配增強狀態碼與內文判斷。",
            IsPermanent = digit == "5",
            IsTransient = digit == "4",
            KnownInRfc5321 = false
        };
    }

    public static EnhancedStatusInterpretation InterpretEnhancedCode(string code)
    {
        var parts = code.Split('.');
        if (parts.Length != 3)
        {
            return new EnhancedStatusInterpretation
            {
                Code = code,
                CombinedTitleZh = "格式不標準之增強狀態碼",
                CombinedDescriptionZh = $"預期格式為 X.Y.Z，實際收到：{code}"
            };
        }

        var cls = parts[0];
        var subj = parts[1];
        var det = parts[2];

        var clsName = EnhancedClasses.TryGetValue(cls, out var cVal) ? cVal : $"類別 {cls}（未定義）";
        var subjName = EnhancedSubjects.TryGetValue(subj, out var sVal) ? sVal : $"主題 {subj}（未定義）";
        var key = $"{subj}.{det}";
        var detName = DetailDescriptions.TryGetValue(key, out var dVal) ? dVal : $"細項 {det}（系統自訂或延伸定義）";

        var exact = EnhancedCodes.FirstOrDefault(e => e.Code == code);
        return new EnhancedStatusInterpretation
        {
            Code = code,
            ClassCode = cls,
            ClassNameZh = clsName,
            SubjectCode = subj,
            SubjectNameZh = subjName,
            DetailCode = det,
            DetailNameZh = detName,
            CombinedTitleZh = exact?.TitleZh ?? $"{subjName.Split(' ')[0]}：{detName}",
            CombinedDescriptionZh = exact?.DescriptionZh ?? $"依 RFC 3463 拆解：第 1 碼 {cls} 代表「{clsName}」，第 2 碼 {subj} 代表「{subjName}」，第 3 碼 {det} 代表「{detName}」。",
            IsPermanent = cls == "5"
        };
    }

    public static List<SmtpCodeCatalogEntry> Search(string? query, string? kindFilter = null)
    {
        IEnumerable<SmtpCodeCatalogEntry> all = ReplyCodes.Concat(EnhancedCodes);
        if (!string.IsNullOrWhiteSpace(kindFilter) && !kindFilter.Equals("All", StringComparison.OrdinalIgnoreCase))
        {
            all = all.Where(e => e.Kind.Equals(kindFilter, StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(query))
        {
            var q = query.Trim();
            all = all.Where(e =>
                e.Code.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                e.TitleZh.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                e.TitleEn.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                e.CategoryZh.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                e.DescriptionZh.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                e.TypicalCausesZh.Contains(q, StringComparison.OrdinalIgnoreCase));
        }

        return all.ToList();
    }
}
