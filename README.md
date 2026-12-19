# SmtpTlsAnalyzer — SMTP TLS 診斷與錯誤分析工具

<p align="center">
  <img src="docs/app-icon-preview.png" alt="SmtpTlsAnalyzer Icon" width="128" />
</p>

<p align="center">
  <strong>專為 Windows 10 x64 打造的 SMTP TLS 協商失敗診斷與錯誤原因分析桌面工具</strong><br/>
  <em>by ㄚ龍ㄟ唉製作</em>
</p>

<p align="center">
  <a href="https://github.com/coffeedo-hi/smtp-tls-analyzer/releases/latest"><strong>⬇️ 下載最新 Windows 10 單檔免安裝版 (v1.0.2)</strong></a>
</p>

---

## 這個工具可以幫你解決什麼問題？

當寄信遇到類似以下退信錯誤時：

```text
220.134.220.102
(the server for the domain nicer.com.tw.)

Remote server returned '554 5.4.0 <TLS Negotiation failed. Try again later.>'
```

**SmtpTlsAnalyzer** 可以幫你一次搞懂兩件事：
1. **看懂錯誤訊息**：嚴格分開拆解 **3 碼 SMTP 回應碼（RFC 5321）**、**增強狀態碼 `X.Y.Z`（RFC 3463 / 5248）** 與 **實際錯誤內文語意**，避免把 `554` 與 `5.4.0` 誤認為同一個原因。
2. **直接實測對方伺服器**：免裝任何外掛、免寄測試信、免輸帳密，直接對目標網域（自動查 DNS MX）或 IP 進行 **雙引擎 TLS 1.0～1.3 深度診斷**，抓出對方是否只支援舊版 TLS、憑證異常、SNI 問題或防火牆 ESMTP ALG 干擾。

---

## 系統需求與快速上手

- **作業系統**：Windows 10 (x64) / Windows 11 / Windows Server 2016–2025
- **執行環境**：**免安裝 .NET Runtime**（Self-Contained Single-File 單一執行檔）
- **權限需求**：一般使用者權限即可執行（不需系統管理員、不會修改任何系統登錄檔）

### 3 步驟開始使用
1. 前往 [**Releases 最新版本**](https://github.com/coffeedo-hi/smtp-tls-analyzer/releases/latest) 下載 **`SmtpTlsAnalyzer.exe`**（或含範例檔的 **`SmtpTlsAnalyzer-win10-x64-singlefile.zip`**）。
2. 雙擊 **`SmtpTlsAnalyzer.exe`** 直接啟動（主視窗左下角固定標示 **`by ㄚ龍ㄟ唉製作`**）。
   > **提示**：首次執行未經商業簽章的免費工具時，Windows SmartScreen 可能會跳出藍色警告框，請點選 **「其他資訊」→「仍要執行」**。
3. 先到 **「SMTP 錯誤原因分析」** 貼上退信內容（或直接按 **「載入 nicer.com.tw 範例」**），再點 **「一鍵帶入即時連線診斷 →」** 實測對方伺服器！

---

## 介面畫面與完整操作教學

> 以下畫面為 `SmtpTlsAnalyzer v1.0.2` 於 Windows 環境實際執行擷取，診斷數值為教學示意資料。

### 步驟一：貼上退信錯誤，進行三層獨立分析
切換至 **「SMTP 錯誤原因分析」** 分頁，可貼上退信原文、按 **「載入 nicer.com.tw 範例」**，或按 **「匯入 .eml / .log / .txt 檔」** 匯入退信檔與郵件日誌。

![SMTP 錯誤原因分析畫面](docs/screenshots/03-error-analyzer.png)

- **自動擷取目標**：識別對方 IP（如 `220.134.220.102`）、收件網域（如 `nicer.com.tw`）與來源格式。
- **黃色警示區（特別注意）**：主動標出層級差異與矛盾：
  - **`554`（RFC 5321 回應碼）≠ `5.4.0`（RFC 3463 增強狀態碼）**，不能直接混為一談。
  - 永久性 `5xx` 代碼與 `Try again later`（建議稍後重試）存在語意矛盾。
  - `5.4.0` 僅屬於「網路與路由」大類，實際內文根因指向 TLS 加密協商失敗。
- **三層獨立拆解表格**：分別解讀回應碼、增強狀態碼（拆解類別／主題／細項）與錯誤文字語意，並提供具體排查建議。
- 點擊 **「一鍵帶入即時連線診斷 →」** 即可自動跳到第一分頁並直接開始測試該 IP／網域。

---

### 步驟二：即時 SMTP / TLS 雙引擎連線診斷
切換至 **「即時 SMTP / TLS 診斷」** 分頁，輸入目標網域（例如 `nicer.com.tw`，會自動查 DNS MX 並依優先順序逐台測試）或直接輸入 IP（例如 `220.134.220.102`）。

![即時 SMTP / TLS 診斷 — 診斷結論與根因](docs/screenshots/01-live-diagnostic-findings.png)

- **安全無害探測**：只執行 `Connect → Banner → EHLO → STARTTLS → TLS 握手 → 加密後 EHLO → QUIT`（Port `465` 為 Implicit TLS），**絕不發送 `MAIL FROM`、`RCPT TO`、`DATA` 或任何帳號密碼**。
- **連線模式與進階選項**：支援 Port `25 (STARTTLS)`、`587 (STARTTLS)`、`465 (Implicit TLS)` 與自訂連接埠；可切換自訂 DNS（系統預設、`8.8.8.8`、`1.1.1.1`、`168.95.1.1` 等）、調整 `EHLO` 主機名與逾時秒數。
- **診斷結論與根因**：自動綜合兩組引擎結果，以 `Critical` / `Warning` / `Ok` 標出問題、責任方向（收件端伺服器／寄件端本機／中間網路或防火牆）與建議處置。

切換子分頁 **「TLS 版本與 SNI 矩陣」** 可檢視原生封包層級探針的實測明細：

![即時 SMTP / TLS 診斷 — TLS 版本與 SNI 矩陣](docs/screenshots/02-live-diagnostic-tls-matrix.png)

- 獨立於本機 Windows 10 Schannel 限制，逐一測試 **`TLS 1.3` / `TLS 1.2` / `TLS 1.1` / `TLS 1.0`**。
- 直接顯示伺服器選用的 **Cipher Suite 強度**，或精準解碼回傳的 **TLS Alert 代碼**（如 `protocol_version (70)`、`handshake_failure (40)`、`unrecognized_name (112)`、`internal_error (80)`）。
- 自動比對 **帶 SNI vs 不帶 SNI** 的 TLS 1.2 握手差異（依 RFC 6066，純 IP 目標不會傳送 SNI），並自動偵測防火牆 **ESMTP ALG 遮罩**（如 `220 ************`）。
- 另外兩個子分頁可檢視 **「憑證鏈詳情」**（到期日、SAN/CN 主機名比對、自簽、缺中繼憑證、弱金鑰）與 **「原始 SMTP 交握紀錄」**。

---

### 步驟三：唯讀檢視本機 Windows Schannel TLS 政策
在第一分頁點擊右上方的 **「檢視本機 Schannel 政策」** 按鈕，即可確認目前這台 Windows 電腦是否停用了 `TLS 1.0` / `1.1` / `1.2`。

![本機 Windows Schannel TLS 政策對話框](docs/screenshots/06-schannel-policy.png)

- **完全唯讀**：僅讀取 `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\<TLS>\Client`，絕不更動系統設定。
- 若使用 Windows 10（Build < 22000），會特別提醒系統 Schannel 預設僅支援至 TLS 1.2，若要確認對方是否支援 TLS 1.3，請參考主視窗的「原生 TLS 探針」結果。

---

### 步驟四：離線狀態碼百科查詢
切換至 **「狀態碼百科查詢」** 分頁，免連網即可依代碼或關鍵字（如 `554`、`5.4.0`、`TLS`、`4.7.5`、`SPF`）查詢 RFC 5321 回應碼與 RFC 3463 / 5248 增強狀態碼（含常見 Exchange / Microsoft 365 代碼）。

![離線狀態碼百科查詢畫面](docs/screenshots/04-code-dictionary.png)

---

### 步驟五：歷史紀錄、修復前後比對與報告匯出
切換至 **「歷史檢測紀錄」** 分頁，所有診斷與分析結果皆自動保存於本機 `%LocalAppData%\SmtpTlsAnalyzer\history.json`。

![歷史檢測紀錄與修復前後差異比對](docs/screenshots/05-history-diff.png)

- 按住 `Ctrl` 點選**兩筆紀錄**，再按 **「比對選取兩筆紀錄（修復前後差異）」**，即可一目了然看到對方伺服器修復後哪些 TLS 版本、狀態或憑證指標已 `[改善]` 或 `[退化]`。
- 在診斷與分析分頁右下角皆提供：
  - **匯出 HTML 報告**：獨立單檔網頁報告，方便留存或附在問題單中。
  - **匯出 JSON**：保留完整欄位與原始繁體中文資料。
  - **複製 IT 回報範本（中英對照）**：一鍵複製整理好的中英文排查信件內容，直接寄給對方網管或郵件服務商。

---

## 特別說明：`554` 與 `5.4.0` 的區別

| 欄位 | 所屬標準 | 意義 |
|---|---|---|
| `220.134.220.102` | 網路位址 | 對方 SMTP 伺服器 IP |
| `nicer.com.tw` | DNS 網域 | 收件網域 |
| `554` | **RFC 5321** SMTP 回應碼 | 通用交易失敗／拒絕（未限定唯一根因） |
| `5.4.0` | **RFC 3463** 增強狀態碼 | `5` 永久性失敗、`4` 網路與路由、`0` 未定義細項（**不等同於 554**） |
| `TLS Negotiation failed` | 錯誤內文 | 真正指向建立 TLS 加密協商失敗 |
| `Try again later` | 錯誤內文 | 建議稍後重試（與永久性 `5xx` 代碼語意矛盾） |

---

## 常見問題（FAQ）

1. **這支工具會真的寄出信件或記錄我的帳號密碼嗎？**
   - 不會。程式內建安全限制，**完全禁止**發送 `MAIL`、`RCPT`、`DATA`、`AUTH`、`BDAT` 指令。
2. **為什麼下載後出現 Windows SmartScreen「Windows 已保護您的電腦」？**
   - 這是因為本開源免費工具未購買商業程式碼簽章憑證。確認是從本 GitHub Releases 下載後，點選 **「其他資訊」→「仍要執行」** 即可。
3. **執行時若遇到啟動異常怎麼辦？**
   - `v1.0.1` 起已修復 `SplitContainer` 啟動閃退問題，並加入全域錯誤攔截；若仍遇異常，程式會跳出錯誤視窗並將詳細記錄寫入 `%LocalAppData%\SmtpTlsAnalyzer\crash.log`。
   - 亦可於命令提示字元執行 `SmtpTlsAnalyzer.exe --smoke-test` 進行快速自我檢查。
4. **需要安裝 .NET 8 Runtime 嗎？**
   - 不需要。Releases 提供的 `SmtpTlsAnalyzer.exe` 為 Self-Contained Single-File 單檔免安裝版，在任何 Windows 10 x64 電腦上皆可直接開啟。

---

## 自行編譯與自動化測試

### 於 Windows 10 本機自行打包單檔 `.exe`
需安裝 `.NET 8 SDK`，直接執行：
```bat
build-windows.bat
```
輸出位置：`publish\SmtpTlsAnalyzer\SmtpTlsAnalyzer.exe`

### 執行自動化測試套件
```bash
dotnet run --project tests/SmtpTlsAnalyzer.Tests/SmtpTlsAnalyzer.Tests.csproj -c Release
```

---

<p align="center">
  <strong>by ㄚ龍ㄟ唉製作</strong>
</p>
