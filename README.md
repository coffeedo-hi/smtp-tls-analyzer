# SmtpTlsAnalyzer — SMTP TLS 診斷與錯誤分析工具

![SmtpTlsAnalyzer Icon](docs/app-icon-preview.png)

一款專為 **Windows 10 x64** 打造的 C# / `.NET 8` 輕量級 **Windows Forms** 桌面工具，用來即時診斷 SMTP 郵件伺服器在建立 TLS 加密連線時的協商失敗（`TLS Negotiation failed`），並嚴格區分拆解 **SMTP 回應碼（RFC 5321）**、**增強狀態碼（RFC 3463 / 5248）** 與 **錯誤內文語意**。

---

## 核心特色

- **Windows 10 免安裝單一執行檔**：採 Self-Contained Single-File 打包（`SmtpTlsAnalyzer.exe`），目標電腦**無須預裝 .NET Runtime** 即可雙擊執行。
- **專屬系統工具 ICON**：經典 Windows 藍白漸層信封＋金色鎖頭與放大鏡圖示（內含 16px～256px 多解析度 `.ico`），同時顯示於 `.exe` 檔案、工作列與視窗標題列。
- **純安全無害探測**：僅執行 `Connect → Banner → EHLO → STARTTLS → TLS 握手 → 加密後 EHLO → QUIT`（Port 465 為 Implicit TLS），**絕不發送 `MAIL FROM`、`RCPT TO`、`DATA` 或帳密**。
- **零外部 NuGet 依賴**：DNS MX 線路查詢、原生 TLS 1.0～1.3 Handshake 探針、X.509 憑證鏈檢查、`.eml` DSN 解析與 HTML/JSON 報告全部以純 C# `.NET 8` 實作。

---

## 四大分頁功能

### 1. 即時 SMTP / TLS 診斷
- 支援輸入 **收件網域**（自動查 DNS MX 紀錄並依優先順序逐台測試）或 **直接輸入 IP／主機名稱**。
- 支援 **Port 25 (`STARTTLS`)**、**Port 587 (`STARTTLS`)**、**Port 465 (`Implicit TLS`)** 及自訂埠號。
- **雙引擎深度 TLS 檢測**：
  - **原生 TLS 封包層級探針**：獨立於本機 Windows 10 Schannel 限制，逐一測試 `TLS 1.3` / `TLS 1.2` / `TLS 1.1` / `TLS 1.0`，直接解碼伺服器回傳的 `ServerHello` 版本、Cipher Suite 強度，或精準的 **TLS Alert 代碼**（如 `handshake_failure (40)`、`protocol_version (70)`、`unrecognized_name (112)`、`internal_error (80)`）。
  - **Windows Schannel (`SslStream`) 實測＋完整 X.509 憑證檢查**：驗證實際相容性，並檢查過期、尚未生效、即將到期、自簽憑證、SAN/CN 主機名稱相符性、中繼憑證鏈缺漏與弱金鑰/弱雜湊。
- **進階網路與本機檢查**：
  - 可切換自訂 DNS 伺服器（系統預設、`8.8.8.8`、`1.1.1.1`、`168.95.1.1` 或自訂 IP）。
  - 自動比對 **帶 SNI vs 不帶 SNI** 的 TLS 1.2 握手差異（RFC 6066：IP 位址不帶 SNI）。
  - 偵測防火牆 **ESMTP ALG Banner 遮罩**（如 `220 ************`）。
  - 唯讀檢視本機 Windows 10 **Schannel 登錄檔 TLS 用戶端政策**。

### 2. SMTP 錯誤原因分析
- 內建 `220.134.220.102 / nicer.com.tw / 554 5.4.0 <TLS Negotiation failed. Try again later.>` 範例，並支援匯入 **`.eml` 退信檔（RFC 3464 DSN）** 與 **`.log` / `.txt` 日誌檔**。
- **嚴格三層獨立拆解**：
  1. **SMTP 回應碼（3 碼，RFC 5321）**：例如 `554` = 通用交易失敗／拒絕。
  2. **增強狀態碼（`X.Y.Z`，RFC 3463 / 5248）**：例如 `5.4.0` = 類別 `5`（永久性失敗）／主題 `4`（網路與路由狀態）／細項 `0`（未定義細項）。
  3. **錯誤內文語意分析**：例如辨識 `TLS Negotiation failed`（加密協商失敗）與 `Try again later`（建議稍後重試）。
- 主動標出 **層級差異與矛盾警示**（例如 `554 ≠ 5.4.0`、永久性 `5xx` 與 `Try again later` 矛盾、`5.4.0` 路由大類下實為 TLS 加密失敗）。
- 提供 **「一鍵帶入即時連線診斷 →」** 直接測試錯誤中擷取到的 IP 或網域。

### 3. 狀態碼百科查詢
- 離線收錄 RFC 5321 常見 3 碼回應碼與 RFC 3463 / 5248 增強狀態碼（含 Exchange / M365 常見碼如 `5.7.139`、`5.4.14`、`4.7.5`）。

### 4. 歷史檢測紀錄與匯出
- 檢測與分析結果自動保存於 `%LocalAppData%\SmtpTlsAnalyzer\history.json`。
- 支援選取兩筆紀錄進行 **修復前後差異比對**。
- 支援匯出獨立 **HTML 視覺化報告**、**JSON 原始資料**，以及一鍵複製 **中英對照給對方 IT／網管的排查回報範本**。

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

## 建置與測試方式

### 下載執行檔
前往本 Repository 的 [Releases](https://github.com/coffeedo-hi/smtp-tls-analyzer/releases) 下載最新版本（目前 **`v1.0.1`**）的 `SmtpTlsAnalyzer.exe`（或含範例的 `.zip`）。

### 啟動異常排查
若程式於 Windows 啟動時發生未預期錯誤，會自動跳出錯誤提示視窗並將完整堆疊寫入 `%LocalAppData%\SmtpTlsAnalyzer\crash.log`；亦可執行 `SmtpTlsAnalyzer.exe --smoke-test` 進行快速自我檢測。

### 自行於 Windows 編譯
需安裝 `.NET 8 SDK`，直接執行：
```bat
build-windows.bat
```
輸出位置：`publish\SmtpTlsAnalyzer\SmtpTlsAnalyzer.exe`

### 執行自動化測試
```bash
dotnet run --project tests/SmtpTlsAnalyzer.Tests/SmtpTlsAnalyzer.Tests.csproj -c Release
```
