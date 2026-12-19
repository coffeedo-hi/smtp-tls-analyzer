using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using SmtpTlsAnalyzer.App.Services;
using SmtpTlsAnalyzer.Core.Models;
using SmtpTlsAnalyzer.Core.Reporting;
using SmtpTlsAnalyzer.Core.Smtp;
using SmtpTlsAnalyzer.Core.Tls;

namespace SmtpTlsAnalyzer.App.UI;

public sealed class MainForm : Form
{
    public const string CreditText = "by ㄚ龍ㄟ唉製作";
    private const uint PwRenderFullContent = 0x00000002;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool PrintWindow(IntPtr hwnd, IntPtr hdcBlt, uint nFlags);

    private readonly TabControl _tabs;
    private readonly LiveDiagnosticTab _liveTab;
    private readonly ErrorAnalyzerTab _errorTab;
    private readonly CodeDictionaryTab _dictTab;
    private readonly HistoryTab _historyTab;
    private readonly StatusStrip _statusStrip;
    private readonly ToolStripStatusLabel _creditLabel;
    private readonly ToolStripStatusLabel _statusLabel;

    public MainForm()
    {
        Text = "SMTP TLS 診斷與錯誤分析工具 (SmtpTlsAnalyzer v1.0.2)";
        Size = new Size(1180, 760);
        MinimumSize = new Size(920, 620);
        StartPosition = FormStartPosition.CenterScreen;
        AutoScaleMode = AutoScaleMode.Dpi;
        Font = new Font("Microsoft JhengHei UI", 9.5f);
        BackColor = SystemColors.Control;

        var appIcon = AppIconLoader.LoadAppIcon();
        if (appIcon is not null)
            Icon = appIcon;

        var schannelInspector = new WindowsRegistrySchannelInspector();
        var engine = new SmtpTlsDiagnosticEngine(schannelInspector: schannelInspector);
        var historyStore = new HistoryStore();

        _statusStrip = new StatusStrip
        {
            SizingGrip = true
        };
        _creditLabel = new ToolStripStatusLabel(CreditText)
        {
            ForeColor = Color.FromArgb(30, 72, 122),
            Font = new Font("Microsoft JhengHei UI", 9f, FontStyle.Bold),
            BorderSides = ToolStripStatusLabelBorderSides.Right,
            BorderStyle = Border3DStyle.Etched,
            Padding = new Padding(4, 0, 10, 0),
            Margin = new Padding(0, 1, 6, 1)
        };
        _statusLabel = new ToolStripStatusLabel("就緒 — 純安全探測模式（不發送郵件、不要求帳密）")
        {
            Spring = true,
            TextAlign = ContentAlignment.MiddleLeft
        };
        _statusStrip.Items.Add(_creditLabel);
        _statusStrip.Items.Add(_statusLabel);

        _tabs = new TabControl
        {
            Dock = DockStyle.Fill
        };

        _liveTab = new LiveDiagnosticTab(engine, schannelInspector, historyStore, SetStatus, () => Icon);
        _errorTab = new ErrorAnalyzerTab(historyStore, SetStatus, async target =>
        {
            _tabs.SelectedIndex = 0;
            await _liveTab.RunTargetFromExternalAsync(target, 25);
        });
        _dictTab = new CodeDictionaryTab();
        _historyTab = new HistoryTab(historyStore, LoadHistoryEntry, SetStatus);

        _liveTab.HistoryUpdated += (_, _) => _historyTab.ReloadHistory();
        _errorTab.HistoryUpdated += (_, _) => _historyTab.ReloadHistory();

        var page1 = new TabPage("即時 SMTP / TLS 診斷");
        page1.Controls.Add(_liveTab);
        var page2 = new TabPage("SMTP 錯誤原因分析");
        page2.Controls.Add(_errorTab);
        var page3 = new TabPage("狀態碼百科查詢");
        page3.Controls.Add(_dictTab);
        var page4 = new TabPage("歷史檢測紀錄");
        page4.Controls.Add(_historyTab);

        _tabs.TabPages.AddRange([page1, page2, page3, page4]);

        Controls.Add(_tabs);
        Controls.Add(_statusStrip);
        _tabs.BringToFront();
    }

    internal (string IconSize, int TabCount, int SchannelProtocolCount, string CreditLabel) RunUiSmokeChecks()
    {
        if (Icon is null || Icon.Width <= 0 || Icon.Height <= 0)
            throw new InvalidOperationException("Application icon failed to load.");

        if (_statusStrip.Items.Count < 1 || _statusStrip.Items[0].Text != CreditText)
            throw new InvalidOperationException($"Expected bottom-left credit '{CreditText}' at statusStrip index 0.");

        CreateControl();
        PerformLayout();
        Application.DoEvents();

        for (var i = 0; i < _tabs.TabPages.Count; i++)
        {
            _tabs.SelectedIndex = i;
            _tabs.TabPages[i].PerformLayout();
            Application.DoEvents();
        }
        _tabs.SelectedIndex = 0;

        var originalSize = Size;
        Size = MinimumSize;
        PerformLayout();
        Application.DoEvents();

        Size = originalSize;
        PerformLayout();
        Application.DoEvents();

        var policy = new WindowsRegistrySchannelInspector().Inspect();
        using var dlg = new SchannelDialog(policy, Icon);
        dlg.CreateControl();
        dlg.PerformLayout();
        if (policy.IsWindowsPlatform && policy.Protocols.Count != 4)
            throw new InvalidOperationException($"Expected 4 Schannel protocols on Windows, got {policy.Protocols.Count}.");

        return ($"{Icon.Width}x{Icon.Height}", _tabs.TabPages.Count, policy.Protocols.Count, _statusStrip.Items[0].Text ?? string.Empty);
    }

    internal void CaptureDocumentationScreenshots(string outputDirectory)
    {
        Directory.CreateDirectory(outputDirectory);
        Show();
        PerformLayout();
        Application.DoEvents();

        var (demoBeforeReport, demoAfterReport) = BuildDemoReportsForScreenshots();
        _liveTab.LoadReport(demoBeforeReport);

        // 1. Live diagnostic - Findings
        _tabs.SelectedIndex = 0;
        _liveTab.SelectResultSubTab(0);
        SetStatus("示意畫面：已完成 nicer.com.tw (220.134.220.102:25) 雙引擎 TLS 診斷");
        WaitForPaint();
        SaveWindowPng(this, Path.Combine(outputDirectory, "01-live-diagnostic-findings.png"));

        // 2. Live diagnostic - TLS Matrix & SNI
        _liveTab.SelectResultSubTab(1);
        WaitForPaint();
        SaveWindowPng(this, Path.Combine(outputDirectory, "02-live-diagnostic-tls-matrix.png"));

        // 3. Error Analyzer (default nicer.com.tw 554 5.4.0 sample)
        _tabs.SelectedIndex = 1;
        SetStatus("示意畫面：已完成三層獨立拆解（554 ≠ 5.4.0 ≠ TLS Negotiation failed）");
        WaitForPaint();
        SaveWindowPng(this, Path.Combine(outputDirectory, "03-error-analyzer.png"));

        // 4. Offline Code Dictionary
        _tabs.SelectedIndex = 2;
        SetStatus("示意畫面：離線 RFC 5321 / RFC 3463 狀態碼百科查詢");
        WaitForPaint();
        SaveWindowPng(this, Path.Combine(outputDirectory, "04-code-dictionary.png"));

        // 5. History Before/After Compare
        var beforeEntry = new DiagnosticHistoryEntry
        {
            Id = "demo-before",
            TimestampUtc = demoBeforeReport.ExecutedAtUtc,
            Kind = HistoryEntryKind.LiveProbe,
            TargetLabel = "nicer.com.tw:25",
            OverallStatus = demoBeforeReport.OverallStatus.ToString(),
            SummaryZh = demoBeforeReport.SummaryZh,
            DiagnosticReport = demoBeforeReport
        };
        var afterEntry = new DiagnosticHistoryEntry
        {
            Id = "demo-after",
            TimestampUtc = demoAfterReport.ExecutedAtUtc,
            Kind = HistoryEntryKind.LiveProbe,
            TargetLabel = "nicer.com.tw:25",
            OverallStatus = demoAfterReport.OverallStatus.ToString(),
            SummaryZh = demoAfterReport.SummaryZh,
            DiagnosticReport = demoAfterReport
        };
        _tabs.SelectedIndex = 3;
        _historyTab.LoadDemoEntriesAndCompare(beforeEntry, afterEntry);
        SetStatus("示意畫面：修復前後比對 — 共 4 項指標明顯改善，無退化項目。");
        WaitForPaint();
        SaveWindowPng(this, Path.Combine(outputDirectory, "05-history-diff.png"));

        // 6. Schannel Policy Dialog
        _tabs.SelectedIndex = 0;
        var policy = new WindowsRegistrySchannelInspector().Inspect();
        using var schannelDlg = new SchannelDialog(policy, Icon)
        {
            StartPosition = FormStartPosition.Manual,
            Location = new Point(Left + 180, Top + 140)
        };
        schannelDlg.Show();
        WaitForPaint();
        SaveWindowPng(schannelDlg, Path.Combine(outputDirectory, "06-schannel-policy.png"));
        schannelDlg.Close();
    }

    private static void WaitForPaint()
    {
        Application.DoEvents();
        Thread.Sleep(250);
        Application.DoEvents();
    }

    private static void SaveWindowPng(Form form, string filePath)
    {
        form.Refresh();
        Application.DoEvents();
        var bounds = form.Bounds;
        var w = Math.Max(1, bounds.Width);
        var h = Math.Max(1, bounds.Height);

        using var bmp = new Bitmap(w, h, PixelFormat.Format32bppArgb);
        var captured = false;
        try
        {
            using var g = Graphics.FromImage(bmp);
            g.Clear(SystemColors.Control);
            var hdc = g.GetHdc();
            try
            {
                captured = PrintWindow(form.Handle, hdc, PwRenderFullContent);
            }
            finally
            {
                g.ReleaseHdc(hdc);
            }
        }
        catch
        {
            captured = false;
        }

        if (!captured || LooksBlank(bmp))
        {
            form.DrawToBitmap(bmp, new Rectangle(0, 0, w, h));
        }

        bmp.Save(filePath, ImageFormat.Png);
    }

    private static bool LooksBlank(Bitmap bmp)
    {
        var first = bmp.GetPixel(bmp.Width / 4, bmp.Height / 4);
        var points = new (int X, int Y)[]
        {
            (bmp.Width / 2, bmp.Height / 2),
            (bmp.Width * 3 / 4, bmp.Height / 4),
            (bmp.Width / 4, bmp.Height * 3 / 4),
            (bmp.Width - 20, bmp.Height - 20)
        };
        return points.All(p => bmp.GetPixel(p.X, p.Y).ToArgb() == first.ToArgb());
    }

    private static (SmtpDiagnosticReport Before, SmtpDiagnosticReport After) BuildDemoReportsForScreenshots()
    {
        var beforeTime = new DateTimeOffset(2026, 12, 18, 10, 15, 0, TimeSpan.FromHours(8));
        var afterTime = new DateTimeOffset(2026, 12, 19, 14, 30, 0, TimeSpan.FromHours(8));

        var beforeHost = new HostDiagnosticResult
        {
            TargetHost = "mail.nicer.com.tw",
            ResolvedIp = "220.134.220.102",
            MxPreference = 10,
            Port = 25,
            Mode = SmtpConnectionMode.StartTls,
            StartedAtUtc = beforeTime.ToUniversalTime(),
            DurationMs = 1480,
            TcpConnected = true,
            BannerLine = "220 mail.nicer.com.tw ESMTP",
            SupportsStartTls = true,
            StartTlsAccepted = true,
            StartTlsReplyLine = "220 2.0.0 Ready to start TLS",
            SchannelNegotiationSucceeded = false,
            SchannelErrorMessage = "Authentication failed because the remote party sent a TLS alert: 'HandshakeFailure'.",
            RawTlsProbes =
            [
                new TlsVersionProbeResult { ProtocolName = "TLS 1.3", WithSni = true, SniHostName = "mail.nicer.com.tw", Succeeded = false, Alert = TlsWireConstants.DecodeAlert(2, 70), ErrorMessage = "TLS Alert [Fatal] protocol_version (70)：TLS 協定版本不被對方支援", ElapsedMs = 140 },
                new TlsVersionProbeResult { ProtocolName = "TLS 1.2", WithSni = true, SniHostName = "mail.nicer.com.tw", Succeeded = false, Alert = TlsWireConstants.DecodeAlert(2, 40), ErrorMessage = "TLS Alert [Fatal] handshake_failure (40)：無共同加密套件或協定參數不相容", ElapsedMs = 152 },
                new TlsVersionProbeResult { ProtocolName = "TLS 1.1", WithSni = true, SniHostName = "mail.nicer.com.tw", Succeeded = true, NegotiatedVersion = "TLS 1.1", CipherSuiteHex = "0x002F", CipherSuiteName = "TLS_RSA_WITH_AES_128_CBC_SHA", CipherStrength = "Legacy", ElapsedMs = 165 },
                new TlsVersionProbeResult { ProtocolName = "TLS 1.0", WithSni = true, SniHostName = "mail.nicer.com.tw", Succeeded = true, NegotiatedVersion = "TLS 1.0", CipherSuiteHex = "0x000A", CipherSuiteName = "TLS_RSA_WITH_3DES_EDE_CBC_SHA", CipherStrength = "Weak", ElapsedMs = 160 }
            ],
            SniComparison = new SniComparisonResult
            {
                TestedHostName = "mail.nicer.com.tw",
                HasDiscrepancy = false,
                AnalysisZh = "帶 SNI 與不帶 SNI 的 TLS 1.2 握手皆回傳 Alert 40 (handshake_failure)，代表主因並非 SNI，而是對方未啟用 TLS 1.2 現代加密套件。"
            },
            Findings =
            [
                new RootCauseFinding { Severity = FindingSeverity.Critical, Code = "LEGACY_TLS_ONLY", ResponsibleParty = "收件端伺服器", TitleZh = "對方伺服器僅支援已淘汰的舊版 TLS 1.0 / TLS 1.1（不支援 TLS 1.2/1.3）", DetailZh = "現代郵件系統與更新後的 Windows 10 已停用 TLS 1.0/1.1，這正是造成「TLS Negotiation failed」的極常見主因。", RecommendationZh = "請收件端郵件管理員升級郵件主機或啟用 TLS 1.2（建議同步支援 TLS 1.3）。" },
                new RootCauseFinding { Severity = FindingSeverity.Warning, Code = "WEAK_CIPHER_SELECTED", ResponsibleParty = "收件端伺服器", TitleZh = "TLS 1.0 選用了弱加密套件：TLS_RSA_WITH_3DES_EDE_CBC_SHA", DetailZh = "對方伺服器在 TLS 1.0 下仍選用 3DES 弱加密套件 (0x000A)。", RecommendationZh = "請收件端停用 3DES/RC4，改啟用 ECDHE + AES-GCM 或 ChaCha20-Poly1305。" },
                new RootCauseFinding { Severity = FindingSeverity.Critical, Code = "SCHANNEL_COMPAT_FAILED", ResponsibleParty = "寄件端本機", TitleZh = "原生 TLS 探針可連線，但本機 Windows Schannel 握手失敗", DetailZh = "雙方無共同支援的 TLS 版本交集（本機預設停用 TLS 1.0/1.1，對方不支援 TLS 1.2）。", RecommendationZh = "請點擊「檢視本機 Schannel 政策」核對本機設定，並優先請收件端升級支援 TLS 1.2。" }
            ],
            Transcript =
            [
                new SmtpTranscriptEntry { TimestampUtc = beforeTime.ToUniversalTime(), Direction = "Info", Phase = "TCP", Message = "TCP 連線至 220.134.220.102:25 成功（示意資料）" },
                new SmtpTranscriptEntry { TimestampUtc = beforeTime.ToUniversalTime(), Direction = "Server", Phase = "Banner", Message = "220 mail.nicer.com.tw ESMTP" },
                new SmtpTranscriptEntry { TimestampUtc = beforeTime.ToUniversalTime(), Direction = "Client", Phase = "EHLO", Message = "EHLO diagnostic.local" },
                new SmtpTranscriptEntry { TimestampUtc = beforeTime.ToUniversalTime(), Direction = "Server", Phase = "EHLO", Message = "250-mail.nicer.com.tw | 250 STARTTLS" },
                new SmtpTranscriptEntry { TimestampUtc = beforeTime.ToUniversalTime(), Direction = "Client", Phase = "STARTTLS", Message = "STARTTLS" },
                new SmtpTranscriptEntry { TimestampUtc = beforeTime.ToUniversalTime(), Direction = "Server", Phase = "STARTTLS", Message = "220 2.0.0 Ready to start TLS" },
                new SmtpTranscriptEntry { TimestampUtc = beforeTime.ToUniversalTime(), Direction = "Error", Phase = "Schannel", Message = "平台 TLS 握手失敗：HandshakeFailure" }
            ],
            OverallStatus = DiagnosticStatus.Failed
        };

        var afterHost = new HostDiagnosticResult
        {
            TargetHost = "mail.nicer.com.tw",
            ResolvedIp = "220.134.220.102",
            MxPreference = 10,
            Port = 25,
            Mode = SmtpConnectionMode.StartTls,
            StartedAtUtc = afterTime.ToUniversalTime(),
            DurationMs = 740,
            TcpConnected = true,
            BannerLine = "220 mail.nicer.com.tw ESMTP",
            SupportsStartTls = true,
            StartTlsAccepted = true,
            SchannelNegotiationSucceeded = true,
            SchannelNegotiatedProtocol = "TLS 1.2",
            SchannelCipherSuite = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            SchannelPostTlsEhloSucceeded = true,
            Certificate = new CertificateInspectionResult { Available = true, ChainValid = true },
            RawTlsProbes =
            [
                new TlsVersionProbeResult { ProtocolName = "TLS 1.3", Succeeded = true, NegotiatedVersion = "TLS 1.3" },
                new TlsVersionProbeResult { ProtocolName = "TLS 1.2", Succeeded = true, NegotiatedVersion = "TLS 1.2" },
                new TlsVersionProbeResult { ProtocolName = "TLS 1.1", Succeeded = false, Alert = TlsWireConstants.DecodeAlert(2, 70) },
                new TlsVersionProbeResult { ProtocolName = "TLS 1.0", Succeeded = false, Alert = TlsWireConstants.DecodeAlert(2, 70) }
            ],
            Findings = [new RootCauseFinding { Severity = FindingSeverity.Ok, Code = "TLS_HEALTHY", ResponsibleParty = "雙方確認", TitleZh = "SMTP / TLS 連線與加密協商正常（TLS 1.2）" }],
            OverallStatus = DiagnosticStatus.Healthy
        };

        var beforeReport = new SmtpDiagnosticReport
        {
            ReportId = "demo-before",
            ExecutedAtUtc = beforeTime.ToUniversalTime(),
            Request = new SmtpDiagnosticRequest { TargetInput = "nicer.com.tw", Port = 25, Mode = SmtpConnectionMode.StartTls },
            InputType = TargetInputType.DomainMx,
            DnsServerUsed = "8.8.8.8",
            MxRecords = [new MxRecordInfo { Preference = 10, Exchange = "mail.nicer.com.tw", ResolvedAddresses = ["220.134.220.102"] }],
            HostResults = [beforeHost],
            OverallStatus = DiagnosticStatus.Failed,
            SummaryZh = "示意資料：對方伺服器僅支援舊版 TLS 1.0/1.1，TLS 1.2 協商回傳 Alert 40 (handshake_failure)。"
        };

        var afterReport = new SmtpDiagnosticReport
        {
            ReportId = "demo-after",
            ExecutedAtUtc = afterTime.ToUniversalTime(),
            Request = new SmtpDiagnosticRequest { TargetInput = "nicer.com.tw", Port = 25, Mode = SmtpConnectionMode.StartTls },
            InputType = TargetInputType.DomainMx,
            DnsServerUsed = "8.8.8.8",
            MxRecords = [new MxRecordInfo { Preference = 10, Exchange = "mail.nicer.com.tw", ResolvedAddresses = ["220.134.220.102"] }],
            HostResults = [afterHost],
            OverallStatus = DiagnosticStatus.Healthy,
            SummaryZh = "示意資料：對方已升級支援 TLS 1.2/1.3 並停用 TLS 1.0/1.1，安全協商恢復正常。"
        };

        return (beforeReport, afterReport);
    }

    private void LoadHistoryEntry(DiagnosticHistoryEntry entry)
    {
        if (entry.Kind == HistoryEntryKind.LiveProbe && entry.DiagnosticReport is not null)
        {
            _liveTab.LoadReport(entry.DiagnosticReport);
            _tabs.SelectedIndex = 0;
            SetStatus($"已載入歷史診斷紀錄：{entry.TargetLabel}");
        }
        else if (entry.Kind == HistoryEntryKind.ErrorAnalysis && entry.ErrorAnalysis is not null)
        {
            _errorTab.LoadAnalysis(entry.ErrorAnalysis);
            _tabs.SelectedIndex = 1;
            SetStatus($"已載入歷史分析紀錄：{entry.TargetLabel}");
        }
    }

    private void SetStatus(string text)
    {
        if (InvokeRequired)
        {
            BeginInvoke(() => _statusLabel.Text = text);
            return;
        }
        _statusLabel.Text = text;
    }
}
