using System.Text;
using SmtpTlsAnalyzer.Core.Models;
using SmtpTlsAnalyzer.Core.Reporting;
using SmtpTlsAnalyzer.Core.Smtp;
using SmtpTlsAnalyzer.Core.Tls;

namespace SmtpTlsAnalyzer.App.UI;

public sealed class LiveDiagnosticTab : UserControl
{
    private readonly SmtpTlsDiagnosticEngine _engine;
    private readonly ISchannelPolicyInspector _schannelInspector;
    private readonly HistoryStore _historyStore;
    private readonly Action<string> _setStatus;
    private readonly Func<Icon?> _getIcon;

    private readonly TextBox _txtTarget;
    private readonly ComboBox _cboModePort;
    private readonly NumericUpDown _numPort;
    private readonly ComboBox _cboDns;
    private readonly TextBox _txtEhlo;
    private readonly NumericUpDown _numTimeout;
    private readonly CheckBox _chkResolveMx;
    private readonly CheckBox _chkSniCompare;
    private readonly Button _btnStart;
    private readonly Button _btnCancel;
    private readonly Button _btnSchannel;
    private readonly ProgressBar _progress;

    private readonly TabControl _innerTabs;
    private readonly ListBox _lstHosts;
    private readonly Label _lblHostBanner;
    private readonly DataGridView _gridFindings;
    private readonly DataGridView _gridTlsMatrix;
    private readonly Label _lblSniNote;
    private readonly TextBox _txtCertDetails;
    private readonly TextBox _txtTranscript;

    private readonly Button _btnExportHtml;
    private readonly Button _btnExportJson;
    private readonly Button _btnCopyItTemplate;

    private CancellationTokenSource? _cts;
    private SmtpDiagnosticReport? _currentReport;
    private bool _syncingPort;

    public event EventHandler? HistoryUpdated;

    public LiveDiagnosticTab(
        SmtpTlsDiagnosticEngine engine,
        ISchannelPolicyInspector schannelInspector,
        HistoryStore historyStore,
        Action<string> setStatus,
        Func<Icon?> getIcon)
    {
        _engine = engine;
        _schannelInspector = schannelInspector;
        _historyStore = historyStore;
        _setStatus = setStatus;
        _getIcon = getIcon;

        SuspendLayout();
        Size = new Size(1120, 640);
        Dock = DockStyle.Fill;
        BackColor = SystemColors.Control;
        Padding = new Padding(8);

        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 3
        };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        // --- Top Connection Settings Group ---
        var grpConfig = new GroupBox
        {
            Text = "即時 SMTP / TLS 安全探測設定（僅執行 Banner → EHLO → STARTTLS → TLS 握手 → 加密後 EHLO → QUIT，不發信、不傳帳密）",
            Dock = DockStyle.Fill,
            AutoSize = true,
            Padding = new Padding(10, 8, 10, 8)
        };

        var cfgGrid = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            ColumnCount = 6,
            RowCount = 3
        };
        cfgGrid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        cfgGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 40f));
        cfgGrid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        cfgGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 40f));
        cfgGrid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        cfgGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 20f));

        // Row 0
        cfgGrid.Controls.Add(MakeFieldLabel("目標網域 / IP："), 0, 0);
        _txtTarget = new TextBox
        {
            Dock = DockStyle.Fill,
            PlaceholderText = "例如：nicer.com.tw 或 220.134.220.102",
            Text = "nicer.com.tw"
        };
        cfgGrid.Controls.Add(_txtTarget, 1, 0);

        cfgGrid.Controls.Add(MakeFieldLabel("連線模式："), 2, 0);
        _cboModePort = new ComboBox
        {
            Dock = DockStyle.Fill,
            DropDownStyle = ComboBoxStyle.DropDownList
        };
        _cboModePort.Items.AddRange([
            "25 - STARTTLS (伺服器對傳)",
            "587 - STARTTLS (Submission)",
            "465 - Implicit TLS (SMTPS)",
            "自訂連接埠 (STARTTLS)",
            "自訂連接埠 (Implicit TLS)"
        ]);
        _cboModePort.SelectedIndex = 0;
        _cboModePort.SelectedIndexChanged += OnModeChanged;
        cfgGrid.Controls.Add(_cboModePort, 3, 0);

        cfgGrid.Controls.Add(MakeFieldLabel("連接埠："), 4, 0);
        _numPort = new NumericUpDown
        {
            Dock = DockStyle.Fill,
            Minimum = 1,
            Maximum = 65535,
            Value = 25
        };
        _numPort.ValueChanged += OnPortChanged;
        cfgGrid.Controls.Add(_numPort, 5, 0);

        // Row 1
        cfgGrid.Controls.Add(MakeFieldLabel("DNS 伺服器："), 0, 1);
        _cboDns = new ComboBox
        {
            Dock = DockStyle.Fill,
            DropDownStyle = ComboBoxStyle.DropDown
        };
        _cboDns.Items.AddRange([
            "系統預設 DNS",
            "8.8.8.8 (Google)",
            "1.1.1.1 (Cloudflare)",
            "168.95.1.1 (中華電信)"
        ]);
        _cboDns.SelectedIndex = 0;
        cfgGrid.Controls.Add(_cboDns, 1, 1);

        cfgGrid.Controls.Add(MakeFieldLabel("EHLO 主機名："), 2, 1);
        _txtEhlo = new TextBox
        {
            Dock = DockStyle.Fill,
            Text = "diagnostic.local"
        };
        cfgGrid.Controls.Add(_txtEhlo, 3, 1);

        cfgGrid.Controls.Add(MakeFieldLabel("逾時 (秒)："), 4, 1);
        _numTimeout = new NumericUpDown
        {
            Dock = DockStyle.Fill,
            Minimum = 2,
            Maximum = 60,
            Value = 10
        };
        cfgGrid.Controls.Add(_numTimeout, 5, 1);

        // Row 2: checkboxes + action buttons
        var row2Panel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            WrapContents = true,
            Padding = new Padding(0, 6, 0, 0)
        };
        _chkResolveMx = new CheckBox { Text = "輸入網域時自動查詢 DNS MX 並逐台測試", Checked = true, AutoSize = true, Margin = new Padding(0, 5, 14, 0) };
        _chkSniCompare = new CheckBox { Text = "比對「帶 SNI vs 不帶 SNI」握手差異", Checked = true, AutoSize = true, Margin = new Padding(0, 5, 18, 0) };
        _btnStart = new Button { Text = "開始診斷", Width = 108, Height = 29, UseVisualStyleBackColor = true, Font = new Font(Font, FontStyle.Bold) };
        _btnStart.Click += async (_, _) => await StartDiagnosticAsync();
        _btnCancel = new Button { Text = "取消", Width = 72, Height = 29, Enabled = false, UseVisualStyleBackColor = true };
        _btnCancel.Click += (_, _) => _cts?.Cancel();
        _btnSchannel = new Button { Text = "檢視本機 Schannel 政策", Width = 166, Height = 29, UseVisualStyleBackColor = true, Margin = new Padding(12, 3, 0, 0) };
        _btnSchannel.Click += OnShowSchannel;
        _progress = new ProgressBar { Style = ProgressBarStyle.Marquee, Width = 110, Height = 18, Visible = false, Margin = new Padding(10, 8, 0, 0) };

        row2Panel.Controls.AddRange([_chkResolveMx, _chkSniCompare, _btnStart, _btnCancel, _btnSchannel, _progress]);
        cfgGrid.Controls.Add(row2Panel, 0, 2);
        cfgGrid.SetColumnSpan(row2Panel, 6);

        grpConfig.Controls.Add(cfgGrid);

        // --- Middle Results SplitContainer ---
        // Leave Panel1MinSize/Panel2MinSize at WinForms default (25) during construction because
        // SplitContainer defaults to Width=150 and throws InvalidOperationException if min sizes exceed Width.
        var split = new SplitContainer
        {
            Dock = DockStyle.Fill,
            Orientation = Orientation.Vertical,
            SplitterWidth = 6,
            Margin = new Padding(0, 6, 0, 6)
        };
        var splitterInitialized = false;
        void ApplySafeSplitterLayout()
        {
            if (split.IsDisposed || split.Width < 500)
                return;

            const int targetPanel1Min = 140;
            const int targetPanel2Min = 260;
            var requiredWidth = targetPanel1Min + targetPanel2Min + split.SplitterWidth + 20;
            if (split.Width < requiredWidth)
                return;

            if (split.Panel1MinSize != targetPanel1Min)
                split.Panel1MinSize = targetPanel1Min;
            if (split.Panel2MinSize != targetPanel2Min)
                split.Panel2MinSize = targetPanel2Min;

            if (!splitterInitialized)
            {
                var maxDist = split.Width - split.Panel2MinSize - split.SplitterWidth;
                split.SplitterDistance = Math.Clamp(265, split.Panel1MinSize, maxDist);
                splitterInitialized = true;
            }
        }
        Load += (_, _) => ApplySafeSplitterLayout();
        split.SizeChanged += (_, _) => ApplySafeSplitterLayout();

        var grpHosts = new GroupBox
        {
            Text = "已檢測主機 / MX 清單",
            Dock = DockStyle.Fill,
            Padding = new Padding(6)
        };
        _lstHosts = new ListBox
        {
            Dock = DockStyle.Fill,
            IntegralHeight = false,
            HorizontalScrollbar = true,
            Font = new Font("Microsoft JhengHei UI", 9.5f)
        };
        _lstHosts.SelectedIndexChanged += OnSelectedHostChanged;
        grpHosts.Controls.Add(_lstHosts);
        split.Panel1.Controls.Add(grpHosts);

        var rightLayout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 2
        };
        rightLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        rightLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 52f));
        rightLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));

        _lblHostBanner = new Label
        {
            Dock = DockStyle.Fill,
            AutoSize = false,
            TextAlign = ContentAlignment.MiddleLeft,
            Padding = new Padding(10, 4, 10, 4),
            Margin = new Padding(0, 0, 0, 6),
            BackColor = SystemColors.Info,
            BorderStyle = BorderStyle.FixedSingle,
            Text = "尚未執行檢測。請輸入網域（如 nicer.com.tw）或 IP（如 220.134.220.102）後點擊「開始診斷」。"
        };

        _innerTabs = new TabControl { Dock = DockStyle.Fill };

        // Inner Tab 1: Findings
        var tabFindings = new TabPage("診斷結論與根因");
        _gridFindings = CreateStandardGrid();
        _gridFindings.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "等級", FillWeight = 10 });
        _gridFindings.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "責任方向", FillWeight = 14 });
        _gridFindings.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "問題標題", FillWeight = 24 });
        _gridFindings.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "詳細原因", FillWeight = 26 });
        _gridFindings.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "建議處置", FillWeight = 26 });
        tabFindings.Controls.Add(_gridFindings);

        // Inner Tab 2: Raw TLS Matrix + SNI
        var tabTls = new TabPage("TLS 版本與 SNI 矩陣");
        var tlsLayout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2, Padding = new Padding(4) };
        tlsLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        tlsLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
        tlsLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 48f));

        _gridTlsMatrix = CreateStandardGrid();
        _gridTlsMatrix.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "測試版本", FillWeight = 9 });
        _gridTlsMatrix.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "SNI 主機名", FillWeight = 14 });
        _gridTlsMatrix.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "結果", FillWeight = 7 });
        _gridTlsMatrix.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "協商版本", FillWeight = 9 });
        _gridTlsMatrix.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "Cipher Suite", FillWeight = 24 });
        _gridTlsMatrix.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "強度", FillWeight = 8 });
        _gridTlsMatrix.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "Alert / 錯誤訊息", FillWeight = 29 });

        _lblSniNote = new Label
        {
            Dock = DockStyle.Fill,
            AutoSize = false,
            TextAlign = ContentAlignment.MiddleLeft,
            Padding = new Padding(8, 4, 8, 4),
            Margin = new Padding(0, 6, 0, 0),
            BorderStyle = BorderStyle.FixedSingle,
            BackColor = SystemColors.Window,
            Text = "SNI 開／關比對結果將於診斷完成後顯示於此。"
        };
        tlsLayout.Controls.Add(_gridTlsMatrix, 0, 0);
        tlsLayout.Controls.Add(_lblSniNote, 0, 1);
        tabTls.Controls.Add(tlsLayout);

        // Inner Tab 3: Certificate
        var tabCert = new TabPage("憑證鏈詳情");
        _txtCertDetails = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Both,
            WordWrap = false,
            Font = new Font("Consolas", 9.5f),
            BackColor = SystemColors.Window
        };
        tabCert.Controls.Add(_txtCertDetails);

        // Inner Tab 4: Raw SMTP Transcript
        var tabTranscript = new TabPage("原始 SMTP 交握紀錄");
        _txtTranscript = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Both,
            WordWrap = false,
            Font = new Font("Consolas", 9.5f),
            BackColor = SystemColors.Window
        };
        tabTranscript.Controls.Add(_txtTranscript);

        _innerTabs.TabPages.AddRange([tabFindings, tabTls, tabCert, tabTranscript]);

        rightLayout.Controls.Add(_lblHostBanner, 0, 0);
        rightLayout.Controls.Add(_innerTabs, 0, 1);
        split.Panel2.Controls.Add(rightLayout);

        // --- Bottom Export Toolbar ---
        var exportBar = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            FlowDirection = FlowDirection.RightToLeft,
            Padding = new Padding(0, 2, 0, 0)
        };
        _btnCopyItTemplate = new Button { Text = "複製 IT 回報範本（中英對照）", Width = 205, Height = 28, Enabled = false };
        _btnCopyItTemplate.Click += OnCopyItTemplate;
        _btnExportJson = new Button { Text = "匯出 JSON", Width = 100, Height = 28, Enabled = false };
        _btnExportJson.Click += OnExportJson;
        _btnExportHtml = new Button { Text = "匯出 HTML 報告", Width = 128, Height = 28, Enabled = false };
        _btnExportHtml.Click += OnExportHtml;
        exportBar.Controls.AddRange([_btnCopyItTemplate, _btnExportJson, _btnExportHtml]);

        root.Controls.Add(grpConfig, 0, 0);
        root.Controls.Add(split, 0, 1);
        root.Controls.Add(exportBar, 0, 2);
        Controls.Add(root);
        ResumeLayout(false);
        PerformLayout();
    }

    internal void SelectResultSubTab(int index)
    {
        if (index >= 0 && index < _innerTabs.TabPages.Count)
            _innerTabs.SelectedIndex = index;
    }

    public async Task RunTargetFromExternalAsync(string target, int port = 25)
    {
        _txtTarget.Text = target;
        _syncingPort = true;
        _numPort.Value = Math.Clamp(port, 1, 65535);
        _cboModePort.SelectedIndex = port == 465 ? 2 : port == 587 ? 1 : port == 25 ? 0 : 3;
        _syncingPort = false;
        await StartDiagnosticAsync();
    }

    public void LoadReport(SmtpDiagnosticReport report)
    {
        _currentReport = report;
        _txtTarget.Text = report.Request.TargetInput;
        RenderReport(report);
    }

    private async Task StartDiagnosticAsync()
    {
        var target = _txtTarget.Text.Trim();
        if (string.IsNullOrEmpty(target))
        {
            MessageBox.Show(this, "請先輸入要診斷的網域、主機名稱或 IP 位址。", "輸入提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
            _txtTarget.Focus();
            return;
        }

        var mode = _cboModePort.SelectedIndex is 2 or 4
            ? SmtpConnectionMode.ImplicitTls
            : SmtpConnectionMode.StartTls;

        string? customDns = null;
        var dnsText = _cboDns.Text.Trim();
        if (!string.IsNullOrEmpty(dnsText) && !dnsText.StartsWith("系統", StringComparison.Ordinal))
        {
            customDns = dnsText.Split(' ', 2)[0];
        }

        var request = new SmtpDiagnosticRequest
        {
            TargetInput = target,
            Port = (int)_numPort.Value,
            Mode = mode,
            DnsServer = customDns,
            EhloHostName = string.IsNullOrWhiteSpace(_txtEhlo.Text) ? "diagnostic.local" : _txtEhlo.Text.Trim(),
            TimeoutSeconds = (int)_numTimeout.Value,
            TestAllMxRecords = _chkResolveMx.Checked,
            RunSniComparison = _chkSniCompare.Checked
        };

        _cts?.Dispose();
        _cts = new CancellationTokenSource();
        ToggleBusy(true);
        _setStatus("正在啟動 SMTP / TLS 雙引擎診斷…");

        try
        {
            var progress = new Progress<string>(msg => _setStatus(msg));
            var report = await _engine.RunDiagnosticAsync(request, progress, _cts.Token);
            _currentReport = report;
            RenderReport(report);

            try
            {
                _historyStore.AddDiagnostic(report);
                HistoryUpdated?.Invoke(this, EventArgs.Empty);
            }
            catch
            {
                // Non-fatal history write issue
            }

            _setStatus($"診斷完成：{report.SummaryZh}");
        }
        catch (OperationCanceledException)
        {
            _setStatus("診斷已取消。");
        }
        catch (Exception ex)
        {
            _setStatus($"診斷錯誤：{ex.Message}");
            MessageBox.Show(this, $"執行診斷時發生錯誤：\r\n{ex.Message}", "診斷失敗", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            ToggleBusy(false);
        }
    }

    private void RenderReport(SmtpDiagnosticReport report)
    {
        _lstHosts.Items.Clear();
        foreach (var h in report.HostResults)
        {
            var tag = h.OverallStatus switch
            {
                DiagnosticStatus.Healthy => "[正常]",
                DiagnosticStatus.Warning => "[警告]",
                _ => "[失敗]"
            };
            var mxPart = h.MxPreference.HasValue ? $"MX:{h.MxPreference} " : string.Empty;
            var ipPart = h.ResolvedIp == h.TargetHost ? string.Empty : $" ({h.ResolvedIp})";
            _lstHosts.Items.Add($"{tag} {mxPart}{h.TargetHost}{ipPart}");
        }

        _btnExportHtml.Enabled = report.HostResults.Count > 0;
        _btnExportJson.Enabled = report.HostResults.Count > 0;
        _btnCopyItTemplate.Enabled = report.HostResults.Count > 0;

        if (_lstHosts.Items.Count > 0)
        {
            _lstHosts.SelectedIndex = 0;
        }
        else
        {
            _lblHostBanner.Text = report.SummaryZh;
            _lblHostBanner.BackColor = Color.FromArgb(255, 232, 230);
        }
    }

    private void OnSelectedHostChanged(object? sender, EventArgs e)
    {
        if (_currentReport is null || _lstHosts.SelectedIndex < 0 || _lstHosts.SelectedIndex >= _currentReport.HostResults.Count)
            return;

        var h = _currentReport.HostResults[_lstHosts.SelectedIndex];
        _lblHostBanner.Text =
            $"主機：{h.TargetHost} ({h.ResolvedIp}:{h.Port} / {h.Mode})  ｜  狀態：{h.OverallStatus}  ｜  耗時：{h.DurationMs} ms  ｜  DNS：{_currentReport.DnsServerUsed}\r\n" +
            $"Schannel 實測：{(h.SchannelNegotiationSucceeded ? $"{h.SchannelNegotiatedProtocol} / {h.SchannelCipherSuite}" : $"失敗 — {h.SchannelErrorMessage ?? "未進入 TLS 階段"}")}";
        _lblHostBanner.BackColor = h.OverallStatus switch
        {
            DiagnosticStatus.Healthy => Color.FromArgb(223, 246, 221),
            DiagnosticStatus.Warning => Color.FromArgb(255, 244, 206),
            _ => Color.FromArgb(253, 231, 233)
        };

        // Findings grid
        _gridFindings.Rows.Clear();
        foreach (var f in h.Findings)
        {
            var idx = _gridFindings.Rows.Add(f.Severity.ToString(), f.ResponsibleParty, f.TitleZh, f.DetailZh, f.RecommendationZh);
            _gridFindings.Rows[idx].Cells[0].Style.ForeColor = f.Severity switch
            {
                FindingSeverity.Critical => Color.FromArgb(168, 0, 0),
                FindingSeverity.Warning => Color.FromArgb(146, 92, 0),
                FindingSeverity.Ok => Color.FromArgb(16, 124, 65),
                _ => SystemColors.ControlText
            };
        }

        // TLS matrix
        _gridTlsMatrix.Rows.Clear();
        foreach (var p in h.RawTlsProbes)
        {
            var idx = _gridTlsMatrix.Rows.Add(
                p.ProtocolName,
                p.WithSni ? (p.SniHostName ?? "-") : "(不帶 SNI)",
                p.Succeeded ? "支援" : "失敗",
                p.NegotiatedVersion ?? "-",
                p.CipherSuiteName is null ? "-" : $"{p.CipherSuiteName} ({p.CipherSuiteHex})",
                p.CipherStrength,
                p.ErrorMessage ?? "無");
            _gridTlsMatrix.Rows[idx].Cells[2].Style.ForeColor = p.Succeeded
                ? Color.FromArgb(16, 124, 65)
                : Color.FromArgb(168, 0, 0);
        }

        _lblSniNote.Text = h.SniComparison is not null
            ? $"SNI 開／關比對（{h.SniComparison.TestedHostName}）：{h.SniComparison.AnalysisZh}"
            : "SNI 比對：目標為純 IP 位址（RFC 6066 不應發送 IP 作為 SNI）或未啟用 SNI 比對。";

        // Certificate details
        if (h.Certificate.Available)
        {
            var c = h.Certificate;
            var sb = new StringBuilder();
            sb.AppendLine($"主體 (Subject)      : {c.Subject}");
            sb.AppendLine($"簽發者 (Issuer)     : {c.Issuer}");
            sb.AppendLine($"序號 (Serial)       : {c.SerialNumber}");
            sb.AppendLine($"指紋 (Thumbprint)   : {c.Thumbprint}");
            sb.AppendLine($"生效時間 (UTC)      : {c.NotBeforeUtc:yyyy-MM-dd HH:mm:ss}");
            sb.AppendLine($"到期時間 (UTC)      : {c.NotAfterUtc:yyyy-MM-dd HH:mm:ss}  (剩餘 {c.DaysRemaining} 天)");
            sb.AppendLine($"自簽憑證            : {(c.IsSelfSigned ? "是" : "否")}");
            sb.AppendLine($"公鑰 / 金鑰長度     : {c.PublicKeyAlgorithm} / {c.PublicKeyBits} bits");
            sb.AppendLine($"簽章演算法          : {c.SignatureAlgorithm}");
            sb.AppendLine($"主機名稱比對        : {(c.HostnameMatched == true ? "相符" : c.HostnameMatched == false ? "不相符" : "未比對")}");
            sb.AppendLine($"SAN 清單            : {(c.SubjectAlternativeNames.Count > 0 ? string.Join(", ", c.SubjectAlternativeNames) : "(無)")}");
            sb.AppendLine($"憑證鏈驗證          : {(c.ChainValid ? "有效 (Valid)" : "異常")}");
            if (c.ChainStatusMessages.Count > 0)
            {
                sb.AppendLine("憑證鏈狀態訊息      :");
                foreach (var m in c.ChainStatusMessages) sb.AppendLine("  - " + m);
            }
            if (c.ChainSubjects.Count > 0)
            {
                sb.AppendLine("憑證鏈階層          :");
                for (var i = 0; i < c.ChainSubjects.Count; i++) sb.AppendLine($"  [{i}] {c.ChainSubjects[i]}");
            }
            if (c.Warnings.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine("風險與警告          :");
                foreach (var w in c.Warnings) sb.AppendLine("  ⚠ " + w);
            }
            _txtCertDetails.Text = sb.ToString();
        }
        else
        {
            _txtCertDetails.Text = "此次連線未取得伺服器 X.509 憑證（可能於 TCP / STARTTLS / TLS 握手階段即已中斷）。";
        }

        // Raw transcript
        var ts = new StringBuilder();
        foreach (var entry in h.Transcript)
        {
            ts.AppendLine($"[{entry.TimestampUtc.ToLocalTime():HH:mm:ss.fff}] [{entry.Direction,-6}] {entry.Phase,-14} | {entry.Message}");
        }
        _txtTranscript.Text = ts.ToString();
    }

    private void OnModeChanged(object? sender, EventArgs e)
    {
        if (_syncingPort) return;
        _syncingPort = true;
        _numPort.Value = _cboModePort.SelectedIndex switch
        {
            0 => 25,
            1 => 587,
            2 => 465,
            _ => _numPort.Value
        };
        _syncingPort = false;
    }

    private void OnPortChanged(object? sender, EventArgs e)
    {
        if (_syncingPort) return;
        _syncingPort = true;
        if (_numPort.Value == 25) _cboModePort.SelectedIndex = 0;
        else if (_numPort.Value == 587) _cboModePort.SelectedIndex = 1;
        else if (_numPort.Value == 465) _cboModePort.SelectedIndex = 2;
        else if (_cboModePort.SelectedIndex is 0 or 1 or 2) _cboModePort.SelectedIndex = 3;
        _syncingPort = false;
    }

    private void OnShowSchannel(object? sender, EventArgs e)
    {
        var policy = _schannelInspector.Inspect();
        using var dlg = new SchannelDialog(policy, _getIcon());
        dlg.ShowDialog(this);
    }

    private void OnExportHtml(object? sender, EventArgs e)
    {
        if (_currentReport is null) return;
        using var dlg = new SaveFileDialog
        {
            Filter = "HTML 報告 (*.html)|*.html",
            FileName = $"smtp-tls-report-{SanitizeFileName(_currentReport.Request.TargetInput)}-{DateTime.Now:yyyyMMdd-HHmmss}.html"
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        File.WriteAllText(dlg.FileName, ReportGenerator.GenerateDiagnosticHtml(_currentReport), Encoding.UTF8);
        _setStatus($"已匯出 HTML 報告：{dlg.FileName}");
    }

    private void OnExportJson(object? sender, EventArgs e)
    {
        if (_currentReport is null) return;
        using var dlg = new SaveFileDialog
        {
            Filter = "JSON 資料 (*.json)|*.json",
            FileName = $"smtp-tls-report-{SanitizeFileName(_currentReport.Request.TargetInput)}-{DateTime.Now:yyyyMMdd-HHmmss}.json"
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        File.WriteAllText(dlg.FileName, ReportGenerator.GenerateJson(_currentReport), Encoding.UTF8);
        _setStatus($"已匯出 JSON 檔案：{dlg.FileName}");
    }

    private void OnCopyItTemplate(object? sender, EventArgs e)
    {
        if (_currentReport is null) return;
        try
        {
            var text = ReportGenerator.GenerateBilingualItEscalationTemplate(_currentReport, null);
            Clipboard.SetText(text);
            _setStatus("已複製中英對照 IT 回報範本至剪貼簿。");
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"無法存取剪貼簿：\r\n{ex.Message}", "複製失敗", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private void ToggleBusy(bool busy)
    {
        _btnStart.Enabled = !busy;
        _btnCancel.Enabled = busy;
        _progress.Visible = busy;
    }

    private static Label MakeFieldLabel(string text) => new()
    {
        Text = text,
        AutoSize = true,
        Anchor = AnchorStyles.Left,
        Margin = new Padding(4, 6, 4, 4)
    };

    private static DataGridView CreateStandardGrid() => new()
    {
        Dock = DockStyle.Fill,
        AllowUserToAddRows = false,
        AllowUserToDeleteRows = false,
        ReadOnly = true,
        RowHeadersVisible = false,
        SelectionMode = DataGridViewSelectionMode.FullRowSelect,
        AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
        AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells,
        DefaultCellStyle = { WrapMode = DataGridViewTriState.True },
        BackgroundColor = SystemColors.Window,
        BorderStyle = BorderStyle.Fixed3D
    };

    private static string SanitizeFileName(string name)
    {
        var invalid = Path.GetInvalidFileNameChars();
        return new string(name.Select(c => invalid.Contains(c) ? '_' : c).ToArray());
    }
}
