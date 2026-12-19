using SmtpTlsAnalyzer.App.Services;
using SmtpTlsAnalyzer.Core.Models;
using SmtpTlsAnalyzer.Core.Reporting;
using SmtpTlsAnalyzer.Core.Smtp;

namespace SmtpTlsAnalyzer.App.UI;

public sealed class MainForm : Form
{
    private readonly TabControl _tabs;
    private readonly LiveDiagnosticTab _liveTab;
    private readonly ErrorAnalyzerTab _errorTab;
    private readonly CodeDictionaryTab _dictTab;
    private readonly HistoryTab _historyTab;
    private readonly ToolStripStatusLabel _statusLabel;

    public MainForm()
    {
        Text = "SMTP TLS 診斷與錯誤分析工具 (SmtpTlsAnalyzer v1.0.1)";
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

        var statusStrip = new StatusStrip();
        _statusLabel = new ToolStripStatusLabel("就緒 — 純安全探測模式（不發送郵件、不要求帳密）")
        {
            Spring = true,
            TextAlign = ContentAlignment.MiddleLeft
        };
        statusStrip.Items.Add(_statusLabel);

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
        Controls.Add(statusStrip);
        _tabs.BringToFront();
    }

    internal (string IconSize, int TabCount, int SchannelProtocolCount) RunUiSmokeChecks()
    {
        if (Icon is null || Icon.Width <= 0 || Icon.Height <= 0)
            throw new InvalidOperationException("Application icon failed to load.");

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

        return ($"{Icon.Width}x{Icon.Height}", _tabs.TabPages.Count, policy.Protocols.Count);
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
