using System.Text;
using SmtpTlsAnalyzer.Core.ErrorAnalysis;
using SmtpTlsAnalyzer.Core.Models;
using SmtpTlsAnalyzer.Core.Reporting;

namespace SmtpTlsAnalyzer.App.UI;

public sealed class ErrorAnalyzerTab : UserControl
{
    private readonly HistoryStore _historyStore;
    private readonly Action<string> _setStatus;
    private readonly Action<string> _sendToLiveProbe;

    private readonly TextBox _txtInput;
    private readonly Label _lblTargetInfo;
    private readonly TextBox _txtDiscrepancies;
    private readonly DataGridView _gridLayers;
    private readonly TextBox _txtRecommendations;
    private readonly Button _btnJumpLive;
    private readonly Button _btnExportHtml;
    private readonly Button _btnExportJson;
    private readonly Button _btnCopyItTemplate;

    private SmtpErrorAnalysisResult? _currentAnalysis;

    public event EventHandler? HistoryUpdated;

    public ErrorAnalyzerTab(
        HistoryStore historyStore,
        Action<string> setStatus,
        Action<string> sendToLiveProbe)
    {
        _historyStore = historyStore;
        _setStatus = setStatus;
        _sendToLiveProbe = sendToLiveProbe;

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
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 26f));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 74f));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        // --- Input Group ---
        var grpInput = new GroupBox
        {
            Text = "貼上退信／SMTP 錯誤全文，或匯入 .eml 退信檔／.log 日誌檔",
            Dock = DockStyle.Fill,
            Padding = new Padding(8)
        };
        var inputLayout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2 };
        inputLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        inputLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
        inputLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        _txtInput = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ScrollBars = ScrollBars.Vertical,
            Font = new Font("Consolas", 9.5f),
            Text = SmtpErrorAnalyzer.DefaultNicerSampleText
        };

        var btnBar = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, Padding = new Padding(0, 6, 0, 0) };
        var btnAnalyze = new Button { Text = "分析錯誤", Width = 100, Height = 28, Font = new Font(Font, FontStyle.Bold) };
        btnAnalyze.Click += (_, _) => RunAnalysis("RawText", null, saveHistory: true);

        var btnSample = new Button { Text = "載入 nicer.com.tw 範例", Width = 165, Height = 28 };
        btnSample.Click += (_, _) =>
        {
            _txtInput.Text = SmtpErrorAnalyzer.DefaultNicerSampleText;
            RunAnalysis("RawText", null, saveHistory: false);
        };

        var btnImport = new Button { Text = "匯入 .eml / .log / .txt 檔", Width = 165, Height = 28 };
        btnImport.Click += OnImportFile;

        var btnClear = new Button { Text = "清空", Width = 72, Height = 28 };
        btnClear.Click += (_, _) => _txtInput.Clear();

        _btnJumpLive = new Button { Text = "一鍵帶入即時連線診斷 →", Width = 185, Height = 28, Enabled = false, Margin = new Padding(14, 3, 0, 0) };
        _btnJumpLive.Click += OnJumpToLiveProbe;

        btnBar.Controls.AddRange([btnAnalyze, btnSample, btnImport, btnClear, _btnJumpLive]);
        inputLayout.Controls.Add(_txtInput, 0, 0);
        inputLayout.Controls.Add(btnBar, 0, 1);
        grpInput.Controls.Add(inputLayout);

        // --- Output Group ---
        var grpOutput = new GroupBox
        {
            Text = "三層獨立拆解分析（嚴格區分 SMTP 回應碼、增強狀態碼與內文語意）",
            Dock = DockStyle.Fill,
            Padding = new Padding(8)
        };
        var outLayout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4 };
        outLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        outLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 52f));
        outLayout.RowStyles.Add(new RowStyle(SizeType.Absolute, 112f));
        outLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 60f));
        outLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 40f));

        _lblTargetInfo = new Label
        {
            Dock = DockStyle.Fill,
            AutoSize = false,
            TextAlign = ContentAlignment.MiddleLeft,
            Padding = new Padding(8, 4, 8, 4),
            Margin = new Padding(0, 0, 0, 6),
            BorderStyle = BorderStyle.FixedSingle,
            BackColor = SystemColors.Info,
            Text = "尚未執行分析。"
        };

        _txtDiscrepancies = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            BackColor = Color.FromArgb(255, 248, 225),
            Margin = new Padding(0, 0, 0, 6)
        };

        _gridLayers = new DataGridView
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
            BorderStyle = BorderStyle.Fixed3D,
            Margin = new Padding(0, 0, 0, 6)
        };
        _gridLayers.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "拆解層級", FillWeight = 18 });
        _gridLayers.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "代碼 / 關鍵詞", FillWeight = 14 });
        _gridLayers.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "分類 / 標準標題", FillWeight = 22 });
        _gridLayers.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "獨立技術意義與說明", FillWeight = 46 });

        _txtRecommendations = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            BackColor = SystemColors.Window
        };

        outLayout.Controls.Add(_lblTargetInfo, 0, 0);
        outLayout.Controls.Add(_txtDiscrepancies, 0, 1);
        outLayout.Controls.Add(_gridLayers, 0, 2);
        outLayout.Controls.Add(_txtRecommendations, 0, 3);
        grpOutput.Controls.Add(outLayout);

        // --- Bottom Export Bar ---
        var exportBar = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            FlowDirection = FlowDirection.RightToLeft,
            Padding = new Padding(0, 4, 0, 0)
        };
        _btnCopyItTemplate = new Button { Text = "複製 IT 回報範本（中英對照）", Width = 205, Height = 28, Enabled = false };
        _btnCopyItTemplate.Click += OnCopyItTemplate;
        _btnExportJson = new Button { Text = "匯出 JSON", Width = 100, Height = 28, Enabled = false };
        _btnExportJson.Click += OnExportJson;
        _btnExportHtml = new Button { Text = "匯出 HTML 報告", Width = 128, Height = 28, Enabled = false };
        _btnExportHtml.Click += OnExportHtml;
        exportBar.Controls.AddRange([_btnCopyItTemplate, _btnExportJson, _btnExportHtml]);

        root.Controls.Add(grpInput, 0, 0);
        root.Controls.Add(grpOutput, 0, 1);
        root.Controls.Add(exportBar, 0, 2);
        Controls.Add(root);
        ResumeLayout(false);
        PerformLayout();

        // Pre-analyze the default nicer.com.tw sample on startup (without polluting history)
        RunAnalysis("RawText", null, saveHistory: false);
    }

    public void LoadAnalysis(SmtpErrorAnalysisResult analysis)
    {
        _txtInput.Text = analysis.RawInput;
        _currentAnalysis = analysis;
        RenderAnalysis(analysis);
    }

    private void RunAnalysis(string sourceFormat, IReadOnlyList<string>? extractedLines, bool saveHistory)
    {
        var text = _txtInput.Text.Trim();
        if (string.IsNullOrEmpty(text))
        {
            MessageBox.Show(this, "請先貼上 SMTP 錯誤訊息或匯入檔案。", "提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        var result = SmtpErrorAnalyzer.Analyze(text, sourceFormat, extractedLines);
        _currentAnalysis = result;
        RenderAnalysis(result);

        if (saveHistory)
        {
            try
            {
                _historyStore.AddErrorAnalysis(result);
                HistoryUpdated?.Invoke(this, EventArgs.Empty);
            }
            catch
            {
                // Ignore non-fatal history error
            }
        }

        _setStatus($"錯誤分析完成：{result.ExecutiveSummaryZh}");
    }

    private void RenderAnalysis(SmtpErrorAnalysisResult res)
    {
        _lblTargetInfo.Text =
            $"識別目標 IP：{res.Target.RemoteIp ?? "(未識別)"}  ｜  收件網域：{res.Target.TargetDomain ?? "(未識別)"}  ｜  主機：{res.Target.RemoteHost ?? "(未識別)"}  ｜  來源格式：{res.Target.SourceFormat}\r\n" +
            $"摘要：{res.ExecutiveSummaryZh}";

        var discSb = new StringBuilder();
        if (res.Discrepancies.Count > 0)
        {
            discSb.AppendLine("【特別注意：狀態碼層級差異與語意矛盾警示】");
            foreach (var d in res.Discrepancies)
            {
                discSb.AppendLine($"• [{d.Severity}] {d.TitleZh}");
                discSb.AppendLine($"  {d.ExplanationZh}");
            }
        }
        else
        {
            discSb.AppendLine("未偵測到狀態碼層級或語意上的明顯矛盾。");
        }
        _txtDiscrepancies.Text = discSb.ToString().TrimEnd();

        _gridLayers.Rows.Clear();
        if (res.ReplyCode is not null)
        {
            _gridLayers.Rows.Add(
                "1. SMTP 回應碼 (RFC 5321)",
                res.ReplyCode.Code,
                $"{res.ReplyCode.CategoryNameZh}\r\n{res.ReplyCode.TitleZh}",
                res.ReplyCode.DescriptionZh);
        }
        if (res.EnhancedStatus is not null)
        {
            var e = res.EnhancedStatus;
            _gridLayers.Rows.Add(
                "2. 增強狀態碼 (RFC 3463)",
                e.Code,
                $"類別 {e.ClassCode} / 主題 {e.SubjectCode} / 細項 {e.DetailCode}\r\n{e.CombinedTitleZh}",
                $"類別 {e.ClassCode}：{e.ClassNameZh}\r\n主題 {e.SubjectCode}：{e.SubjectNameZh}\r\n細項 {e.DetailCode}：{e.DetailNameZh}\r\n\r\n{e.CombinedDescriptionZh}");
        }
        foreach (var sem in res.SemanticMatches)
        {
            _gridLayers.Rows.Add(
                "3. 錯誤內文語意",
                sem.MatchedText,
                sem.CategoryZh,
                $"{sem.SummaryZh}\r\n{sem.TechnicalExplanationZh}");
        }

        var recSb = new StringBuilder();
        recSb.AppendLine("【具體排查建議】");
        foreach (var rec in res.Recommendations)
        {
            recSb.AppendLine($"▶ [{rec.Party}] {rec.TitleZh}");
            foreach (var step in rec.Steps)
                recSb.AppendLine($"   - {step}");
            recSb.AppendLine();
        }
        if (res.AllExtractedEntries.Count > 1)
        {
            recSb.AppendLine($"【自匯入檔案擷取到的其他錯誤／TLS 行數：{res.AllExtractedEntries.Count} 行】");
            foreach (var line in res.AllExtractedEntries.Take(12))
                recSb.AppendLine("  " + line);
        }
        _txtRecommendations.Text = recSb.ToString().TrimEnd();

        var hasTarget = !string.IsNullOrEmpty(res.Target.RemoteIp) || !string.IsNullOrEmpty(res.Target.TargetDomain) || !string.IsNullOrEmpty(res.Target.RemoteHost);
        _btnJumpLive.Enabled = hasTarget;
        _btnExportHtml.Enabled = true;
        _btnExportJson.Enabled = true;
        _btnCopyItTemplate.Enabled = true;
    }

    private void OnImportFile(object? sender, EventArgs e)
    {
        using var dlg = new OpenFileDialog
        {
            Filter = "退信與 SMTP 日誌檔 (*.eml;*.log;*.txt)|*.eml;*.log;*.txt|所有檔案 (*.*)|*.*"
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        try
        {
            var doc = EmlAndLogParser.ParseFile(dlg.FileName);
            _txtInput.Text = doc.ExtractedErrorText;
            RunAnalysis(doc.SourceFormat, doc.ExtractedLines, saveHistory: true);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"無法讀取檔案：\r\n{ex.Message}", "匯入失敗", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void OnJumpToLiveProbe(object? sender, EventArgs e)
    {
        if (_currentAnalysis is null) return;
        var target = _currentAnalysis.Target.RemoteIp
                     ?? _currentAnalysis.Target.TargetDomain
                     ?? _currentAnalysis.Target.RemoteHost;
        if (!string.IsNullOrEmpty(target))
        {
            _sendToLiveProbe(target);
        }
    }

    private void OnExportHtml(object? sender, EventArgs e)
    {
        if (_currentAnalysis is null) return;
        using var dlg = new SaveFileDialog
        {
            Filter = "HTML 報告 (*.html)|*.html",
            FileName = $"smtp-error-analysis-{DateTime.Now:yyyyMMdd-HHmmss}.html"
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        File.WriteAllText(dlg.FileName, ReportGenerator.GenerateErrorAnalysisHtml(_currentAnalysis), Encoding.UTF8);
        _setStatus($"已匯出 HTML 分析報告：{dlg.FileName}");
    }

    private void OnExportJson(object? sender, EventArgs e)
    {
        if (_currentAnalysis is null) return;
        using var dlg = new SaveFileDialog
        {
            Filter = "JSON 資料 (*.json)|*.json",
            FileName = $"smtp-error-analysis-{DateTime.Now:yyyyMMdd-HHmmss}.json"
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        File.WriteAllText(dlg.FileName, ReportGenerator.GenerateJson(_currentAnalysis), Encoding.UTF8);
        _setStatus($"已匯出 JSON 分析檔案：{dlg.FileName}");
    }

    private void OnCopyItTemplate(object? sender, EventArgs e)
    {
        if (_currentAnalysis is null) return;
        try
        {
            Clipboard.SetText(ReportGenerator.GenerateBilingualItEscalationTemplate(null, _currentAnalysis));
            _setStatus("已複製中英對照 IT 回報範本至剪貼簿。");
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"無法存取剪貼簿：\r\n{ex.Message}", "複製失敗", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }
}
