using System.Diagnostics;
using System.Text;
using SmtpTlsAnalyzer.Core.Models;
using SmtpTlsAnalyzer.Core.Reporting;

namespace SmtpTlsAnalyzer.App.UI;

public sealed class HistoryTab : UserControl
{
    private readonly HistoryStore _historyStore;
    private readonly Action<DiagnosticHistoryEntry> _loadEntry;
    private readonly Action<string> _setStatus;

    private readonly DataGridView _grid;
    private readonly TextBox _txtCompareOutput;
    private List<DiagnosticHistoryEntry> _entries = [];

    public HistoryTab(
        HistoryStore historyStore,
        Action<DiagnosticHistoryEntry> loadEntry,
        Action<string> setStatus)
    {
        _historyStore = historyStore;
        _loadEntry = loadEntry;
        _setStatus = setStatus;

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
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 60f));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 40f));

        var toolbar = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 6)
        };
        var btnRefresh = new Button { Text = "重新整理", Width = 92, Height = 28 };
        btnRefresh.Click += (_, _) => ReloadHistory();

        var btnLoad = new Button { Text = "載入檢視", Width = 92, Height = 28 };
        btnLoad.Click += OnLoadSelected;

        var btnCompare = new Button { Text = "比對選取兩筆紀錄（修復前後差異）", Width = 235, Height = 28, Font = new Font(Font, FontStyle.Bold) };
        btnCompare.Click += OnCompareSelected;

        var btnDelete = new Button { Text = "刪除選取", Width = 88, Height = 28 };
        btnDelete.Click += OnDeleteSelected;

        var btnClear = new Button { Text = "清空紀錄", Width = 88, Height = 28 };
        btnClear.Click += OnClearAll;

        var btnOpenFolder = new Button { Text = "開啟紀錄資料夾", Width = 122, Height = 28 };
        btnOpenFolder.Click += OnOpenFolder;

        toolbar.Controls.AddRange([btnRefresh, btnLoad, btnCompare, btnDelete, btnClear, btnOpenFolder]);

        _grid = new DataGridView
        {
            Dock = DockStyle.Fill,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            ReadOnly = true,
            RowHeadersVisible = false,
            MultiSelect = true,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = SystemColors.Window,
            BorderStyle = BorderStyle.Fixed3D
        };
        _grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "檢測時間", FillWeight = 20 });
        _grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "類型", FillWeight = 14 });
        _grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "目標 / 代碼", FillWeight = 22 });
        _grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "狀態", FillWeight = 12 });
        _grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "摘要", FillWeight = 48 });
        _grid.DoubleClick += OnLoadSelected;

        var grpDiff = new GroupBox
        {
            Text = "紀錄摘要／修復前後比對結果（按住 Ctrl 點選兩筆紀錄後按「比對選取兩筆紀錄」）",
            Dock = DockStyle.Fill,
            Padding = new Padding(8)
        };
        _txtCompareOutput = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            Font = new Font("Consolas", 9.5f),
            BackColor = SystemColors.Window
        };
        grpDiff.Controls.Add(_txtCompareOutput);

        root.Controls.Add(toolbar, 0, 0);
        root.Controls.Add(_grid, 0, 1);
        root.Controls.Add(grpDiff, 0, 2);
        Controls.Add(root);

        ReloadHistory();
    }

    public void ReloadHistory()
    {
        _entries = _historyStore.LoadAll();
        _grid.Rows.Clear();
        foreach (var entry in _entries)
        {
            _grid.Rows.Add(
                entry.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"),
                entry.Kind == HistoryEntryKind.LiveProbe ? "即時診斷" : "錯誤分析",
                entry.TargetLabel,
                entry.OverallStatus,
                entry.SummaryZh);
        }

        _txtCompareOutput.Text = _entries.Count == 0
            ? $"尚無歷史紀錄。執行診斷或分析後將自動保存至：{_historyStore.HistoryFilePath}"
            : $"共載入 {_entries.Count} 筆本機歷史紀錄。儲存位置：{_historyStore.HistoryFilePath}";
    }

    internal void LoadDemoEntriesAndCompare(DiagnosticHistoryEntry before, DiagnosticHistoryEntry after)
    {
        _entries = [after, before];
        _grid.Rows.Clear();
        foreach (var entry in _entries)
        {
            _grid.Rows.Add(
                entry.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"),
                entry.Kind == HistoryEntryKind.LiveProbe ? "即時診斷" : "錯誤分析",
                entry.TargetLabel,
                entry.OverallStatus,
                entry.SummaryZh);
        }

        _grid.ClearSelection();
        if (_grid.Rows.Count >= 2)
        {
            _grid.Rows[0].Selected = true;
            _grid.Rows[1].Selected = true;
            OnCompareSelected(null, EventArgs.Empty);
        }
    }

    private void OnLoadSelected(object? sender, EventArgs e)
    {
        if (_grid.SelectedRows.Count == 0) return;
        var idx = _grid.SelectedRows[0].Index;
        if (idx < 0 || idx >= _entries.Count) return;
        _loadEntry(_entries[idx]);
    }

    private void OnCompareSelected(object? sender, EventArgs e)
    {
        if (_grid.SelectedRows.Count != 2)
        {
            MessageBox.Show(this, "請按住 Ctrl 鍵精準選取 2 筆紀錄進行前後比對。", "比對提示", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        var idxA = _grid.SelectedRows[0].Index;
        var idxB = _grid.SelectedRows[1].Index;
        if (idxA < 0 || idxA >= _entries.Count || idxB < 0 || idxB >= _entries.Count)
            return;

        var diff = HistoryStore.Compare(_entries[idxA], _entries[idxB]);
        var sb = new StringBuilder();
        sb.AppendLine($"【比對結論】{diff.HeadlineZh}");
        sb.AppendLine($"  較早 (Before)：{diff.BeforeEntry.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}  {diff.BeforeEntry.TargetLabel}");
        sb.AppendLine($"  較晚 (After) ：{diff.AfterEntry.TimestampUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}  {diff.AfterEntry.TargetLabel}");
        sb.AppendLine(new string('─', 78));
        foreach (var item in diff.Items)
        {
            var marker = item.ChangeType switch
            {
                DiffChangeType.Improved => "[改善]",
                DiffChangeType.Regressed => "[退化]",
                DiffChangeType.Changed => "[變更]",
                _ => "[相同]"
            };
            sb.AppendLine($"{marker} {item.Field,-22} | Before: {item.BeforeValue,-16} -> After: {item.AfterValue}");
        }

        _txtCompareOutput.Text = sb.ToString();
        _setStatus(diff.HeadlineZh);
    }

    private void OnDeleteSelected(object? sender, EventArgs e)
    {
        if (_grid.SelectedRows.Count == 0) return;
        var ids = _grid.SelectedRows.Cast<DataGridViewRow>()
            .Where(r => r.Index >= 0 && r.Index < _entries.Count)
            .Select(r => _entries[r.Index].Id)
            .ToList();
        if (ids.Count == 0) return;
        _historyStore.Delete(ids);
        ReloadHistory();
        _setStatus($"已刪除 {ids.Count} 筆歷史紀錄。");
    }

    private void OnClearAll(object? sender, EventArgs e)
    {
        if (_entries.Count == 0) return;
        if (MessageBox.Show(this, "確定要清空所有本機歷史檢測紀錄嗎？", "確認清空", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
            return;
        _historyStore.Clear();
        ReloadHistory();
        _setStatus("已清空歷史紀錄。");
    }

    private void OnOpenFolder(object? sender, EventArgs e)
    {
        try
        {
            Directory.CreateDirectory(_historyStore.StorageDirectory);
            Process.Start(new ProcessStartInfo("explorer.exe", _historyStore.StorageDirectory) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"無法開啟資料夾：{ex.Message}", "錯誤", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}
