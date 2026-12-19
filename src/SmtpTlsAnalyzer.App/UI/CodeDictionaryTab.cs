using SmtpTlsAnalyzer.Core.ErrorAnalysis;
using SmtpTlsAnalyzer.Core.Models;

namespace SmtpTlsAnalyzer.App.UI;

public sealed class CodeDictionaryTab : UserControl
{
    private readonly TextBox _txtSearch;
    private readonly ComboBox _cboFilter;
    private readonly DataGridView _grid;
    private readonly TextBox _txtDetail;
    private List<SmtpCodeCatalogEntry> _items = [];

    public CodeDictionaryTab()
    {
        Dock = DockStyle.Fill;
        BackColor = SystemColors.Control;
        Padding = new Padding(8);

        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 4
        };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 38f));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 68f));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 32f));

        var infoBanner = new Label
        {
            Dock = DockStyle.Fill,
            AutoSize = false,
            TextAlign = ContentAlignment.MiddleLeft,
            Padding = new Padding(8, 4, 8, 4),
            Margin = new Padding(0, 0, 0, 6),
            BorderStyle = BorderStyle.FixedSingle,
            BackColor = SystemColors.Info,
            Text = "觀念提醒：3 碼 SMTP 回應碼（RFC 5321，例如 554）與增強狀態碼（RFC 3463，例如 5.4.0）屬於不同標準層級，兩者不可直接視為同一錯誤原因；查詢時請分別比對。"
        };

        var searchBar = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 6)
        };
        searchBar.Controls.Add(new Label { Text = "搜尋關鍵字或代碼：", AutoSize = true, Margin = new Padding(0, 6, 4, 0) });
        _txtSearch = new TextBox { Width = 280, PlaceholderText = "例如：554、5.4.0、TLS、4.7.5、SPF" };
        _txtSearch.TextChanged += (_, _) => RefreshList();
        searchBar.Controls.Add(_txtSearch);

        searchBar.Controls.Add(new Label { Text = "  篩選類型：", AutoSize = true, Margin = new Padding(8, 6, 4, 0) });
        _cboFilter = new ComboBox { Width = 210, DropDownStyle = ComboBoxStyle.DropDownList };
        _cboFilter.Items.AddRange(["全部代碼", "SMTP 回應碼 (3 碼)", "增強狀態碼 (X.Y.Z)"]);
        _cboFilter.SelectedIndex = 0;
        _cboFilter.SelectedIndexChanged += (_, _) => RefreshList();
        searchBar.Controls.Add(_cboFilter);

        _grid = new DataGridView
        {
            Dock = DockStyle.Fill,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            ReadOnly = true,
            RowHeadersVisible = false,
            MultiSelect = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = SystemColors.Window,
            BorderStyle = BorderStyle.Fixed3D
        };
        _grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "層級類型", FillWeight = 16 });
        _grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "代碼", FillWeight = 10 });
        _grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "分類", FillWeight = 18 });
        _grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "中文標題", FillWeight = 28 });
        _grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "英文名稱", FillWeight = 28 });

        var detailGrp = new GroupBox { Text = "狀態碼詳細說明與建議處理方式", Dock = DockStyle.Fill, Padding = new Padding(8) };
        _txtDetail = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            BackColor = SystemColors.Window
        };
        detailGrp.Controls.Add(_txtDetail);

        root.Controls.Add(infoBanner, 0, 0);
        root.Controls.Add(searchBar, 0, 1);
        root.Controls.Add(_grid, 0, 2);
        root.Controls.Add(detailGrp, 0, 3);
        Controls.Add(root);

        RefreshList();
        _grid.SelectionChanged += OnSelectionChanged;
        OnSelectionChanged(null, EventArgs.Empty);
    }

    private void RefreshList()
    {
        var filter = _cboFilter.SelectedIndex switch
        {
            1 => "ReplyCode",
            2 => "EnhancedCode",
            _ => "All"
        };
        _items = SmtpCodeCatalog.Search(_txtSearch.Text, filter);
        _grid.Rows.Clear();
        foreach (var e in _items)
        {
            _grid.Rows.Add(
                e.Kind == "ReplyCode" ? "SMTP 回應碼 (RFC 5321)" : "增強狀態碼 (RFC 3463)",
                e.Code,
                e.CategoryZh,
                e.TitleZh,
                e.TitleEn);
        }

        if (_grid.Rows.Count > 0)
            _grid.Rows[0].Selected = true;
        else
            _txtDetail.Text = "找不到符合的代碼條目。";
    }

    private void OnSelectionChanged(object? sender, EventArgs e)
    {
        if (_grid.SelectedRows.Count == 0) return;
        var idx = _grid.SelectedRows[0].Index;
        if (idx < 0 || idx >= _items.Count) return;

        var item = _items[idx];
        _txtDetail.Text =
            $"【代碼】{item.Code} — {item.TitleZh} ({item.TitleEn})\r\n" +
            $"【層級】{(item.Kind == "ReplyCode" ? "RFC 5321 3 碼 SMTP 回應碼" : "RFC 3463 / 5248 增強狀態碼 (X.Y.Z)")} ｜ {item.CategoryZh}\r\n\r\n" +
            $"【說明】{item.DescriptionZh}\r\n\r\n" +
            $"【常見原因】{item.TypicalCausesZh}\r\n\r\n" +
            $"【建議處置】{item.RecommendedActionZh}";
    }
}
