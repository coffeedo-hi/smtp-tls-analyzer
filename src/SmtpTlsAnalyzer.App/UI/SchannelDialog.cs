using SmtpTlsAnalyzer.Core.Models;

namespace SmtpTlsAnalyzer.App.UI;

/// <summary>
/// Read-only modal dialog showing local Windows 10/11 Schannel TLS client policies.
/// </summary>
public sealed class SchannelDialog : Form
{
    public SchannelDialog(SchannelPolicyReport report, Icon? appIcon)
    {
        Text = "本機 Windows Schannel TLS 政策（唯讀檢查）";
        Size = new Size(920, 490);
        MinimumSize = new Size(760, 400);
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.Sizable;
        MaximizeBox = false;
        MinimizeBox = false;
        Font = new Font("Microsoft JhengHei UI", 9.5f);
        BackColor = SystemColors.Control;
        if (appIcon is not null)
            Icon = appIcon;

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(12),
            ColumnCount = 1,
            RowCount = 4
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 50f));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 62f));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 38f));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 42f));

        var lblHeader = new Label
        {
            AutoSize = false,
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft,
            Margin = new Padding(0, 0, 0, 6),
            Text = $"作業系統：{report.OsVersionDescription}\r\n讀取路徑：HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\<TLS>\\Client（僅唯讀檢視，不會修改登錄檔）"
        };

        var grid = new DataGridView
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
        grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "協定版本", FillWeight = 12 });
        grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "Enabled", FillWeight = 13 });
        grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "DisabledByDefault", FillWeight = 17 });
        grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "實際生效狀態", FillWeight = 24 });
        grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "備註說明", FillWeight = 34 });

        foreach (var p in report.Protocols)
        {
            grid.Rows.Add(
                p.ProtocolName,
                p.ClientEnabled.HasValue ? (p.ClientEnabled.Value ? "1 (啟用)" : "0 (停用)") : "未設定 (預設)",
                p.ClientDisabledByDefault.HasValue ? (p.ClientDisabledByDefault.Value ? "1 (預設停用)" : "0 (預設啟用)") : "未設定 (預設)",
                p.EffectiveStatusZh,
                p.NotesZh);
        }

        var warningsBox = new GroupBox
        {
            Text = "注意事項與系統提醒",
            Dock = DockStyle.Fill,
            Padding = new Padding(8)
        };
        var txtWarnings = new TextBox
        {
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Vertical,
            Dock = DockStyle.Fill,
            BackColor = SystemColors.Window,
            Text = report.Warnings.Count > 0
                ? string.Join(Environment.NewLine + Environment.NewLine, report.Warnings.Select(w => "• " + w))
                : "• 目前未偵測到異常的本機 Schannel 用戶端停用設定。\r\n\r\n提醒：Windows 10 (Build < 22000) 預設不支援 Schannel TLS 1.3；若要確認對方伺服器是否支援 TLS 1.3，請參考主視窗的「原生 TLS 版本探針」結果。"
        };
        warningsBox.Controls.Add(txtWarnings);

        var btnPanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.RightToLeft,
            Padding = new Padding(0, 6, 0, 0)
        };
        var btnClose = new Button
        {
            Text = "關閉",
            Width = 96,
            Height = 30,
            DialogResult = DialogResult.OK
        };
        btnPanel.Controls.Add(btnClose);
        AcceptButton = btnClose;

        layout.Controls.Add(lblHeader, 0, 0);
        layout.Controls.Add(grid, 0, 1);
        layout.Controls.Add(warningsBox, 0, 2);
        layout.Controls.Add(btnPanel, 0, 3);
        Controls.Add(layout);
    }
}
