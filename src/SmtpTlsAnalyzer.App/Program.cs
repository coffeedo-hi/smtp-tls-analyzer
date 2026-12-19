using System.Runtime.InteropServices;
using System.Text;
using SmtpTlsAnalyzer.App.UI;

namespace SmtpTlsAnalyzer.App;

internal static class Program
{
    private static readonly string LogDirectory =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SmtpTlsAnalyzer");
    private static readonly string CrashLogPath = Path.Combine(LogDirectory, "crash.log");

    [STAThread]
    private static int Main(string[] args)
    {
        var smokeIndex = Array.FindIndex(args, a => string.Equals(a, "--smoke-test", StringComparison.OrdinalIgnoreCase));
        var isSmokeTest = smokeIndex >= 0;
        var smokeOutputPath = isSmokeTest && smokeIndex + 1 < args.Length
            ? args[smokeIndex + 1]
            : isSmokeTest
                ? Path.Combine(LogDirectory, "smoke-test.txt")
                : null;

        var shotIndex = Array.FindIndex(args, a => string.Equals(a, "--capture-screenshots", StringComparison.OrdinalIgnoreCase));
        var isCaptureMode = shotIndex >= 0;
        var shotDir = isCaptureMode && shotIndex + 1 < args.Length
            ? args[shotIndex + 1]
            : isCaptureMode
                ? Path.Combine(LogDirectory, "screenshots")
                : null;

        var isAutomated = isSmokeTest || isCaptureMode;
        var errorOutPath = isSmokeTest
            ? smokeOutputPath
            : isCaptureMode && !string.IsNullOrWhiteSpace(shotDir)
                ? Path.Combine(shotDir, "capture-error.txt")
                : null;

        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) => HandleFatalException(e.Exception, isAutomated, errorOutPath);
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            if (e.ExceptionObject is Exception ex)
                HandleFatalException(ex, isAutomated, errorOutPath);
        };

        // ApplicationConfiguration.Initialize() already configures EnableVisualStyles,
        // SetCompatibleTextRenderingDefault(false), and ApplicationHighDpiMode=PerMonitorV2.
        ApplicationConfiguration.Initialize();

        try
        {
            if (isSmokeTest)
            {
                using var smokeForm = new MainForm();
                smokeForm.Show();
                var (iconSize, tabCount, schannelCount, creditLabel) = smokeForm.RunUiSmokeChecks();
                smokeForm.Close();

                var report = new StringBuilder();
                report.AppendLine("SMOKE_TEST_PASS");
                report.AppendLine($"OS={RuntimeInformation.OSDescription}");
                report.AppendLine($"Version={Application.ProductVersion}");
                report.AppendLine($"Icon={iconSize}");
                report.AppendLine($"Tabs={tabCount}");
                report.AppendLine($"SchannelProtocols={schannelCount}");
                report.AppendLine($"CreditLabel={creditLabel}");
                WriteTextSafe(smokeOutputPath, report.ToString());
                return 0;
            }

            if (isCaptureMode && !string.IsNullOrWhiteSpace(shotDir))
            {
                using var form = new MainForm();
                form.CaptureDocumentationScreenshots(shotDir);
                form.Close();
                return 0;
            }

            using var mainForm = new MainForm();
            Application.Run(mainForm);
            return 0;
        }
        catch (Exception ex)
        {
            HandleFatalException(ex, isAutomated, errorOutPath);
            return 1;
        }
    }

    private static void HandleFatalException(Exception ex, bool isAutomated, string? errorOutputPath)
    {
        var details = $"[{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz}] {ex.GetType().FullName}: {ex.Message}{Environment.NewLine}{ex.StackTrace}";
        if (ex.InnerException is not null)
        {
            details += $"{Environment.NewLine}--- InnerException ---{Environment.NewLine}{ex.InnerException}";
        }

        WriteTextSafe(CrashLogPath, details + Environment.NewLine + Environment.NewLine, append: true);

        if (isAutomated)
        {
            WriteTextSafe(errorOutputPath, "AUTOMATED_RUN_FAIL" + Environment.NewLine + details);
            return;
        }

        try
        {
            MessageBox.Show(
                $"程式啟動或執行時發生未預期的錯誤：\r\n\r\n{ex.GetType().Name}: {ex.Message}\r\n\r\n詳細錯誤記錄已寫入：\r\n{CrashLogPath}",
                "SmtpTlsAnalyzer 錯誤提示",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        }
        catch
        {
            // Ignore secondary dialog errors
        }
    }

    private static void WriteTextSafe(string? path, string content, bool append = false)
    {
        if (string.IsNullOrWhiteSpace(path))
            return;

        try
        {
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            if (append)
                File.AppendAllText(path, content, Encoding.UTF8);
            else
                File.WriteAllText(path, content, Encoding.UTF8);
        }
        catch
        {
            // Ignore logging I/O errors
        }
    }
}
