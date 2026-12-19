using System.Reflection;

namespace SmtpTlsAnalyzer.App.Services;

/// <summary>
/// Loads the custom application icon safely in both normal and Single-File published executables
/// (never relies on Assembly.Location).
/// </summary>
public static class AppIconLoader
{
    private const string ResourceName = "SmtpTlsAnalyzer.App.Assets.app.ico";

    public static Icon? LoadAppIcon()
    {
        try
        {
            var asm = Assembly.GetExecutingAssembly();
            using var stream = asm.GetManifestResourceStream(ResourceName);
            if (stream is not null)
            {
                return new Icon(stream);
            }
        }
        catch
        {
            // Fallback below
        }

        try
        {
            var processPath = Environment.ProcessPath;
            if (!string.IsNullOrEmpty(processPath) && File.Exists(processPath))
            {
                return Icon.ExtractAssociatedIcon(processPath);
            }
        }
        catch
        {
            // Ignore
        }

        return null;
    }
}
