using System.Runtime.InteropServices;
using Microsoft.Win32;
using SmtpTlsAnalyzer.Core.Models;
using SmtpTlsAnalyzer.Core.Tls;

namespace SmtpTlsAnalyzer.App.Services;

/// <summary>
/// Read-only inspector for Windows 10 / 11 Schannel TLS client registry settings.
/// Kept strictly in SmtpTlsAnalyzer.App (net8.0-windows).
/// </summary>
public sealed class WindowsRegistrySchannelInspector : ISchannelPolicyInspector
{
    private const string BaseKeyPath = @"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols";
    private static readonly string[] ProtocolNames = ["TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"];

    public SchannelPolicyReport Inspect()
    {
        var osDesc = RuntimeInformation.OSDescription;
        var build = Environment.OSVersion.Version.Build;

        if (!OperatingSystem.IsWindows())
        {
            return SchannelPolicyAnalyzer.Evaluate(false, osDesc, build, []);
        }

        var entries = new List<(string ProtocolName, bool? Enabled, bool? DisabledByDefault)>();
        foreach (var proto in ProtocolNames)
        {
            bool? enabled = null;
            bool? disabledByDefault = null;

            try
            {
                using var key = Registry.LocalMachine.OpenSubKey($@"{BaseKeyPath}\{proto}\Client", writable: false);
                if (key is not null)
                {
                    if (key.GetValue("Enabled") is int enabledVal)
                        enabled = enabledVal != 0;
                    if (key.GetValue("DisabledByDefault") is int disabledVal)
                        disabledByDefault = disabledVal != 0;
                }
            }
            catch
            {
                // Read-only fallback if restricted by policy
            }

            entries.Add((proto, enabled, disabledByDefault));
        }

        return SchannelPolicyAnalyzer.Evaluate(true, $"{osDesc} (Build {build})", build, entries);
    }
}
