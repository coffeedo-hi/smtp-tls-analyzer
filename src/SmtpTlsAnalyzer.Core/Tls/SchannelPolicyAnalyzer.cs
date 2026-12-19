using SmtpTlsAnalyzer.Core.Models;

namespace SmtpTlsAnalyzer.Core.Tls;

public interface ISchannelPolicyInspector
{
    SchannelPolicyReport Inspect();
}

/// <summary>
/// Platform-neutral evaluator for Windows Schannel TLS protocol registry policies.
/// </summary>
public static class SchannelPolicyAnalyzer
{
    public static SchannelPolicyReport Evaluate(
        bool isWindows,
        string osVersionDescription,
        int windowsBuildNumber,
        IReadOnlyList<(string ProtocolName, bool? Enabled, bool? DisabledByDefault)> registryEntries)
    {
        var report = new SchannelPolicyReport
        {
            IsWindowsPlatform = isWindows,
            OsVersionDescription = osVersionDescription,
            WindowsBuildNumber = windowsBuildNumber
        };

        if (!isWindows)
        {
            report.Warnings.Add("目前非 Windows 執行環境，無法讀取 Windows Schannel 登錄檔 TLS 原則。");
            return report;
        }

        foreach (var (proto, enabled, disabledByDefault) in registryEntries)
        {
            var policy = new SchannelProtocolPolicy
            {
                ProtocolName = proto,
                ClientEnabled = enabled,
                ClientDisabledByDefault = disabledByDefault
            };

            if (proto == "TLS 1.3" && windowsBuildNumber > 0 && windowsBuildNumber < 22000)
            {
                if (enabled == true)
                {
                    policy.EffectiveStatusZh = "已手動設定啟用（Windows 10 實驗性支援）";
                    policy.NotesZh = "Windows 10 (Build < 22000) 預設未正式啟用 Schannel TLS 1.3，即使修改登錄檔仍可能受系統版本限制。";
                }
                else
                {
                    policy.EffectiveStatusZh = "系統預設未啟用（Windows 10 限制）";
                    policy.NotesZh = "Windows 10 Schannel 原生預設僅到 TLS 1.2；若需確認對方是否支援 TLS 1.3，請參考本工具之「原生 TLS 探針」結果。";
                }
            }
            else if (enabled == false)
            {
                policy.EffectiveStatusZh = "已明確停用 (Enabled=0)";
                policy.NotesZh = "登錄檔已強制停用此 TLS 用戶端版本。";
            }
            else if (disabledByDefault == true && enabled != true)
            {
                policy.EffectiveStatusZh = "預設停用 (DisabledByDefault=1)";
                policy.NotesZh = "除非應用程式強制指定，否則系統預設不會主動使用此版本。";
            }
            else if (enabled == true)
            {
                policy.EffectiveStatusZh = "已明確啟用 (Enabled=1)";
                policy.NotesZh = "登錄檔已允許 Schannel 使用此 TLS 用戶端版本。";
            }
            else
            {
                policy.EffectiveStatusZh = proto is "TLS 1.0" or "TLS 1.1"
                    ? "套用系統預設（新版 Windows 10 已逐漸停用）"
                    : "套用系統預設（啟用）";
                policy.NotesZh = "未發現自訂登錄檔覆寫值，依 Windows Schannel 預設行為協商。";
            }

            report.Protocols.Add(policy);
        }

        var tls12 = report.Protocols.FirstOrDefault(p => p.ProtocolName == "TLS 1.2");
        if (tls12 is not null && (tls12.ClientEnabled == false || (tls12.ClientDisabledByDefault == true && tls12.ClientEnabled != true)))
        {
            report.Warnings.Add("⚠ 本機 Windows Schannel 已停用 TLS 1.2 Client，將導致幾乎所有現代 SMTP 伺服器發生 TLS 協商失敗！");
        }

        var tls10 = report.Protocols.FirstOrDefault(p => p.ProtocolName == "TLS 1.0");
        var tls11 = report.Protocols.FirstOrDefault(p => p.ProtocolName == "TLS 1.1");
        if (tls10?.ClientEnabled == false && tls11?.ClientEnabled == false)
        {
            report.Warnings.Add("本機已停用 TLS 1.0 / 1.1（符合資安最佳實務）；若對方郵件伺服器只支援舊版 TLS，Windows 端將無法建立加密連線。");
        }

        return report;
    }
}

public sealed class NullSchannelPolicyInspector : ISchannelPolicyInspector
{
    public SchannelPolicyReport Inspect() =>
        SchannelPolicyAnalyzer.Evaluate(false, System.Runtime.InteropServices.RuntimeInformation.OSDescription, 0, []);
}
