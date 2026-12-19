using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using SmtpTlsAnalyzer.Core.Dns;
using SmtpTlsAnalyzer.Core.Models;
using SmtpTlsAnalyzer.Core.Tls;

namespace SmtpTlsAnalyzer.Core.Smtp;

/// <summary>
/// Dual-engine SMTP/TLS diagnostic orchestrator:
///   - Engine A: Raw TLS wire handshake prober (TLS 1.0/1.1/1.2/1.3 + Alert codes + SNI comparison)
///   - Engine B: Platform Schannel/SslStream live test + full X.509 certificate chain inspection
/// Strictly read-only probing (Banner / EHLO / STARTTLS / Post-TLS EHLO / QUIT).
/// </summary>
public sealed class SmtpTlsDiagnosticEngine
{
    private readonly DnsWireResolver _dnsResolver;
    private readonly ISchannelPolicyInspector _schannelInspector;

    public SmtpTlsDiagnosticEngine(
        DnsWireResolver? dnsResolver = null,
        ISchannelPolicyInspector? schannelInspector = null)
    {
        _dnsResolver = dnsResolver ?? new DnsWireResolver();
        _schannelInspector = schannelInspector ?? new NullSchannelPolicyInspector();
    }

    public async Task<SmtpDiagnosticReport> RunDiagnosticAsync(
        SmtpDiagnosticRequest request,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        var target = request.TargetInput.Trim().TrimEnd('.');
        if (string.IsNullOrEmpty(target))
            throw new ArgumentException("請輸入目標網域、主機名稱或 IP 位址。", nameof(request));

        var timeoutMs = Math.Clamp(request.TimeoutSeconds, 2, 60) * 1000;
        var report = new SmtpDiagnosticReport
        {
            ExecutedAtUtc = DateTimeOffset.UtcNow,
            Request = request,
            LocalSchannelPolicy = _schannelInspector.Inspect()
        };

        var targets = new List<(string Host, string Ip, int? MxPref)>();

        if (IPAddress.TryParse(target, out var literalIp))
        {
            report.InputType = TargetInputType.DirectIp;
            report.DnsServerUsed = "(直接輸入 IP，未查詢 DNS)";
            targets.Add((literalIp.ToString(), literalIp.ToString(), null));
        }
        else if (request.TestAllMxRecords)
        {
            progress?.Report($"正在查詢 {target} 的 DNS MX 紀錄…");
            try
            {
                var (dnsUsed, mxList) = await _dnsResolver
                    .ResolveMxAndAddressesAsync(target, request.DnsServer, timeoutMs, cancellationToken)
                    .ConfigureAwait(false);

                report.DnsServerUsed = dnsUsed;
                report.MxRecords = mxList;

                if (mxList.Count > 0)
                {
                    report.InputType = TargetInputType.DomainMx;
                    foreach (var mx in mxList)
                    {
                        if (mx.ResolvedAddresses.Count > 0)
                        {
                            // Test primary IP (IPv4 preferred) for each MX host
                            var chosenIp = mx.ResolvedAddresses.FirstOrDefault(a => IPAddress.TryParse(a, out var p) && p.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                                           ?? mx.ResolvedAddresses[0];
                            targets.Add((mx.Exchange, chosenIp, mx.Preference));
                        }
                        else
                        {
                            targets.Add((mx.Exchange, string.Empty, mx.Preference));
                        }
                    }
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception ex)
            {
                report.InputType = TargetInputType.DirectHost;
                report.DnsServerUsed = string.IsNullOrWhiteSpace(request.DnsServer) ? "系統預設" : request.DnsServer;
                progress?.Report($"MX 查詢失敗，改以直接主機名稱連線：{ex.Message}");
            }
        }

        if (targets.Count == 0)
        {
            report.InputType = TargetInputType.DirectHost;
            if (string.IsNullOrEmpty(report.DnsServerUsed))
                report.DnsServerUsed = string.IsNullOrWhiteSpace(request.DnsServer) ? "系統預設 DNS" : request.DnsServer;

            try
            {
                IPAddress dnsServerIp;
                if (!string.IsNullOrWhiteSpace(request.DnsServer) && IPAddress.TryParse(request.DnsServer.Trim(), out var customIp))
                    dnsServerIp = customIp;
                else
                    dnsServerIp = IPAddress.Parse(DnsWireResolver.GetSystemDnsServers().FirstOrDefault() ?? "8.8.8.8");

                var ips = await _dnsResolver.ResolveHostIpsAsync(target, dnsServerIp, timeoutMs, cancellationToken).ConfigureAwait(false);
                var chosen = ips.FirstOrDefault() ?? string.Empty;
                targets.Add((target, chosen, null));
            }
            catch
            {
                targets.Add((target, string.Empty, null));
            }
        }

        for (var i = 0; i < targets.Count; i++)
        {
            var (host, ip, pref) = targets[i];
            progress?.Report($"[{i + 1}/{targets.Count}] 正在診斷 {host}" + (string.IsNullOrEmpty(ip) || ip == host ? "" : $" ({ip})") + $":{request.Port} …");
            var hostResult = await DiagnoseSingleHostAsync(host, ip, pref, request, report.LocalSchannelPolicy, timeoutMs, progress, cancellationToken)
                .ConfigureAwait(false);
            report.HostResults.Add(hostResult);
        }

        // Overall status and summary
        if (report.HostResults.Count == 0)
        {
            report.OverallStatus = DiagnosticStatus.Failed;
            report.SummaryZh = "找不到任何可測試的郵件伺服器目標。";
        }
        else if (report.HostResults.All(h => h.OverallStatus == DiagnosticStatus.Healthy))
        {
            report.OverallStatus = DiagnosticStatus.Healthy;
            report.SummaryZh = $"共測試 {report.HostResults.Count} 台伺服器，所有目標皆可正常完成 SMTP / TLS 加密協商。";
        }
        else if (report.HostResults.Any(h => h.OverallStatus == DiagnosticStatus.Failed))
        {
            report.OverallStatus = DiagnosticStatus.Failed;
            var failedCount = report.HostResults.Count(h => h.OverallStatus == DiagnosticStatus.Failed);
            var firstCritical = report.HostResults
                .SelectMany(h => h.Findings)
                .FirstOrDefault(f => f.Severity == FindingSeverity.Critical);
            report.SummaryZh = firstCritical is not null
                ? $"共測試 {report.HostResults.Count} 台伺服器，{failedCount} 台發生 TLS/連線異常。主要發現：{firstCritical.TitleZh}"
                : $"共測試 {report.HostResults.Count} 台伺服器，{failedCount} 台發生 TLS/連線異常。";
        }
        else
        {
            report.OverallStatus = DiagnosticStatus.Warning;
            var firstWarn = report.HostResults
                .SelectMany(h => h.Findings)
                .FirstOrDefault(f => f.Severity == FindingSeverity.Warning);
            report.SummaryZh = firstWarn is not null
                ? $"TLS 可建立連線，但偵測到相容性或憑證風險。主要提醒：{firstWarn.TitleZh}"
                : $"共測試 {report.HostResults.Count} 台伺服器，部分項目存在警告。";
        }

        return report;
    }

    private async Task<HostDiagnosticResult> DiagnoseSingleHostAsync(
        string host,
        string resolvedIp,
        int? mxPref,
        SmtpDiagnosticRequest request,
        SchannelPolicyReport? localSchannel,
        int timeoutMs,
        IProgress<string>? progress,
        CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        var connectAddr = string.IsNullOrWhiteSpace(resolvedIp) ? host : resolvedIp;
        var res = new HostDiagnosticResult
        {
            TargetHost = host,
            ResolvedIp = string.IsNullOrWhiteSpace(resolvedIp) ? host : resolvedIp,
            MxPreference = mxPref,
            Port = request.Port,
            Mode = request.Mode,
            StartedAtUtc = DateTimeOffset.UtcNow
        };

        void Log(string dir, string phase, string msg) =>
            res.Transcript.Add(new SmtpTranscriptEntry { TimestampUtc = DateTimeOffset.UtcNow, Direction = dir, Phase = phase, Message = msg });

        var effectiveSni = RawTlsHandshakeProber.NormalizeSniHostName(host);

        if (string.IsNullOrWhiteSpace(resolvedIp) && !IPAddress.TryParse(host, out _))
        {
            Log("Error", "DNS", $"無法將主機名稱 {host} 解析為 IP 位址。");
            res.Findings.Add(new RootCauseFinding
            {
                Severity = FindingSeverity.Critical,
                Code = "DNS_RESOLVE_FAILED",
                TitleZh = "無法解析目標主機 IP",
                DetailZh = $"DNS 查詢找不到 {host} 的 A/AAAA 紀錄。",
                RecommendationZh = "請確認網域拼字是否正確、改用其他 DNS（例如 8.8.8.8 或 1.1.1.1）重測，或請對方確認 MX 主機的 A 紀錄。",
                ResponsibleParty = "收件端伺服器"
            });
            res.DurationMs = sw.ElapsedMilliseconds;
            res.OverallStatus = DiagnosticStatus.Failed;
            return res;
        }

        // --- STEP 1: Engine B (Platform Schannel / SslStream + Certificate Inspection) ---
        var proceedToRawTls = false;
        if (request.Mode == SmtpConnectionMode.ImplicitTls)
        {
            progress?.Report($"[{host}] 執行 Implicit TLS (Schannel) 連線與憑證檢查…");
            proceedToRawTls = await RunImplicitTlsSchannelTestAsync(res, connectAddr, effectiveSni, request, timeoutMs, Log, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            progress?.Report($"[{host}] 執行 SMTP Banner / EHLO / STARTTLS 檢查與 Schannel 握手…");
            proceedToRawTls = await RunStartTlsSchannelTestAsync(res, connectAddr, effectiveSni, request, timeoutMs, Log, cancellationToken).ConfigureAwait(false);
        }

        // --- STEP 2: Engine A (Raw TLS Handshake Prober across TLS 1.3 / 1.2 / 1.1 / 1.0) ---
        if (proceedToRawTls)
        {
            TlsProbeProtocol[] versions =
            [
                TlsProbeProtocol.Tls13,
                TlsProbeProtocol.Tls12,
                TlsProbeProtocol.Tls11,
                TlsProbeProtocol.Tls10
            ];

            foreach (var ver in versions)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var label = RawTlsHandshakeProber.ToDisplayName(ver);
                progress?.Report($"[{host}] 原生 TLS 探針測試 {label}…");
                var probe = await RunSingleRawTlsProbeAsync(connectAddr, request.Port, request.Mode, request.EhloHostName, ver, effectiveSni, timeoutMs, cancellationToken)
                    .ConfigureAwait(false);
                res.RawTlsProbes.Add(probe);

                if (probe.Succeeded)
                {
                    Log("Tls", $"RawProbe:{label}", $"成功協商 {probe.NegotiatedVersion} / {probe.CipherSuiteName} ({probe.CipherSuiteHex}, 強度: {probe.CipherStrength})");
                }
                else
                {
                    Log("Tls", $"RawProbe:{label}", $"失敗：{probe.ErrorMessage}");
                }
            }

            // --- STEP 3: SNI vs No-SNI Comparison (only when target has a DNS hostname) ---
            if (request.RunSniComparison && !string.IsNullOrEmpty(effectiveSni))
            {
                progress?.Report($"[{host}] 比對「帶 SNI vs 不帶 SNI」TLS 1.2 握手差異…");
                var withSni = res.RawTlsProbes.FirstOrDefault(p => p.ProtocolName == "TLS 1.2" && p.WithSni)
                              ?? await RunSingleRawTlsProbeAsync(connectAddr, request.Port, request.Mode, request.EhloHostName, TlsProbeProtocol.Tls12, effectiveSni, timeoutMs, cancellationToken).ConfigureAwait(false);
                var withoutSni = await RunSingleRawTlsProbeAsync(connectAddr, request.Port, request.Mode, request.EhloHostName, TlsProbeProtocol.Tls12, null, timeoutMs, cancellationToken).ConfigureAwait(false);

                var sniCmp = BuildSniComparison(effectiveSni, withSni, withoutSni);
                res.SniComparison = sniCmp;
                Log("Info", "SNI比對", sniCmp.AnalysisZh);
            }
        }

        // --- STEP 4: Root-Cause Synthesis ---
        SynthesizeFindings(res, localSchannel);

        res.DurationMs = sw.ElapsedMilliseconds;
        res.OverallStatus = DetermineOverallStatus(res);
        return res;
    }

    private async Task<bool> RunStartTlsSchannelTestAsync(
        HostDiagnosticResult res,
        string connectAddr,
        string? effectiveSni,
        SmtpDiagnosticRequest request,
        int timeoutMs,
        Action<string, string, string> log,
        CancellationToken cancellationToken)
    {
        await using var client = new SmtpProtocolClient();
        try
        {
            log("Info", "TCP", $"正在連線至 {connectAddr}:{request.Port} (STARTTLS 模式)…");
            await client.ConnectAsync(connectAddr, request.Port, timeoutMs, cancellationToken).ConfigureAwait(false);
            res.TcpConnected = true;
            log("Info", "TCP", "TCP 連線建立成功。");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            log("Error", "TCP", $"TCP 連線失敗：{ex.Message}");
            return false;
        }

        try
        {
            var banner = await client.ReadReplyAsync(timeoutMs, cancellationToken).ConfigureAwait(false);
            res.BannerLine = banner.CombinedText;
            log("Server", "Banner", banner.CombinedText);

            if (SmtpProtocolClient.DetectEsmtpAlgMasking(banner.FirstLine))
            {
                res.SuspectedEsmtpAlgMasking = true;
                log("Info", "ESMTP-ALG", "⚠ 偵測到疑似防火牆 ESMTP ALG / Cisco ASA Mailguard 遮罩 Banner（連續星號），這極常導致 STARTTLS 遭移除或 TLS 握手失敗。");
            }

            if (banner.Code != 220)
            {
                log("Error", "Banner", $"非預期的 SMTP Banner 回應碼：{banner.Code}");
                return false;
            }

            log("Client", "EHLO", $"EHLO {request.EhloHostName}");
            var ehlo = await client.EhloAsync(request.EhloHostName, timeoutMs, cancellationToken).ConfigureAwait(false);
            log("Server", "EHLO", ehlo.CombinedText);
            res.EhloCapabilities = SmtpProtocolClient.ParseEhloCapabilities(ehlo);
            res.SupportsStartTls = res.EhloCapabilities.Any(c => c.Equals("STARTTLS", StringComparison.OrdinalIgnoreCase) || c.StartsWith("STARTTLS ", StringComparison.OrdinalIgnoreCase));

            if (!res.SupportsStartTls)
            {
                log("Error", "STARTTLS", "伺服器 EHLO 未宣告支援 STARTTLS 擴充功能。");
                return false;
            }

            log("Client", "STARTTLS", "STARTTLS");
            var startTlsReply = await client.StartTlsAsync(timeoutMs, cancellationToken).ConfigureAwait(false);
            res.StartTlsReplyLine = startTlsReply.CombinedText;
            log("Server", "STARTTLS", startTlsReply.CombinedText);

            if (startTlsReply.Code != 220)
            {
                log("Error", "STARTTLS", $"伺服器拒絕 STARTTLS 指令：{startTlsReply.CombinedText}");
                return false;
            }

            res.StartTlsAccepted = true;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            log("Error", "SMTP", $"SMTP 交握中斷：{ex.Message}");
            return false;
        }

        // Schannel TLS upgrade on the same socket
        await RunSchannelHandshakeOnStreamAsync(res, client, effectiveSni, request.EhloHostName, timeoutMs, log, cancellationToken)
            .ConfigureAwait(false);
        return true;
    }

    private async Task<bool> RunImplicitTlsSchannelTestAsync(
        HostDiagnosticResult res,
        string connectAddr,
        string? effectiveSni,
        SmtpDiagnosticRequest request,
        int timeoutMs,
        Action<string, string, string> log,
        CancellationToken cancellationToken)
    {
        await using var client = new SmtpProtocolClient();
        try
        {
            log("Info", "TCP", $"正在連線至 {connectAddr}:{request.Port} (Implicit TLS 模式)…");
            await client.ConnectAsync(connectAddr, request.Port, timeoutMs, cancellationToken).ConfigureAwait(false);
            res.TcpConnected = true;
            log("Info", "TCP", "TCP 連線建立成功，立即開始 TLS 握手。");
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            log("Error", "TCP", $"TCP 連線失敗：{ex.Message}");
            return false;
        }

        await RunSchannelHandshakeOnStreamAsync(res, client, effectiveSni, request.EhloHostName, timeoutMs, log, cancellationToken)
            .ConfigureAwait(false);
        return true;
    }

    private static async Task RunSchannelHandshakeOnStreamAsync(
        HostDiagnosticResult res,
        SmtpProtocolClient client,
        string? effectiveSni,
        string ehloHostName,
        int timeoutMs,
        Action<string, string, string> log,
        CancellationToken cancellationToken)
    {
        var baseStream = client.BaseStream;
        if (baseStream is null)
            return;

        CertificateInspectionResult? capturedCert = null;
        var certTargetHost = effectiveSni ?? res.ResolvedIp;

        using var ssl = new SslStream(
            baseStream,
            leaveInnerStreamOpen: true,
            userCertificateValidationCallback: (_, certificate, chain, _) =>
            {
                if (certificate is not null)
                {
                    using var cert2 = new X509Certificate2(certificate);
                    capturedCert = CertificateInspector.Inspect(cert2, chain, res.TargetHost);
                }
                // Always return true so we can complete the inspection and report exact cert defects
                // instead of aborting blindly with AuthenticationException("remote certificate is invalid").
                return true;
            });

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(Math.Max(1000, timeoutMs));

        try
        {
            var options = new SslClientAuthenticationOptions
            {
                TargetHost = certTargetHost,
                EnabledSslProtocols = SslProtocols.None, // Let OS/Schannel decide best supported version
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            };

            log("Tls", "Schannel", $"開始平台 TLS 握手（TargetHost={certTargetHost}）…");
            await ssl.AuthenticateAsClientAsync(options, cts.Token).ConfigureAwait(false);

            res.SchannelNegotiationSucceeded = true;
            res.SchannelNegotiatedProtocol = FormatSslProtocol(ssl.SslProtocol);
            res.SchannelCipherSuite = ssl.NegotiatedCipherSuite.ToString();
            if (capturedCert is not null)
                res.Certificate = capturedCert;

            log("Tls", "Schannel", $"TLS 握手成功：{res.SchannelNegotiatedProtocol} / {res.SchannelCipherSuite}");

            // Continue safe SMTP read-only conversation inside TLS tunnel
            client.AttachStream(ssl);
            if (res.Mode == SmtpConnectionMode.ImplicitTls)
            {
                var banner = await client.ReadReplyAsync(timeoutMs, cancellationToken).ConfigureAwait(false);
                res.BannerLine = banner.CombinedText;
                log("Server", "Banner(TLS)", banner.CombinedText);
            }

            log("Client", "EHLO(TLS)", $"EHLO {ehloHostName}");
            var postEhlo = await client.EhloAsync(ehloHostName, timeoutMs, cancellationToken).ConfigureAwait(false);
            log("Server", "EHLO(TLS)", postEhlo.CombinedText);
            res.SchannelPostTlsEhloSucceeded = postEhlo.IsPositiveCompletion;
            if (res.EhloCapabilities.Count == 0)
                res.EhloCapabilities = SmtpProtocolClient.ParseEhloCapabilities(postEhlo);

            log("Client", "QUIT", "QUIT");
            await client.TryQuitAsync(timeoutMs).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            if (capturedCert is not null)
                res.Certificate = capturedCert;

            var inner = ex.InnerException is not null ? $" | 內部錯誤：{ex.InnerException.Message}" : string.Empty;
            res.SchannelErrorMessage = $"{ex.Message}{inner}";
            log("Error", "Schannel", $"平台 TLS 握手失敗：{res.SchannelErrorMessage}");
        }
    }

    private static async Task<TlsVersionProbeResult> RunSingleRawTlsProbeAsync(
        string connectAddr,
        int port,
        SmtpConnectionMode mode,
        string ehloHostName,
        TlsProbeProtocol protocol,
        string? sniHostName,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        var protoName = RawTlsHandshakeProber.ToDisplayName(protocol);
        var effectiveSni = RawTlsHandshakeProber.NormalizeSniHostName(sniHostName);

        await using var client = new SmtpProtocolClient();
        try
        {
            await client.ConnectAsync(connectAddr, port, timeoutMs, cancellationToken).ConfigureAwait(false);
            if (mode == SmtpConnectionMode.StartTls)
            {
                var banner = await client.ReadReplyAsync(timeoutMs, cancellationToken).ConfigureAwait(false);
                if (banner.Code != 220)
                {
                    return new TlsVersionProbeResult
                    {
                        ProtocolName = protoName,
                        WithSni = !string.IsNullOrEmpty(effectiveSni),
                        SniHostName = effectiveSni,
                        ErrorMessage = $"Banner 回應非 220：{banner.CombinedText}"
                    };
                }

                _ = await client.EhloAsync(ehloHostName, timeoutMs, cancellationToken).ConfigureAwait(false);
                var stls = await client.StartTlsAsync(timeoutMs, cancellationToken).ConfigureAwait(false);
                if (stls.Code != 220)
                {
                    return new TlsVersionProbeResult
                    {
                        ProtocolName = protoName,
                        WithSni = !string.IsNullOrEmpty(effectiveSni),
                        SniHostName = effectiveSni,
                        ErrorMessage = $"STARTTLS 被拒絕：{stls.CombinedText}"
                    };
                }
            }

            if (client.BaseStream is null)
            {
                return new TlsVersionProbeResult
                {
                    ProtocolName = protoName,
                    WithSni = !string.IsNullOrEmpty(effectiveSni),
                    SniHostName = effectiveSni,
                    ErrorMessage = "無法取得底層網路串流。"
                };
            }

            return await RawTlsHandshakeProber
                .ProbeStreamAsync(client.BaseStream, protocol, effectiveSni, timeoutMs, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new TlsVersionProbeResult
            {
                ProtocolName = protoName,
                WithSni = !string.IsNullOrEmpty(effectiveSni),
                SniHostName = effectiveSni,
                ErrorMessage = $"建立探測連線失敗：{ex.Message}"
            };
        }
    }

    private static SniComparisonResult BuildSniComparison(string hostName, TlsVersionProbeResult withSni, TlsVersionProbeResult withoutSni)
    {
        var cmp = new SniComparisonResult
        {
            TestedHostName = hostName,
            WithSniResult = withSni,
            WithoutSniResult = withoutSni
        };

        if (withSni.Succeeded && withoutSni.Succeeded)
        {
            cmp.HasDiscrepancy = withSni.CipherSuiteHex != withoutSni.CipherSuiteHex;
            cmp.AnalysisZh = cmp.HasDiscrepancy
                ? $"帶 SNI ({hostName}) 與不帶 SNI 皆可握手，但伺服器選用了不同加密套件（{withSni.CipherSuiteName} vs {withoutSni.CipherSuiteName}）。"
                : $"帶 SNI ({hostName}) 與不帶 SNI 的 TLS 1.2 握手結果一致（皆正常成功）。";
        }
        else if (!withSni.Succeeded && withoutSni.Succeeded)
        {
            cmp.HasDiscrepancy = true;
            cmp.AnalysisZh = $"⚠ 偵測到明顯 SNI 相容性異常：帶 SNI ({hostName}) 時失敗（{withSni.ErrorMessage}），但不帶 SNI 時卻成功協商 {withoutSni.NegotiatedVersion}！這表示對方郵件伺服器或負載平衡器對 SNI 擴充處理異常。";
        }
        else if (withSni.Succeeded && !withoutSni.Succeeded)
        {
            cmp.HasDiscrepancy = true;
            cmp.AnalysisZh = $"帶 SNI ({hostName}) 成功，但不帶 SNI 失敗（{withoutSni.ErrorMessage}）。對方強制要求 TLS ClientHello 必須帶入正確的 SNI。";
        }
        else
        {
            cmp.HasDiscrepancy = false;
            cmp.AnalysisZh = "帶 SNI 與不帶 SNI 的 TLS 1.2 握手皆失敗，代表問題並非單純由 SNI 引起（請進一步檢視 TLS 版本與 Alert 代碼）。";
        }

        return cmp;
    }

    private static void SynthesizeFindings(HostDiagnosticResult res, SchannelPolicyReport? localSchannel)
    {
        if (!res.TcpConnected)
        {
            res.Findings.Add(new RootCauseFinding
            {
                Severity = FindingSeverity.Critical,
                Code = "TCP_CONNECT_FAILED",
                TitleZh = $"無法連線至 TCP Port {res.Port}",
                DetailZh = $"無法建立至 {res.ResolvedIp}:{res.Port} 的 TCP 連線，可能遭防火牆阻擋、ISP 封鎖 Port 25 或對方郵件服務離線。",
                RecommendationZh = "請確認本機／出口防火牆是否開放外連該連接埠，並請對方確認郵件主機運作與防火牆放行狀態。",
                ResponsibleParty = "中間網路或防火牆"
            });
            return;
        }

        if (res.SuspectedEsmtpAlgMasking)
        {
            res.Findings.Add(new RootCauseFinding
            {
                Severity = FindingSeverity.Warning,
                Code = "ESMTP_ALG_MASKING",
                TitleZh = "偵測到疑似防火牆 ESMTP ALG 干擾（Banner 遮罩）",
                DetailZh = $"伺服器 Banner 出現連續星號遮罩：{res.BannerLine}。常見於 Cisco ASA / Fortinet 等防火牆啟用了 SMTP/ESMTP 應用層檢測。",
                RecommendationZh = "檢查寄件端或收件端防火牆是否啟用 ESMTP inspection / SMTP fixup，建議測試關閉或改設 Bypass 規則以避免竄改 STARTTLS 交握。",
                ResponsibleParty = "中間網路或防火牆"
            });
        }

        if (res.Mode == SmtpConnectionMode.StartTls && !res.SupportsStartTls)
        {
            res.Findings.Add(new RootCauseFinding
            {
                Severity = FindingSeverity.Critical,
                Code = "NO_STARTTLS_ADVERTISED",
                TitleZh = "伺服器未宣告支援 STARTTLS 加密",
                DetailZh = "EHLO 回應清單中不包含 STARTTLS。若寄件端郵件系統強制要求 TLS（Require TLS / Opportunistic strict），就會發生 TLS 協商失敗。",
                RecommendationZh = res.SuspectedEsmtpAlgMasking
                    ? "因已偵測到 Banner 遮罩，極可能是中間防火牆把 STARTTLS 過濾掉了！請雙方網管檢查防火牆 ESMTP ALG 設定。"
                    : "請收件端確認郵件伺服器已啟用 STARTTLS，並檢查前端防毒／防火牆代理是否移除了 STARTTLS 宣告。",
                ResponsibleParty = res.SuspectedEsmtpAlgMasking ? "中間網路或防火牆" : "收件端伺服器"
            });
            return;
        }

        if (res.Mode == SmtpConnectionMode.StartTls && !res.StartTlsAccepted)
        {
            res.Findings.Add(new RootCauseFinding
            {
                Severity = FindingSeverity.Critical,
                Code = "STARTTLS_REJECTED",
                TitleZh = "伺服器拒絕執行 STARTTLS 指令",
                DetailZh = $"送出 STARTTLS 後對方回應：{res.StartTlsReplyLine ?? "(無回應)"}。",
                RecommendationZh = "請將此回應行提供給收件端郵件管理員，檢查其 SMTP TLS 憑證載入狀態、服務資源上限或暫時性錯誤日誌。",
                ResponsibleParty = "收件端伺服器"
            });
            return;
        }

        // Analyze Raw TLS Matrix
        var ok13 = res.RawTlsProbes.Any(p => p.ProtocolName == "TLS 1.3" && p.Succeeded);
        var ok12 = res.RawTlsProbes.Any(p => p.ProtocolName == "TLS 1.2" && p.Succeeded);
        var ok11 = res.RawTlsProbes.Any(p => p.ProtocolName == "TLS 1.1" && p.Succeeded);
        var ok10 = res.RawTlsProbes.Any(p => p.ProtocolName == "TLS 1.0" && p.Succeeded);
        var anyRawSuccess = ok13 || ok12 || ok11 || ok10;

        if (!anyRawSuccess && res.RawTlsProbes.Count > 0)
        {
            var topAlert = res.RawTlsProbes.FirstOrDefault(p => p.Alert is not null)?.Alert;
            if (topAlert is not null)
            {
                res.Findings.Add(new RootCauseFinding
                {
                    Severity = FindingSeverity.Critical,
                    Code = $"RAW_TLS_ALERT_{topAlert.Code}",
                    TitleZh = $"所有 TLS 版本握手皆失敗（Alert: {topAlert.Name} / {topAlert.Code}）",
                    DetailZh = $"原生探針測試 TLS 1.0～1.3 全數失敗。伺服器回傳 Alert {topAlert.Name} ({topAlert.Code})：{topAlert.DescriptionZh}。",
                    RecommendationZh = topAlert.CommonCauseZh,
                    ResponsibleParty = topAlert.Code == 112 ? "收件端伺服器" : "雙方確認"
                });
            }
            else
            {
                res.Findings.Add(new RootCauseFinding
                {
                    Severity = FindingSeverity.Critical,
                    Code = "ALL_TLS_VERSIONS_FAILED",
                    TitleZh = "TLS 1.0～1.3 原生探針全數協商失敗",
                    DetailZh = "伺服器未完成任何版本的 TLS ServerHello 握手，可能是伺服器 TLS 憑證/服務故障或防火牆重置加密連線。",
                    RecommendationZh = "請檢視「原始 SMTP 交握紀錄」與「TLS 版本矩陣」確認是 EOF 斷線、逾時或明文錯誤，並提供給收件端郵件管理員。",
                    ResponsibleParty = "收件端伺服器"
                });
            }
        }
        else if (!ok13 && !ok12 && (ok11 || ok10))
        {
            var legacyList = string.Join(" / ", new[] { ok10 ? "TLS 1.0" : null, ok11 ? "TLS 1.1" : null }.Where(x => x is not null));
            res.Findings.Add(new RootCauseFinding
            {
                Severity = FindingSeverity.Critical,
                Code = "LEGACY_TLS_ONLY",
                TitleZh = $"對方伺服器僅支援已淘汰的舊版 {legacyList}（不支援 TLS 1.2/1.3）",
                DetailZh = $"現代郵件系統（Microsoft 365、Google Workspace 及更新後的 Windows 10/Server）皆已預設停用 TLS 1.0/1.1，這正是造成「TLS Negotiation failed」的極常見主因。",
                RecommendationZh = "請收件端郵件管理員立即升級 SMTP 伺服器或更新 OpenSSL／Schannel 設定，啟用 TLS 1.2（建議同步支援 TLS 1.3）。",
                ResponsibleParty = "收件端伺服器"
            });
        }
        else if (ok10 || ok11)
        {
            var legacyList = string.Join(" / ", new[] { ok10 ? "TLS 1.0" : null, ok11 ? "TLS 1.1" : null }.Where(x => x is not null));
            res.Findings.Add(new RootCauseFinding
            {
                Severity = FindingSeverity.Warning,
                Code = "LEGACY_TLS_STILL_ENABLED",
                TitleZh = $"伺服器仍允許已淘汰的 {legacyList}",
                DetailZh = "雖然支援 TLS 1.2+，但同時開放弱加密舊版協定仍有資安風險。",
                RecommendationZh = "建議收件端在確認舊設備皆已升級後停用 TLS 1.0 與 TLS 1.1。",
                ResponsibleParty = "收件端伺服器"
            });
        }

        if (ok13 && !ok12 && localSchannel is { IsWindowsPlatform: true, WindowsBuildNumber: > 0 and < 22000 })
        {
            res.Findings.Add(new RootCauseFinding
            {
                Severity = FindingSeverity.Critical,
                Code = "WIN10_TLS13_ONLY_MISMATCH",
                TitleZh = "對方僅支援 TLS 1.3，但 Windows 10 Schannel 預設不支援 TLS 1.3",
                DetailZh = $"原生探針確認對方接受 TLS 1.3 但拒絕 TLS 1.2；然而目前本機為 Windows 10 (Build {localSchannel.WindowsBuildNumber})，系統預設未啟用 TLS 1.3。",
                RecommendationZh = "請對方同時開啟 TLS 1.2 相容支援（RFC 8314/SMTP 標準實務），或將寄件端升級至 Windows 11 / Windows Server 2022。",
                ResponsibleParty = "雙方確認"
            });
        }

        // Check weak cipher suites
        foreach (var weak in res.RawTlsProbes.Where(p => p.Succeeded && p.CipherStrength == "Weak"))
        {
            res.Findings.Add(new RootCauseFinding
            {
                Severity = FindingSeverity.Warning,
                Code = "WEAK_CIPHER_SELECTED",
                TitleZh = $"{weak.ProtocolName} 選用了弱加密套件：{weak.CipherSuiteName}",
                DetailZh = $"對方伺服器在 {weak.ProtocolName} 下選用 {weak.CipherSuiteName} ({weak.CipherSuiteHex})，許多嚴格郵件主機會直接拒絕連線。",
                RecommendationZh = "請收件端停用 3DES/RC4/NULL 等弱加密套件，改啟用 ECDHE + AES-GCM 或 ChaCha20-Poly1305。",
                ResponsibleParty = "收件端伺服器"
            });
        }

        // SNI discrepancy
        if (res.SniComparison is { HasDiscrepancy: true })
        {
            res.Findings.Add(new RootCauseFinding
            {
                Severity = res.SniComparison.WithSniResult?.Succeeded == false ? FindingSeverity.Critical : FindingSeverity.Warning,
                Code = "SNI_MISMATCH_BEHAVIOR",
                TitleZh = "偵測到 SNI 擴充相容性差異",
                DetailZh = res.SniComparison.AnalysisZh,
                RecommendationZh = "請收件端確認前端負載平衡器／郵件閘道器的 SNI 虛擬主機設定是否包含對應的 MX 主機名稱。",
                ResponsibleParty = "收件端伺服器"
            });
        }

        // Schannel failure while raw TLS succeeded
        if (!res.SchannelNegotiationSucceeded && anyRawSuccess)
        {
            res.Findings.Add(new RootCauseFinding
            {
                Severity = FindingSeverity.Critical,
                Code = "SCHANNEL_COMPAT_FAILED",
                TitleZh = "原生 TLS 探針可連線，但本機 Windows Schannel 握手失敗",
                DetailZh = $"本機 Windows Schannel 錯誤：{res.SchannelErrorMessage}。通常代表本機與對方的 TLS 版本、Cipher Suite、DH 金鑰長度或簽章演算法交集為空。",
                RecommendationZh = "請點擊「檢視本機 Schannel 政策」比對雙方支援的版本，並確認對方伺服器是否僅使用 Windows Schannel 不支援的加密套件或過小 DH 參數。",
                ResponsibleParty = "寄件端本機"
            });
        }

        // Certificate defects
        if (res.Certificate.Available)
        {
            foreach (var warning in res.Certificate.Warnings)
            {
                var isCritical = res.Certificate.IsExpired || res.Certificate.IsNotYetValid ||
                                 res.Certificate.HostnameMatched == false || res.Certificate.IsSelfSigned ||
                                 !res.Certificate.ChainValid;
                res.Findings.Add(new RootCauseFinding
                {
                    Severity = isCritical ? FindingSeverity.Warning : FindingSeverity.Info,
                    Code = "CERTIFICATE_ISSUE",
                    TitleZh = isCritical ? "伺服器憑證存在驗證異常風險" : "伺服器憑證提醒",
                    DetailZh = warning,
                    RecommendationZh = "若對方或我方郵件伺服器啟用了嚴格憑證驗證（例如 DANE / MTA-STS / 強制 TLS 驗證），憑證異常會直接觸發 TLS Negotiation failed；請對方修正憑證鏈、主機名稱或續約。",
                    ResponsibleParty = "收件端伺服器"
                });
            }
        }

        // Healthy summary if nothing critical or warning
        if (res.SchannelNegotiationSucceeded && res.Findings.All(f => f.Severity is FindingSeverity.Ok or FindingSeverity.Info))
        {
            res.Findings.Insert(0, new RootCauseFinding
            {
                Severity = FindingSeverity.Ok,
                Code = "TLS_HEALTHY",
                TitleZh = $"SMTP / TLS 連線與加密協商正常（{res.SchannelNegotiatedProtocol}）",
                DetailZh = $"本機成功透過 {res.SchannelNegotiatedProtocol} ({res.SchannelCipherSuite}) 完成安全交握，憑證與 Post-TLS EHLO 皆無重大異常。",
                RecommendationZh = "若先前仍發生間歇性「TLS Negotiation failed」，可能與對方尖峰逾時、多台 MX 中其他 IP 設定不一致、或不同來源網路的防火牆（ESMTP ALG）有關。",
                ResponsibleParty = "雙方確認"
            });
        }
    }

    private static DiagnosticStatus DetermineOverallStatus(HostDiagnosticResult res)
    {
        if (res.Findings.Any(f => f.Severity == FindingSeverity.Critical) || !res.TcpConnected || !res.SchannelNegotiationSucceeded)
            return DiagnosticStatus.Failed;

        if (res.Findings.Any(f => f.Severity == FindingSeverity.Warning))
            return DiagnosticStatus.Warning;

        return DiagnosticStatus.Healthy;
    }

    private static string FormatSslProtocol(SslProtocols protocol)
    {
#pragma warning disable SYSLIB0039
        return protocol switch
        {
            SslProtocols.Tls13 => "TLS 1.3",
            SslProtocols.Tls12 => "TLS 1.2",
            SslProtocols.Tls11 => "TLS 1.1",
            SslProtocols.Tls => "TLS 1.0",
            _ => protocol.ToString()
        };
#pragma warning restore SYSLIB0039
    }
}
