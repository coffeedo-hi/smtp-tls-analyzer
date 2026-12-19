using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using SmtpTlsAnalyzer.Core.ErrorAnalysis;
using SmtpTlsAnalyzer.Core.Models;
using SmtpTlsAnalyzer.Core.Reporting;
using SmtpTlsAnalyzer.Core.Smtp;
using SmtpTlsAnalyzer.Core.Tls;

namespace SmtpTlsAnalyzer.Tests;

internal static class MockSmtpIntegrationTests
{
    public static IEnumerable<(string Name, Func<Task> Action)> GetTests()
    {
        yield return ("Integration: STARTTLS success with real SslStream + Post-TLS EHLO", TestStartTlsSuccess);
        yield return ("Integration: STARTTLS rejected with 554 5.4.0", TestStartTlsRejected554);
        yield return ("Integration: ESMTP ALG masked banner + missing STARTTLS", TestMaskedBannerNoStartTls);
        yield return ("Integration: raw TLS Fatal Alert handshake_failure (40)", TestRawTlsAlert40);
        yield return ("Integration: SNI discrepancy (unrecognized_name 112 with SNI)", TestSniDiscrepancy);
        yield return ("Integration: Implicit TLS (SMTPS mode)", TestImplicitTls);
        yield return ("Integration: mid-handshake EOF handling", TestMidHandshakeEof);
        yield return ("Reporting: HTML escaping, UTF-8 JSON, bilingual template", TestReportGeneration);
        yield return ("HistoryStore: atomic save/load/delete/compare diff", TestHistoryStoreRoundTrip);
    }

    private static async Task TestStartTlsSuccess()
    {
        using var cert = TlsAndDnsWireTests.CreateSelfSignedCert("CN=localhost", ["localhost"], DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), 2048);
        await using var server = new MockSmtpServer(async (stream, ct) =>
        {
            var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
            var writer = new StreamWriter(stream, new ASCIIEncoding(), leaveOpen: true) { NewLine = "\r\n", AutoFlush = true };

            await writer.WriteLineAsync("220 mock.local ESMTP Ready");
            var ehlo = await reader.ReadLineAsync(ct);
            if (ehlo is null) return;
            await writer.WriteLineAsync("250-mock.local");
            await writer.WriteLineAsync("250 STARTTLS");

            var stls = await reader.ReadLineAsync(ct);
            if (stls is null || !stls.StartsWith("STARTTLS", StringComparison.OrdinalIgnoreCase)) return;
            await writer.WriteLineAsync("220 2.0.0 Go ahead");

            using var ssl = new SslStream(stream, leaveInnerStreamOpen: true);
            await ssl.AuthenticateAsServerAsync(cert, clientCertificateRequired: false, checkCertificateRevocation: false);

            var tlsReader = new StreamReader(ssl, Encoding.ASCII, leaveOpen: true);
            var tlsWriter = new StreamWriter(ssl, new ASCIIEncoding(), leaveOpen: true) { NewLine = "\r\n", AutoFlush = true };
            var postEhlo = await tlsReader.ReadLineAsync(ct);
            if (postEhlo is not null)
            {
                await tlsWriter.WriteLineAsync("250-mock.local TLS");
                await tlsWriter.WriteLineAsync("250 OK");
            }
            var quit = await tlsReader.ReadLineAsync(ct);
            if (quit is not null)
                await tlsWriter.WriteLineAsync("221 Bye");
        });

        var engine = new SmtpTlsDiagnosticEngine();
        var report = await engine.RunDiagnosticAsync(new SmtpDiagnosticRequest
        {
            TargetInput = "127.0.0.1",
            Port = server.Port,
            Mode = SmtpConnectionMode.StartTls,
            TestAllMxRecords = false,
            RunSniComparison = false,
            TimeoutSeconds = 5
        });

        var host = report.HostResults[0];
        Assert.True(host.TcpConnected, "TCP connected");
        Assert.True(host.SupportsStartTls, "STARTTLS supported");
        Assert.True(host.StartTlsAccepted, "STARTTLS accepted");
        Assert.True(host.SchannelNegotiationSucceeded, $"Schannel succeeded: {host.SchannelErrorMessage}");
        Assert.True(host.SchannelPostTlsEhloSucceeded, "Post-TLS EHLO succeeded");
        Assert.True(host.Certificate.Available, "Cert captured");
        Assert.True(host.Certificate.IsSelfSigned, "Self-signed cert flagged");
        Assert.True(host.RawTlsProbes.Any(p => p.Succeeded), "At least one raw TLS probe succeeded");
    }

    private static async Task TestStartTlsRejected554()
    {
        await using var server = new MockSmtpServer(async (stream, ct) =>
        {
            var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
            var writer = new StreamWriter(stream, new ASCIIEncoding(), leaveOpen: true) { NewLine = "\r\n", AutoFlush = true };
            await writer.WriteLineAsync("220 mail.nicer.com.tw ESMTP");
            _ = await reader.ReadLineAsync(ct);
            await writer.WriteLineAsync("250-mail.nicer.com.tw");
            await writer.WriteLineAsync("250 STARTTLS");
            _ = await reader.ReadLineAsync(ct);
            await writer.WriteLineAsync("554 5.4.0 <TLS Negotiation failed. Try again later.>");
        });

        var engine = new SmtpTlsDiagnosticEngine();
        var report = await engine.RunDiagnosticAsync(new SmtpDiagnosticRequest
        {
            TargetInput = "127.0.0.1",
            Port = server.Port,
            Mode = SmtpConnectionMode.StartTls,
            TestAllMxRecords = false,
            RunSniComparison = false,
            TimeoutSeconds = 5
        });

        var host = report.HostResults[0];
        Assert.Equal(DiagnosticStatus.Failed, host.OverallStatus, "Should fail");
        Assert.False(host.StartTlsAccepted, "STARTTLS rejected");
        Assert.True(host.Findings.Any(f => f.Code == "STARTTLS_REJECTED"), "Finding STARTTLS_REJECTED");
    }

    private static async Task TestMaskedBannerNoStartTls()
    {
        await using var server = new MockSmtpServer(async (stream, ct) =>
        {
            var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
            var writer = new StreamWriter(stream, new ASCIIEncoding(), leaveOpen: true) { NewLine = "\r\n", AutoFlush = true };
            await writer.WriteLineAsync("220 **************************");
            _ = await reader.ReadLineAsync(ct);
            await writer.WriteLineAsync("250-mail.local");
            await writer.WriteLineAsync("250 SIZE 10240000");
        });

        var engine = new SmtpTlsDiagnosticEngine();
        var report = await engine.RunDiagnosticAsync(new SmtpDiagnosticRequest
        {
            TargetInput = "127.0.0.1",
            Port = server.Port,
            Mode = SmtpConnectionMode.StartTls,
            TestAllMxRecords = false,
            RunSniComparison = false,
            TimeoutSeconds = 5
        });

        var host = report.HostResults[0];
        Assert.True(host.SuspectedEsmtpAlgMasking, "ESMTP ALG masking detected");
        Assert.False(host.SupportsStartTls, "No STARTTLS");
        Assert.True(host.Findings.Any(f => f.Code == "ESMTP_ALG_MASKING"), "Finding ESMTP_ALG_MASKING");
        Assert.True(host.Findings.Any(f => f.Code == "NO_STARTTLS_ADVERTISED"), "Finding NO_STARTTLS_ADVERTISED");
    }

    private static async Task TestRawTlsAlert40()
    {
        await using var server = new MockSmtpServer(async (stream, ct) =>
        {
            var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
            var writer = new StreamWriter(stream, new ASCIIEncoding(), leaveOpen: true) { NewLine = "\r\n", AutoFlush = true };
            await writer.WriteLineAsync("220 alert.local ESMTP");
            _ = await reader.ReadLineAsync(ct);
            await writer.WriteLineAsync("250-alert.local");
            await writer.WriteLineAsync("250 STARTTLS");
            _ = await reader.ReadLineAsync(ct);
            await writer.WriteLineAsync("220 2.0.0 Ready");

            var buf = new byte[1024];
            _ = await stream.ReadAsync(buf, ct);
            // Send TLS Fatal Alert handshake_failure (40)
            await stream.WriteAsync(new byte[] { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40 }, ct);
            await stream.FlushAsync(ct);
        });

        var engine = new SmtpTlsDiagnosticEngine();
        var report = await engine.RunDiagnosticAsync(new SmtpDiagnosticRequest
        {
            TargetInput = "127.0.0.1",
            Port = server.Port,
            Mode = SmtpConnectionMode.StartTls,
            TestAllMxRecords = false,
            RunSniComparison = false,
            TimeoutSeconds = 5
        });

        var host = report.HostResults[0];
        Assert.True(host.RawTlsProbes.All(p => !p.Succeeded && p.Alert?.Code == 40), "All probes decode Alert 40");
        Assert.True(host.Findings.Any(f => f.Code == "RAW_TLS_ALERT_40"), "Synthesized RAW_TLS_ALERT_40");
    }

    private static async Task TestSniDiscrepancy()
    {
        await using var server = new MockSmtpServer(async (stream, ct) =>
        {
            var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
            var writer = new StreamWriter(stream, new ASCIIEncoding(), leaveOpen: true) { NewLine = "\r\n", AutoFlush = true };
            await writer.WriteLineAsync("220 sni.local ESMTP");
            _ = await reader.ReadLineAsync(ct);
            await writer.WriteLineAsync("250-sni.local");
            await writer.WriteLineAsync("250 STARTTLS");
            _ = await reader.ReadLineAsync(ct);
            await writer.WriteLineAsync("220 2.0.0 Ready");

            var buf = new byte[2048];
            var n = await stream.ReadAsync(buf, ct);
            var ascii = Encoding.ASCII.GetString(buf, 0, n);
            if (ascii.Contains("localhost", StringComparison.OrdinalIgnoreCase))
            {
                // Return unrecognized_name (112) when SNI is sent
                await stream.WriteAsync(new byte[] { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 112 }, ct);
            }
            else
            {
                // Return valid TLS 1.2 ServerHello when SNI is omitted
                var sh = TlsAndDnsWireTests.BuildMockServerHello(0x0303, 0xC02F, false);
                await stream.WriteAsync(sh, ct);
            }
            await stream.FlushAsync(ct);
        });

        var engine = new SmtpTlsDiagnosticEngine();
        var report = await engine.RunDiagnosticAsync(new SmtpDiagnosticRequest
        {
            TargetInput = "localhost",
            Port = server.Port,
            Mode = SmtpConnectionMode.StartTls,
            TestAllMxRecords = false,
            RunSniComparison = true,
            TimeoutSeconds = 5
        });

        var host = report.HostResults[0];
        Assert.NotNull(host.SniComparison, "SniComparison populated");
        Assert.True(host.SniComparison!.HasDiscrepancy, "Should detect SNI discrepancy");
        Assert.False(host.SniComparison.WithSniResult!.Succeeded, "With SNI failed");
        Assert.True(host.SniComparison.WithoutSniResult!.Succeeded, "Without SNI succeeded");
        Assert.True(host.Findings.Any(f => f.Code == "SNI_MISMATCH_BEHAVIOR"), "Finding SNI_MISMATCH_BEHAVIOR");
    }

    private static async Task TestImplicitTls()
    {
        using var cert = TlsAndDnsWireTests.CreateSelfSignedCert("CN=localhost", ["localhost"], DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), 2048);
        await using var server = new MockSmtpServer(async (stream, ct) =>
        {
            using var ssl = new SslStream(stream, leaveInnerStreamOpen: true);
            await ssl.AuthenticateAsServerAsync(cert, clientCertificateRequired: false, checkCertificateRevocation: false);
            var reader = new StreamReader(ssl, Encoding.ASCII, leaveOpen: true);
            var writer = new StreamWriter(ssl, new ASCIIEncoding(), leaveOpen: true) { NewLine = "\r\n", AutoFlush = true };
            await writer.WriteLineAsync("220 smtps.local Ready");
            _ = await reader.ReadLineAsync(ct);
            await writer.WriteLineAsync("250 smtps.local OK");
            _ = await reader.ReadLineAsync(ct);
            await writer.WriteLineAsync("221 Bye");
        });

        var engine = new SmtpTlsDiagnosticEngine();
        var report = await engine.RunDiagnosticAsync(new SmtpDiagnosticRequest
        {
            TargetInput = "127.0.0.1",
            Port = server.Port,
            Mode = SmtpConnectionMode.ImplicitTls,
            TestAllMxRecords = false,
            RunSniComparison = false,
            TimeoutSeconds = 5
        });

        var host = report.HostResults[0];
        Assert.True(host.SchannelNegotiationSucceeded, "Implicit TLS Schannel succeeded");
        Assert.True(host.SchannelPostTlsEhloSucceeded, "Implicit TLS EHLO succeeded");
    }

    private static async Task TestMidHandshakeEof()
    {
        await using var server = new MockSmtpServer(async (stream, ct) =>
        {
            var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
            var writer = new StreamWriter(stream, new ASCIIEncoding(), leaveOpen: true) { NewLine = "\r\n", AutoFlush = true };
            await writer.WriteLineAsync("220 eof.local ESMTP");
            _ = await reader.ReadLineAsync(ct);
            await writer.WriteLineAsync("250-eof.local");
            await writer.WriteLineAsync("250 STARTTLS");
            _ = await reader.ReadLineAsync(ct);
            await writer.WriteLineAsync("220 2.0.0 Ready");
            // Immediately drop TCP socket
        });

        var engine = new SmtpTlsDiagnosticEngine();
        var report = await engine.RunDiagnosticAsync(new SmtpDiagnosticRequest
        {
            TargetInput = "127.0.0.1",
            Port = server.Port,
            Mode = SmtpConnectionMode.StartTls,
            TestAllMxRecords = false,
            RunSniComparison = false,
            TimeoutSeconds = 5
        });

        var host = report.HostResults[0];
        Assert.Equal(DiagnosticStatus.Failed, host.OverallStatus, "EOF should fail cleanly");
        Assert.False(host.SchannelNegotiationSucceeded, "Schannel failed on EOF");
    }

    private static Task TestReportGeneration()
    {
        var analysis = SmtpErrorAnalyzer.Analyze(SmtpErrorAnalyzer.DefaultNicerSampleText + " <script>alert(1)</script>");
        var html = ReportGenerator.GenerateErrorAnalysisHtml(analysis);
        Assert.False(html.Contains("<script>alert(1)</script>", StringComparison.Ordinal), "HTML must escape script tags");
        Assert.Contains(html, "&lt;script&gt;", "Escaped tag present");
        Assert.Contains(html, "554", "HTML includes 554");
        Assert.Contains(html, "5.4.0", "HTML includes 5.4.0");

        var json = ReportGenerator.GenerateJson(analysis);
        Assert.Contains(json, "nicer.com.tw", "JSON includes domain");
        Assert.Contains(json, "永久性失敗", "JSON preserves unescaped Traditional Chinese");

        var template = ReportGenerator.GenerateBilingualItEscalationTemplate(null, analysis);
        Assert.Contains(template, "220.134.220.102", "Template includes IP");
        Assert.Contains(template, "English Summary", "Template includes English section");
        return Task.CompletedTask;
    }

    private static Task TestHistoryStoreRoundTrip()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "SmtpTlsAnalyzerTests_" + Guid.NewGuid().ToString("N"));
        try
        {
            var store = new HistoryStore(tempDir);
            var before = new SmtpDiagnosticReport
            {
                ReportId = "r1",
                ExecutedAtUtc = DateTimeOffset.UtcNow.AddHours(-1),
                Request = new SmtpDiagnosticRequest { TargetInput = "nicer.com.tw", Port = 25 },
                OverallStatus = DiagnosticStatus.Failed,
                SummaryZh = "TLS 1.2 failed",
                HostResults =
                [
                    new HostDiagnosticResult
                    {
                        TargetHost = "mail.nicer.com.tw",
                        ResolvedIp = "220.134.220.102",
                        Port = 25,
                        SupportsStartTls = true,
                        SchannelNegotiationSucceeded = false,
                        RawTlsProbes =
                        [
                            new TlsVersionProbeResult { ProtocolName = "TLS 1.2", Succeeded = false, Alert = TlsWireConstants.DecodeAlert(2, 40) }
                        ]
                    }
                ]
            };

            var after = new SmtpDiagnosticReport
            {
                ReportId = "r2",
                ExecutedAtUtc = DateTimeOffset.UtcNow,
                Request = new SmtpDiagnosticRequest { TargetInput = "nicer.com.tw", Port = 25 },
                OverallStatus = DiagnosticStatus.Healthy,
                SummaryZh = "All healthy",
                HostResults =
                [
                    new HostDiagnosticResult
                    {
                        TargetHost = "mail.nicer.com.tw",
                        ResolvedIp = "220.134.220.102",
                        Port = 25,
                        SupportsStartTls = true,
                        SchannelNegotiationSucceeded = true,
                        SchannelNegotiatedProtocol = "TLS 1.2",
                        RawTlsProbes =
                        [
                            new TlsVersionProbeResult { ProtocolName = "TLS 1.2", Succeeded = true, NegotiatedVersion = "TLS 1.2" }
                        ],
                        Certificate = new CertificateInspectionResult { Available = true, ChainValid = true }
                    }
                ]
            };

            var e1 = store.AddDiagnostic(before);
            var e2 = store.AddDiagnostic(after);
            var loaded = store.LoadAll();
            Assert.Equal(2, loaded.Count, "2 entries saved");

            var diff = HistoryStore.Compare(e1, e2);
            Assert.True(diff.Items.Any(i => i.Field == "整體狀態" && i.ChangeType == DiffChangeType.Improved), "Status improved");
            Assert.True(diff.Items.Any(i => i.Field == "原生探針 TLS 1.2" && i.ChangeType == DiffChangeType.Improved), "TLS 1.2 improved");
            Assert.Contains(diff.HeadlineZh, "改善", "Headline reports improvement");

            store.Delete([e1.Id]);
            Assert.Equal(1, store.LoadAll().Count, "1 entry after delete");
            store.Clear();
            Assert.Equal(0, store.LoadAll().Count, "0 entries after clear");
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
        return Task.CompletedTask;
    }

    private sealed class MockSmtpServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _acceptLoop;

        public int Port { get; }

        public MockSmtpServer(Func<NetworkStream, CancellationToken, Task> handler)
        {
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;

            _acceptLoop = Task.Run(async () =>
            {
                while (!_cts.IsCancellationRequested)
                {
                    TcpClient client;
                    try
                    {
                        client = await _listener.AcceptTcpClientAsync(_cts.Token);
                    }
                    catch
                    {
                        break;
                    }

                    _ = Task.Run(async () =>
                    {
                        using (client)
                        {
                            try
                            {
                                using var stream = client.GetStream();
                                await handler(stream, _cts.Token);
                            }
                            catch (Exception ex)
                            {
                                // Only helpful when diagnosing CI failures on real Windows Schannel
                                if (ex is not IOException && ex is not OperationCanceledException && ex is not EndOfStreamException)
                                    Console.Error.WriteLine($"[MockSmtpServer] {ex.GetType().Name}: {ex.Message}");
                            }
                        }
                    });
                }
            });
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _listener.Stop();
            try { await _acceptLoop; } catch { }
            _cts.Dispose();
        }
    }
}
