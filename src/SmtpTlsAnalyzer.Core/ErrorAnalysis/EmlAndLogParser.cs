using System.Text;
using System.Text.RegularExpressions;

namespace SmtpTlsAnalyzer.Core.ErrorAnalysis;

public sealed class ParsedImportDocument
{
    public string SourceFormat { get; set; } = "RawText"; // EmlDsn / SmtpLog
    public string ExtractedErrorText { get; set; } = string.Empty;
    public List<string> ExtractedLines { get; set; } = [];
    public string? RemoteMta { get; set; }
    public string? ReportingMta { get; set; }
    public string? FinalRecipient { get; set; }
    public string? DsnStatus { get; set; }
    public string? DiagnosticCode { get; set; }
    public string? Subject { get; set; }
}

/// <summary>
/// Parses .eml bounce messages (RFC 3464 multipart/report + message/delivery-status)
/// and .log/.txt SMTP transaction logs without external dependencies.
/// </summary>
public static class EmlAndLogParser
{
    public static ParsedImportDocument ParseFile(string filePath)
    {
        var ext = Path.GetExtension(filePath).ToLowerInvariant();
        var content = File.ReadAllText(filePath, Encoding.UTF8);
        return ext == ".eml" ? ParseEml(content) : ParseLog(content);
    }

    public static ParsedImportDocument ParseEml(string rawEml)
    {
        var doc = new ParsedImportDocument { SourceFormat = "EmlDsn" };
        var normalized = rawEml.Replace("\r\n", "\n");
        var headerEnd = normalized.IndexOf("\n\n", StringComparison.Ordinal);
        var headersText = headerEnd >= 0 ? normalized[..headerEnd] : normalized;
        var bodyText = headerEnd >= 0 ? normalized[(headerEnd + 2)..] : string.Empty;

        doc.Subject = ExtractHeader(headersText, "Subject");

        // Extract DSN block if present (message/delivery-status or direct RFC 3464 headers)
        var unfoldedAll = UnfoldMimeHeaders(normalized);
        var dsnStatus = ExtractDsnField(unfoldedAll, "Status");
        var remoteMta = ExtractDsnField(unfoldedAll, "Remote-MTA");
        var reportingMta = ExtractDsnField(unfoldedAll, "Reporting-MTA");
        var finalRecipient = ExtractDsnField(unfoldedAll, "Final-Recipient");
        var diagnosticCode = ExtractDsnField(unfoldedAll, "Diagnostic-Code");

        // Try decoding quoted-printable or base64 text/plain body parts if diagnostic code wasn't directly readable
        var decodedBody = TryDecodeMimeParts(headersText, bodyText);
        if (string.IsNullOrWhiteSpace(diagnosticCode) && !string.IsNullOrWhiteSpace(decodedBody))
        {
            diagnosticCode = ExtractDsnField(UnfoldMimeHeaders(decodedBody), "Diagnostic-Code");
            dsnStatus ??= ExtractDsnField(UnfoldMimeHeaders(decodedBody), "Status");
            remoteMta ??= ExtractDsnField(UnfoldMimeHeaders(decodedBody), "Remote-MTA");
            finalRecipient ??= ExtractDsnField(UnfoldMimeHeaders(decodedBody), "Final-Recipient");
        }

        doc.DsnStatus = dsnStatus;
        doc.RemoteMta = CleanMtaValue(remoteMta);
        doc.ReportingMta = CleanMtaValue(reportingMta);
        doc.FinalRecipient = CleanRecipientValue(finalRecipient);
        doc.DiagnosticCode = diagnosticCode;

        var sb = new StringBuilder();
        if (!string.IsNullOrWhiteSpace(doc.RemoteMta))
            sb.AppendLine($"Remote-MTA: {doc.RemoteMta}");
        if (!string.IsNullOrWhiteSpace(doc.FinalRecipient))
            sb.AppendLine($"Final-Recipient: {doc.FinalRecipient}");
        if (!string.IsNullOrWhiteSpace(doc.DsnStatus))
            sb.AppendLine($"Status: {doc.DsnStatus}");
        if (!string.IsNullOrWhiteSpace(doc.DiagnosticCode))
            sb.AppendLine($"Diagnostic-Code: {doc.DiagnosticCode}");

        if (sb.Length == 0)
        {
            sb.Append(string.IsNullOrWhiteSpace(decodedBody) ? bodyText : decodedBody);
        }
        else if (!string.IsNullOrWhiteSpace(decodedBody))
        {
            // Keep brief context if it contains "the server for the domain" or "Remote server returned"
            foreach (var line in decodedBody.Split('\n'))
            {
                var trimmed = line.Trim();
                if (trimmed.Contains("server for the domain", StringComparison.OrdinalIgnoreCase) ||
                    trimmed.Contains("Remote server returned", StringComparison.OrdinalIgnoreCase))
                {
                    sb.AppendLine(trimmed);
                }
            }
        }

        doc.ExtractedErrorText = sb.ToString().Trim();
        doc.ExtractedLines = doc.ExtractedErrorText
            .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();
        return doc;
    }

    public static ParsedImportDocument ParseLog(string rawLog)
    {
        var doc = new ParsedImportDocument { SourceFormat = "SmtpLog" };
        var matches = new List<string>();

        foreach (var rawLine in rawLog.Replace("\r\n", "\n").Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0)
                continue;

            var isErrorOrTls =
                Regex.IsMatch(line, @"\b[45]\d{2}\b\s+[45]\.\d\.\d+") ||
                Regex.IsMatch(line, @"\b[45]\d{2}[- ]") ||
                line.Contains("TLS Negotiation failed", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("STARTTLS", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("Remote server returned", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("Diagnostic-Code", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("handshake", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("certificate", StringComparison.OrdinalIgnoreCase);

            if (isErrorOrTls)
            {
                matches.Add(line);
            }
        }

        doc.ExtractedLines = matches;
        doc.ExtractedErrorText = matches.Count > 0 ? string.Join(Environment.NewLine, matches) : rawLog.Trim();
        return doc;
    }

    private static string TryDecodeMimeParts(string headersText, string bodyText)
    {
        var boundaryMatch = Regex.Match(headersText, @"boundary=""?([^"";\r\n]+)""?", RegexOptions.IgnoreCase);
        if (!boundaryMatch.Success)
        {
            var cte = ExtractHeader(headersText, "Content-Transfer-Encoding");
            return DecodeTransferEncoding(bodyText, cte);
        }

        var boundary = "--" + boundaryMatch.Groups[1].Value;
        var sb = new StringBuilder();
        foreach (var part in bodyText.Split(boundary, StringSplitOptions.RemoveEmptyEntries))
        {
            var p = part.TrimStart('\n');
            if (p.StartsWith("--", StringComparison.Ordinal) || p.Length < 4)
                continue;

            var splitIdx = p.IndexOf("\n\n", StringComparison.Ordinal);
            if (splitIdx < 0)
                continue;

            var pHeaders = p[..splitIdx];
            var pBody = p[(splitIdx + 2)..];
            var ct = ExtractHeader(pHeaders, "Content-Type") ?? string.Empty;
            if (ct.Contains("text/plain", StringComparison.OrdinalIgnoreCase) ||
                ct.Contains("message/delivery-status", StringComparison.OrdinalIgnoreCase) ||
                ct.Contains("rfc822-headers", StringComparison.OrdinalIgnoreCase) ||
                ct.Length == 0)
            {
                var cte = ExtractHeader(pHeaders, "Content-Transfer-Encoding");
                sb.AppendLine(DecodeTransferEncoding(pBody, cte));
            }
        }

        return sb.ToString().Trim();
    }

    private static string DecodeTransferEncoding(string text, string? encoding)
    {
        if (string.IsNullOrWhiteSpace(encoding))
            return text;

        var enc = encoding.Trim().ToLowerInvariant();
        if (enc == "base64")
        {
            try
            {
                var clean = Regex.Replace(text, @"\s+", "");
                return Encoding.UTF8.GetString(Convert.FromBase64String(clean));
            }
            catch
            {
                return text;
            }
        }

        if (enc == "quoted-printable")
        {
            var unfolded = text.Replace("=\n", "");
            var bytes = new List<byte>(unfolded.Length);
            for (var i = 0; i < unfolded.Length; i++)
            {
                if (unfolded[i] == '=' && i + 2 < unfolded.Length &&
                    int.TryParse(unfolded.AsSpan(i + 1, 2), System.Globalization.NumberStyles.HexNumber, null, out var b))
                {
                    bytes.Add((byte)b);
                    i += 2;
                }
                else
                {
                    bytes.Add((byte)unfolded[i]);
                }
            }
            return Encoding.UTF8.GetString(bytes.ToArray());
        }

        return text;
    }

    private static string UnfoldMimeHeaders(string text) =>
        Regex.Replace(text, @"\n[ \t]+", " ");

    private static string? ExtractHeader(string headersText, string name)
    {
        var unfolded = UnfoldMimeHeaders(headersText);
        var m = Regex.Match(unfolded, $@"^{Regex.Escape(name)}:\s*(.+)$", RegexOptions.Multiline | RegexOptions.IgnoreCase);
        return m.Success ? m.Groups[1].Value.Trim() : null;
    }

    private static string? ExtractDsnField(string unfoldedText, string fieldName)
    {
        var m = Regex.Match(unfoldedText, $@"^{Regex.Escape(fieldName)}:\s*(.+)$", RegexOptions.Multiline | RegexOptions.IgnoreCase);
        return m.Success ? m.Groups[1].Value.Trim() : null;
    }

    private static string? CleanMtaValue(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;
        var semi = value.IndexOf(';');
        return semi >= 0 ? value[(semi + 1)..].Trim() : value.Trim();
    }

    private static string? CleanRecipientValue(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;
        var semi = value.IndexOf(';');
        return semi >= 0 ? value[(semi + 1)..].Trim() : value.Trim();
    }
}
