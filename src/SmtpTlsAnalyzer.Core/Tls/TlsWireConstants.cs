using SmtpTlsAnalyzer.Core.Models;

namespace SmtpTlsAnalyzer.Core.Tls;

public static class TlsWireConstants
{
    public const byte ContentTypeChangeCipherSpec = 0x14;
    public const byte ContentTypeAlert = 0x15;
    public const byte ContentTypeHandshake = 0x16;
    public const byte ContentTypeApplicationData = 0x17;

    public const byte HandshakeClientHello = 0x01;
    public const byte HandshakeServerHello = 0x02;

    public const ushort VersionTls10 = 0x0301;
    public const ushort VersionTls11 = 0x0302;
    public const ushort VersionTls12 = 0x0303;
    public const ushort VersionTls13 = 0x0304;

    public const ushort ExtServerName = 0x0000;
    public const ushort ExtSupportedGroups = 0x000A;
    public const ushort ExtEcPointFormats = 0x000B;
    public const ushort ExtSignatureAlgorithms = 0x000D;
    public const ushort ExtSupportedVersions = 0x002B;
    public const ushort ExtKeyShare = 0x0033;

    public static string FormatVersion(ushort version) => version switch
    {
        0x0300 => "SSL 3.0",
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        _ => $"Unknown (0x{version:X4})"
    };

    public static (string Name, string Strength) GetCipherSuiteInfo(ushort id)
    {
        if (CipherSuites.TryGetValue(id, out var info))
            return info;
        return ($"UNKNOWN_CIPHER_0x{id:X4}", "Unknown");
    }

    public static TlsAlertInfo DecodeAlert(byte level, byte code)
    {
        if (AlertDefinitions.TryGetValue(code, out var def))
        {
            return new TlsAlertInfo
            {
                Level = level,
                Code = code,
                Name = def.Name,
                DescriptionZh = def.DescriptionZh,
                DescriptionEn = def.DescriptionEn,
                CommonCauseZh = def.CommonCauseZh
            };
        }

        return new TlsAlertInfo
        {
            Level = level,
            Code = code,
            Name = $"unknown_alert_{code}",
            DescriptionZh = $"未知的 TLS Alert 代碼 ({code})",
            DescriptionEn = $"Unknown TLS Alert ({code})",
            CommonCauseZh = "請檢視對方郵件伺服器或防火牆 TLS 記錄以確認詳細原因。"
        };
    }

    private static readonly Dictionary<ushort, (string Name, string Strength)> CipherSuites = new()
    {
        // TLS 1.3 AEAD suites
        [0x1301] = ("TLS_AES_128_GCM_SHA256", "Strong"),
        [0x1302] = ("TLS_AES_256_GCM_SHA384", "Strong"),
        [0x1303] = ("TLS_CHACHA20_POLY1305_SHA256", "Strong"),
        [0x1304] = ("TLS_AES_128_CCM_SHA256", "Strong"),
        [0x1305] = ("TLS_AES_128_CCM_8_SHA256", "Strong"),

        // TLS 1.2 ECDHE AEAD (Modern / Strong)
        [0xC02B] = ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "Strong"),
        [0xC02C] = ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "Strong"),
        [0xC02F] = ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "Strong"),
        [0xC030] = ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "Strong"),
        [0xCCA8] = ("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "Strong"),
        [0xCCA9] = ("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "Strong"),
        [0xC0AC] = ("TLS_ECDHE_ECDSA_WITH_AES_128_CCM", "Strong"),
        [0xC0AD] = ("TLS_ECDHE_ECDSA_WITH_AES_256_CCM", "Strong"),

        // TLS 1.2 DHE AEAD
        [0x009E] = ("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "Strong"),
        [0x009F] = ("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "Strong"),
        [0xCCAA] = ("TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "Strong"),
        [0x00A2] = ("TLS_DHE_DSS_WITH_AES_128_GCM_SHA256", "Strong"),
        [0x00A3] = ("TLS_DHE_DSS_WITH_AES_256_GCM_SHA384", "Strong"),

        // TLS 1.2 / 1.1 / 1.0 ECDHE CBC (Legacy)
        [0xC009] = ("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "Legacy"),
        [0xC00A] = ("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "Legacy"),
        [0xC013] = ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "Legacy"),
        [0xC014] = ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "Legacy"),
        [0xC023] = ("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "Legacy"),
        [0xC024] = ("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "Legacy"),
        [0xC027] = ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "Legacy"),
        [0xC028] = ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "Legacy"),

        // Static RSA GCM (No PFS -> Legacy)
        [0x009C] = ("TLS_RSA_WITH_AES_128_GCM_SHA256", "Legacy"),
        [0x009D] = ("TLS_RSA_WITH_AES_256_GCM_SHA384", "Legacy"),

        // DHE CBC (Legacy)
        [0x0033] = ("TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "Legacy"),
        [0x0039] = ("TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "Legacy"),
        [0x0067] = ("TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "Legacy"),
        [0x006B] = ("TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", "Legacy"),
        [0x0032] = ("TLS_DHE_DSS_WITH_AES_128_CBC_SHA", "Legacy"),
        [0x0038] = ("TLS_DHE_DSS_WITH_AES_256_CBC_SHA", "Legacy"),
        [0x0040] = ("TLS_DHE_DSS_WITH_AES_128_CBC_SHA256", "Legacy"),
        [0x006A] = ("TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", "Legacy"),

        // Static RSA CBC (Legacy)
        [0x002F] = ("TLS_RSA_WITH_AES_128_CBC_SHA", "Legacy"),
        [0x0035] = ("TLS_RSA_WITH_AES_256_CBC_SHA", "Legacy"),
        [0x003C] = ("TLS_RSA_WITH_AES_128_CBC_SHA256", "Legacy"),
        [0x003D] = ("TLS_RSA_WITH_AES_256_CBC_SHA256", "Legacy"),
        [0x0041] = ("TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", "Legacy"),
        [0x0084] = ("TLS_RSA_WITH_CAMELLIA_256_CBC_SHA", "Legacy"),
        [0x0096] = ("TLS_RSA_WITH_SEED_CBC_SHA", "Legacy"),

        // Weak / Deprecated (3DES, RC4, DES, NULL, EXPORT, Anon)
        [0x000A] = ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "Weak"),
        [0x0016] = ("TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", "Weak"),
        [0x0013] = ("TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA", "Weak"),
        [0xC008] = ("TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", "Weak"),
        [0xC012] = ("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "Weak"),
        [0x0004] = ("TLS_RSA_WITH_RC4_128_MD5", "Weak"),
        [0x0005] = ("TLS_RSA_WITH_RC4_128_SHA", "Weak"),
        [0xC007] = ("TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", "Weak"),
        [0xC011] = ("TLS_ECDHE_RSA_WITH_RC4_128_SHA", "Weak"),
        [0x0009] = ("TLS_RSA_WITH_DES_CBC_SHA", "Weak"),
        [0x0015] = ("TLS_DHE_RSA_WITH_DES_CBC_SHA", "Weak"),
        [0x0001] = ("TLS_RSA_WITH_NULL_MD5", "Weak"),
        [0x0002] = ("TLS_RSA_WITH_NULL_SHA", "Weak"),
        [0x003B] = ("TLS_RSA_WITH_NULL_SHA256", "Weak"),
        [0x0018] = ("TLS_DH_anon_WITH_RC4_128_MD5", "Weak"),
        [0x001B] = ("TLS_DH_anon_WITH_3DES_EDE_CBC_SHA", "Weak"),
        [0x0034] = ("TLS_DH_anon_WITH_AES_128_CBC_SHA", "Weak"),
        [0x003A] = ("TLS_DH_anon_WITH_AES_256_CBC_SHA", "Weak"),
        [0xC018] = ("TLS_ECDH_anon_WITH_AES_128_CBC_SHA", "Weak"),
        [0xC019] = ("TLS_ECDH_anon_WITH_AES_256_CBC_SHA", "Weak"),
        [0x0003] = ("TLS_RSA_EXPORT_WITH_RC4_40_MD5", "Weak"),
        [0x0008] = ("TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", "Weak"),
    };

    private static readonly Dictionary<byte, (string Name, string DescriptionZh, string DescriptionEn, string CommonCauseZh)> AlertDefinitions = new()
    {
        [0] = ("close_notify", "對方正常關閉 TLS 連線", "Close notify", "伺服器在握手過程中主動結束連線，可能因逾時、不允許此來源 IP 或防火牆重置。"),
        [10] = ("unexpected_message", "收到非預期的 TLS 訊息", "Unexpected message", "可能是中間防火牆 / UTM / ESMTP ALG 竄改封包，或伺服器 TLS 堆疊狀態異常。"),
        [20] = ("bad_record_mac", "TLS 封包 MAC 驗證失敗", "Bad record MAC", "網路封包遭到干擾或中間代理/防毒設備異常解密重簽。"),
        [21] = ("decryption_failed", "解密失敗", "Decryption failed", "加密金鑰或封包內容不一致。"),
        [22] = ("record_overflow", "TLS 封包長度超過上限", "Record overflow", "對方設備回傳了過大的 TLS Record，常見於舊型或錯誤設定的閘道器。"),
        [30] = ("decompression_failure", "解壓縮失敗", "Decompression failure", "TLS 壓縮擴充協商異常。"),
        [40] = ("handshake_failure", "TLS 握手失敗（無共同加密套件或協定參數不相容）", "Handshake failure", "雙方沒有共同支援的 Cipher Suite、TLS 版本、簽章演算法或金鑰交換群組（常見於舊版郵件伺服器僅支援 3DES/CBC/弱 DH 或過舊 OpenSSL）。"),
        [41] = ("no_certificate", "未提供用戶端憑證", "No certificate (SSLv3)", "伺服器要求用戶端憑證 (mTLS)。"),
        [42] = ("bad_certificate", "憑證格式無效或已損毀", "Bad certificate", "伺服器憑證損毀或不符合用戶端驗證規則。"),
        [43] = ("unsupported_certificate", "不支援的憑證類型", "Unsupported certificate", "憑證演算法或金鑰類型不被接受。"),
        [44] = ("certificate_revoked", "憑證已被撤銷", "Certificate revoked", "憑證位於 CRL/OCSP 撤銷清單中。"),
        [45] = ("certificate_expired", "憑證已過期或尚未生效", "Certificate expired", "對方郵件伺服器的 SSL/TLS 憑證過期未續約，或系統時間誤差過大。"),
        [46] = ("certificate_unknown", "未知的憑證問題", "Certificate unknown", "伺服器或用戶端無法確認憑證有效性（常見於自簽憑證或缺漏中繼憑證）。"),
        [47] = ("illegal_parameter", "TLS 握手參數不合法", "Illegal parameter", "對方拒絕 ClientHello 中的某項參數（例如群組、簽章演算法或 key_share），常見於老舊 TLS 堆疊。"),
        [48] = ("unknown_ca", "不受信任的憑證簽發機構 (CA)", "Unknown CA", "缺少中繼/根憑證，或對方使用自簽憑證。"),
        [49] = ("access_denied", "存取被拒", "Access denied", "對方 TLS 政策拒絕此連線來源。"),
        [50] = ("decode_error", "TLS 訊息解碼錯誤", "Decode error", "對方無法解析 TLS 握手封包，可能為極舊版 TLS 實作或中間設備截斷封包。"),
        [51] = ("decrypt_error", "TLS 簽章/解密驗證錯誤", "Decrypt error", "握手金鑰交換驗證失敗。"),
        [60] = ("export_restriction", "出口加密等級限制", "Export restriction", "舊版匯出限制導致拒絕加密。"),
        [70] = ("protocol_version", "TLS 協定版本不被對方支援", "Protocol version not supported", "此測試的 TLS 版本已被對方停用，或對方只支援更舊的 TLS 1.0/1.1（或僅支援 TLS 1.2/1.3）。"),
        [71] = ("insufficient_security", "對方判定加密安全性不足", "Insufficient security", "對方拒絕過弱的 Cipher Suite 或 TLS 版本（例如停用 TLS 1.0/1.1 或非 PFS 套件）。"),
        [80] = ("internal_error", "對方伺服器 TLS 內部錯誤", "Internal error", "對方郵件伺服器本身 TLS 設定異常（常見如憑證檔/私鑰遺失、權限錯誤、OpenSSL 載入失敗或服務異常）。"),
        [86] = ("inappropriate_fallback", "不當的降級重試", "Inappropriate fallback", "用戶端降級 TLS 版本遭到 SCSV 防護拒絕。"),
        [90] = ("user_canceled", "握手被主動取消", "User canceled", "連線端取消此次 TLS 協商。"),
        [100] = ("no_renegotiation", "不允許重新協商", "No renegotiation", "伺服器不接受 TLS 重新協商。"),
        [109] = ("missing_extension", "缺少必要 TLS 擴充欄位", "Missing extension", "對方要求特定 TLS 擴充（例如 TLS 1.3 的 signature_algorithms 或 key_share）。"),
        [110] = ("unsupported_extension", "不支援的 TLS 擴充欄位", "Unsupported extension", "對方拒絕某項 ClientHello 擴充欄位。"),
        [112] = ("unrecognized_name", "無法辨識的 SNI 主機名稱", "Unrecognized name (SNI)", "對方郵件伺服器設定了嚴格的 SNI 名稱對應，但不認識目前連線的主機名稱；通常不帶 SNI 或改用正確 FQDN 可通過。"),
        [113] = ("bad_certificate_status_response", "OCSP 憑證狀態回應無效", "Bad certificate status response", "OCSP Stapling 設定異常。"),
        [114] = ("bad_certificate_hash_value", "憑證雜湊值不符", "Bad certificate hash value", "憑證雜湊檢查失敗。"),
        [115] = ("unknown_psk_identity", "未知的 PSK 身分", "Unknown PSK identity", "TLS 1.3 PSK 恢復階段失敗。"),
        [116] = ("certificate_required", "必須提供用戶端憑證", "Certificate required", "對方要求雙向 TLS 驗證 (mTLS)。"),
        [120] = ("no_application_protocol", "無共同應用層協定 (ALPN)", "No application protocol", "ALPN 協商失敗。"),
    };
}
