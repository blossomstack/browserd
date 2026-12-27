import Foundation
import Security

public enum SecretKind: String, Codable, CaseIterable, Identifiable {
    case password
    case totp

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .password: return "Password"
        case .totp: return "TOTP"
        }
    }
}

public enum TTLOption: String, CaseIterable, Identifiable {
    case m15 = "15m"
    case h1 = "1h"
    case h24 = "24h"
    case never = "Never"

    public var id: String { rawValue }

    public var seconds: Int? {
        switch self {
        case .m15: return 900
        case .h1: return 3600
        case .h24: return 86_400
        case .never: return nil
        }
    }
}

/// Shared pairing storage backed by App Group (`group.com.browserd.key`) + Keychain,
/// with clean fallback when running unsigned on iOS Simulator.
public final class PairingStore: ObservableObject {
    public static let shared = PairingStore()

    public static let appGroupID = "group.com.browserd.key"
    public static let defaultServerURL = "http://192.168.68.52:8420"

    private static let serverURLKey = "browserd_server_url"
    private static let keychainService = "com.browserd.key"
    private static let keychainAccount = "admin_token"
    private static let fallbackTokenKey = "browserd_admin_token_fallback"

    @Published public var serverURL: String
    @Published public var adminToken: String

    private let defaults: UserDefaults

    public init() {
        let suite = UserDefaults(suiteName: Self.appGroupID) ?? .standard
        self.defaults = suite
        self.serverURL = suite.string(forKey: Self.serverURLKey) ?? Self.defaultServerURL
        self.adminToken = Self.readTokenFromKeychain()
            ?? suite.string(forKey: Self.fallbackTokenKey)
            ?? ""
    }

    public var isPaired: Bool {
        !serverURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !adminToken.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    public func reload() {
        self.serverURL = defaults.string(forKey: Self.serverURLKey) ?? Self.defaultServerURL
        self.adminToken = Self.readTokenFromKeychain()
            ?? defaults.string(forKey: Self.fallbackTokenKey)
            ?? ""
    }

    public func save(serverURL: String, adminToken: String) {
        let cleanedURL = serverURL
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let cleanedToken = adminToken.trimmingCharacters(in: .whitespacesAndNewlines)

        let finalURL = cleanedURL.isEmpty ? Self.defaultServerURL : cleanedURL
        defaults.set(finalURL, forKey: Self.serverURLKey)

        if Self.writeTokenToKeychain(cleanedToken) {
            // Also keep shared App Group in sync so unsigned Simulator builds share cleanly
            defaults.removeObject(forKey: Self.fallbackTokenKey)
        } else {
            defaults.set(cleanedToken, forKey: Self.fallbackTokenKey)
        }

        self.serverURL = finalURL
        self.adminToken = cleanedToken
    }

    public func clearToken() {
        Self.deleteTokenFromKeychain()
        defaults.removeObject(forKey: Self.fallbackTokenKey)
        self.adminToken = ""
    }

    // MARK: - Pairing & URL Helpers

    /// Parse `browserd://pair?url=http://192.168.68.52:8420&token=...`
    public static func parsePairingURI(_ raw: String) -> (serverURL: String, token: String)? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let comps = URLComponents(string: trimmed),
              comps.scheme?.lowercased() == "browserd",
              (comps.host?.lowercased() == "pair" || comps.path.lowercased().contains("pair")),
              let items = comps.queryItems
        else {
            return nil
        }

        let urlVal = items.first(where: { $0.name == "url" })?.value?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let tokenVal = items.first(where: { $0.name == "token" })?.value?
            .trimmingCharacters(in: .whitespacesAndNewlines)

        guard let u = urlVal, !u.isEmpty, let t = tokenVal, !t.isEmpty else {
            return nil
        }
        return (u.trimmingCharacters(in: CharacterSet(charactersIn: "/")), t)
    }

    /// Derive canonical origin `scheme://host[:port]` (omitting default ports 80/443).
    public static func extractOrigin(from raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard let url = URL(string: candidate),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = url.host?.lowercased(),
              !host.isEmpty
        else {
            return nil
        }
        if let port = url.port {
            if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
                return "\(scheme)://\(host)"
            }
            return "\(scheme)://\(host):\(port)"
        }
        return "\(scheme)://\(host)"
    }

    /// Derive a clean suggested handle like `x_com_pass` or `github_com_2fa` from any URL/origin.
    public static func suggestHandle(from raw: String, kind: SecretKind = .password) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        let suffix = kind == .totp ? "2fa" : "pass"

        guard let url = URL(string: candidate), let rawHost = url.host?.lowercased() else {
            return "site_\(suffix)"
        }
        let host = rawHost.hasPrefix("www.") ? String(rawHost.dropFirst(4)) : rawHost
        let slug = host
            .map { ($0.isLetter || $0.isNumber) ? $0 : "_" }
            .reduce(into: "") { acc, ch in
                if ch == "_" && acc.last == "_" { return }
                acc.append(ch)
            }
            .trimmingCharacters(in: CharacterSet(charactersIn: "_"))

        return slug.isEmpty ? "site_\(suffix)" : "\(slug)_\(suffix)"
    }

    /// Extract issuer/account label from an `otpauth://totp/...` URI to suggest a handle.
    public static func suggestHandleFromOtpAuth(_ uri: String) -> String {
        guard let comps = URLComponents(string: uri.trimmingCharacters(in: .whitespacesAndNewlines)),
              comps.scheme?.lowercased() == "otpauth"
        else {
            return "site_2fa"
        }
        let issuer = comps.queryItems?.first(where: { $0.name.lowercased() == "issuer" })?.value
        let label = comps.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let source = (issuer?.isEmpty == false ? issuer! : label).lowercased()
        let slug = source
            .map { ($0.isLetter || $0.isNumber) ? $0 : "_" }
            .reduce(into: "") { acc, ch in
                if ch == "_" && acc.last == "_" { return }
                acc.append(ch)
            }
            .trimmingCharacters(in: CharacterSet(charactersIn: "_"))
        return slug.isEmpty ? "site_2fa" : "\(slug)_2fa"
    }

    // MARK: - Keychain Helpers

    private static func writeTokenToKeychain(_ token: String) -> Bool {
        guard let data = token.data(using: .utf8) else { return false }

        // Try App Group shared keychain first, then fall back to standard keychain (Simulator)
        if upsertKeychainItem(data: data, useAccessGroup: true) {
            return true
        }
        return upsertKeychainItem(data: data, useAccessGroup: false)
    }

    private static func upsertKeychainItem(data: Data, useAccessGroup: Bool) -> Bool {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: keychainAccount,
        ]
        if useAccessGroup {
            query[kSecAttrAccessGroup as String] = appGroupID
        }

        SecItemDelete(query as CFDictionary)

        var addQuery = query
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock

        let status = SecItemAdd(addQuery as CFDictionary, nil)
        return status == errSecSuccess
    }

    private static func readTokenFromKeychain() -> String? {
        if let val = queryKeychainItem(useAccessGroup: true) {
            return val
        }
        return queryKeychainItem(useAccessGroup: false)
    }

    private static func queryKeychainItem(useAccessGroup: Bool) -> String? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: keychainAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        if useAccessGroup {
            query[kSecAttrAccessGroup as String] = appGroupID
        }

        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    private static func deleteTokenFromKeychain() {
        for useGroup in [true, false] {
            var query: [String: Any] = [
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: keychainService,
                kSecAttrAccount as String: keychainAccount,
            ]
            if useGroup {
                query[kSecAttrAccessGroup as String] = appGroupID
            }
            SecItemDelete(query as CFDictionary)
        }
    }
}
