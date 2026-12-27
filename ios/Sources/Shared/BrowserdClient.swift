import Foundation

public struct LightpandaStatus: Codable, Sendable {
    public let mode: String?
    public let running: Bool?
    public let activeSessions: Int?

    enum CodingKeys: String, CodingKey {
        case mode
        case running
        case activeSessions = "active_sessions"
    }
}

public struct HealthResponse: Codable, Sendable {
    public let status: String
    public let service: String?
    public let version: String?
    public let sessions: Int?
    public let defaultEngine: String?
    public let lightpanda: LightpandaStatus?

    enum CodingKeys: String, CodingKey {
        case status
        case service
        case version
        case sessions
        case defaultEngine = "default_engine"
        case lightpanda
    }
}

public struct AdminStatusResponse: Codable, Sendable {
    public let status: String
    public let version: String?
    public let sessions: Int?
    public let secrets: Int?
    public let defaultEngine: String?
    public let lightpanda: LightpandaStatus?

    enum CodingKeys: String, CodingKey {
        case status
        case version
        case sessions
        case secrets
        case defaultEngine = "default_engine"
        case lightpanda
    }
}

public struct SecretMetadata: Codable, Identifiable, Equatable, Sendable {
    public let handle: String
    public let kind: SecretKind
    public let allowedOrigins: [String]
    public let expiresAt: String?
    public let ephemeral: Bool

    public var id: String { handle }

    enum CodingKeys: String, CodingKey {
        case handle
        case kind
        case allowedOrigins = "allowed_origins"
        case expiresAt = "expires_at"
        case ephemeral
    }

    public var expiryDate: Date? {
        guard let expiresAt else { return nil }
        let isoFrac = ISO8601DateFormatter()
        isoFrac.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = isoFrac.date(from: expiresAt) { return d }
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime]
        return iso.date(from: expiresAt)
    }
}

private struct SecretsListEnvelope: Codable {
    let secrets: [SecretMetadata]
}

private struct PutSecretResponse: Codable {
    let secret: SecretMetadata
}

private struct DeleteSecretResponse: Codable {
    let deleted: Bool
}

private struct ErrorEnvelope: Codable {
    let error: String
}

public enum BrowserdClientError: LocalizedError {
    case invalidServerURL
    case missingAdminToken
    case unauthorized
    case serverError(statusCode: Int, message: String)
    case network(String)

    public var errorDescription: String? {
        switch self {
        case .invalidServerURL:
            return "Invalid browserd server URL. Check Settings."
        case .missingAdminToken:
            return "Not paired yet. Scan the pairing QR code or enter your admin token in BrowserdKey Settings."
        case .unauthorized:
            return "Admin token rejected (401). Re-pair in BrowserdKey Settings."
        case .serverError(let code, let message):
            return "browserd error (\(code)): \(message)"
        case .network(let msg):
            return "Network error: \(msg)"
        }
    }
}

/// Async URLSession client for browserd's REST & admin secret endpoints.
public struct BrowserdClient: Sendable {
    public let baseURL: String
    public let adminToken: String

    private let session: URLSession

    public init(baseURL: String, adminToken: String) {
        self.baseURL = baseURL.trimmingCharacters(in: CharacterSet(charactersIn: "/ "))
        self.adminToken = adminToken.trimmingCharacters(in: .whitespacesAndNewlines)

        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 10
        config.timeoutIntervalForResource = 15
        self.session = URLSession(configuration: config)
    }

    public init(store: PairingStore = .shared) {
        self.init(baseURL: store.serverURL, adminToken: store.adminToken)
    }

    public func fetchHealth() async throws -> HealthResponse {
        let req = try makeRequest(path: "/health", method: "GET", requireAuth: false)
        return try await perform(req, decode: HealthResponse.self)
    }

    public func fetchAdminStatus() async throws -> AdminStatusResponse {
        let req = try makeRequest(path: "/admin/status", method: "GET", requireAuth: true)
        return try await perform(req, decode: AdminStatusResponse.self)
    }

    public func listSecrets() async throws -> [SecretMetadata] {
        let req = try makeRequest(path: "/secrets", method: "GET", requireAuth: false)
        let env = try await perform(req, decode: SecretsListEnvelope.self)
        return env.secrets
    }

    @discardableResult
    public func putSecret(
        handle: String,
        kind: SecretKind,
        value: String,
        allowedOrigins: [String],
        ttlSecs: Int?,
        ephemeral: Bool
    ) async throws -> SecretMetadata {
        struct PutBody: Encodable {
            let action = "put"
            let handle: String
            let kind: SecretKind
            let value: String
            let allowed_origins: [String]
            let ttl_secs: Int?
            let ephemeral: Bool
        }
        var req = try makeRequest(path: "/admin/secrets", method: "POST", requireAuth: true)
        req.httpBody = try JSONEncoder().encode(
            PutBody(
                handle: handle,
                kind: kind,
                value: value,
                allowed_origins: allowedOrigins,
                ttl_secs: ttlSecs,
                ephemeral: ephemeral
            )
        )
        let resp = try await perform(req, decode: PutSecretResponse.self)
        return resp.secret
    }

    @discardableResult
    public func deleteSecret(handle: String) async throws -> Bool {
        struct DeleteBody: Encodable {
            let action = "delete"
            let handle: String
        }
        var req = try makeRequest(path: "/admin/secrets", method: "POST", requireAuth: true)
        req.httpBody = try JSONEncoder().encode(DeleteBody(handle: handle))
        let resp = try await perform(req, decode: DeleteSecretResponse.self)
        return resp.deleted
    }

    // MARK: - Helpers

    private func makeRequest(path: String, method: String, requireAuth: Bool) throws -> URLRequest {
        guard let url = URL(string: "\(baseURL)\(path)") else {
            throw BrowserdClientError.invalidServerURL
        }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if requireAuth {
            guard !adminToken.isEmpty else {
                throw BrowserdClientError.missingAdminToken
            }
            req.setValue("Bearer \(adminToken)", forHTTPHeaderField: "Authorization")
        }
        return req
    }

    private func perform<T: Decodable>(_ req: URLRequest, decode type: T.Type) async throws -> T {
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: req)
        } catch {
            throw BrowserdClientError.network(error.localizedDescription)
        }

        guard let http = response as? HTTPURLResponse else {
            throw BrowserdClientError.network("Non-HTTP response")
        }

        if http.statusCode == 401 {
            throw BrowserdClientError.unauthorized
        }

        guard (200..<300).contains(http.statusCode) else {
            let msg = (try? JSONDecoder().decode(ErrorEnvelope.self, from: data).error)
                ?? String(data: data, encoding: .utf8)
                ?? HTTPURLResponse.localizedString(forStatusCode: http.statusCode)
            throw BrowserdClientError.serverError(statusCode: http.statusCode, message: msg)
        }

        do {
            return try JSONDecoder().decode(T.self, from: data)
        } catch {
            throw BrowserdClientError.network("Failed to decode response: \(error.localizedDescription)")
        }
    }
}
