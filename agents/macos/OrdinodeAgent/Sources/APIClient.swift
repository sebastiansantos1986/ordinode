import Foundation
import Security

// Ordinode Agent API client (ported from the PatchOps agent; see docs/merge-patchops.md, module M4).
//
// Identity: no shared secret and no bearer token. On first start the agent creates a P-256 key in the
// login keychain (AgentIdentity), sends a PKCS#10 CSR with the short-lived enrollment token to
// POST /agent/v1/enroll and stores the returned client certificate next to the key. Every other call is
// authenticated with that certificate (mutual TLS: the URLSession delegate answers the server's client
// certificate challenge with the agent identity).

enum APIError: LocalizedError {
    case invalidURL
    case rejected(Int, String)
    case notEnrolled
    case notImplemented(String)

    var errorDescription: String? {
        switch self {
        case .invalidURL: return "The Ordinode server URL is invalid."
        case let .rejected(status, message): return "Ordinode returned \(status): \(message)"
        case .notEnrolled: return "The agent is not enrolled yet."
        case let .notImplemented(what): return "Not implemented yet: \(what)"
        }
    }

    var status: Int? {
        if case let .rejected(status, _) = self { return status }
        return nil
    }
}

struct APIClient {
    static let agentVersion = "0.6.0"
    private static let agentPath = "/agent/v1"

    private let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return encoder
    }()

    /// POST /agent/v1/enroll (no client certificate). Creates the key, sends the CSR and stores the issued certificate.
    func enroll(snapshot: DeviceSnapshot, settings: AgentSettings) async throws -> EnrollmentResponse {
        guard !settings.enrollmentToken.isEmpty else { throw APIError.notEnrolled }
        let csr = try AgentIdentity.createKeyAndCSR()
        let body = EnrollmentRequest(
            token: settings.enrollmentToken,
            csr: csr.base64EncodedString(),
            platform: "macos",
            serialNumber: snapshot.serialNumber,
            hostname: snapshot.hostname,
            model: snapshot.model,
            architecture: snapshot.architecture,
            agentVersion: APIClient.agentVersion
        )
        let data = try await send(method: "POST", path: "/enroll", body: try encoder.encode(body), settings: settings, authenticated: false)
        let response = try JSONDecoder().decode(EnrollmentResponse.self, from: data)
        guard let certificate = Data(base64Encoded: response.certificate) else { throw APIError.rejected(0, "invalid certificate in the enrollment response") }
        try AgentIdentity.storeCertificate(certificate, caCertificates: response.caCertificates.compactMap { Data(base64Encoded: $0) })
        return response
    }

    /// POST /agent/v1/renew with a fresh CSR (authenticated by the current certificate).
    func renew(settings: AgentSettings) async throws {
        let csr = try AgentIdentity.createKeyAndCSR()
        let data = try await send(method: "POST", path: "/renew", body: try encoder.encode(["csr": csr.base64EncodedString()]), settings: settings)
        let response = try JSONDecoder().decode(EnrollmentResponse.self, from: data)
        guard let certificate = Data(base64Encoded: response.certificate) else { throw APIError.rejected(0, "invalid certificate in the renewal response") }
        try AgentIdentity.storeCertificate(certificate, caCertificates: response.caCertificates.compactMap { Data(base64Encoded: $0) })
    }

    /// POST /agent/v1/heartbeat then POST /agent/v1/inventory. Returns the heartbeat result (policy, renewal hint).
    func upload(snapshot: DeviceSnapshot, settings: AgentSettings) async throws -> HeartbeatResponse {
        var heartbeat: [String: Any] = [
            "seen_at": snapshot.capturedAt,
            "hostname": snapshot.hostname,
            "model": snapshot.model,
            "architecture": snapshot.architecture,
            "agent_version": APIClient.agentVersion,
            "uptime_seconds": snapshot.uptimeSeconds,
            "last_reboot_at": snapshot.lastRebootAt,
            "reboot_pending": false,
            "online": true
        ]
        if let battery = snapshot.batteryPercent { heartbeat["battery_percent"] = battery }
        let result = try await send(method: "POST", path: "/heartbeat", body: try JSONSerialization.data(withJSONObject: heartbeat), settings: settings)
        let inventory = InventoryUpload(capturedAt: snapshot.capturedAt, os: snapshot.os, software: snapshot.software)
        _ = try await send(method: "POST", path: "/inventory", body: try encoder.encode(inventory), settings: settings)
        return try JSONDecoder().decode(HeartbeatResponse.self, from: result)
    }

    /// GET /agent/v1/notifications: queued popups for this device.
    func fetchNotifications(settings: AgentSettings) async throws -> [RemoteNotification] {
        let data = try await send(method: "GET", path: "/notifications", body: nil, settings: settings)
        return try JSONDecoder().decode(NotificationEnvelope.self, from: data).items
    }

    /// GET /agent/v1/policy.
    func fetchPolicy(settings: AgentSettings) async throws -> RemoteAgentPolicy {
        try JSONDecoder().decode(RemoteAgentPolicy.self, from: try await send(method: "GET", path: "/policy", body: nil, settings: settings))
    }

    /// POST /agent/v1/notifications/{id}/ack.
    func acknowledgeNotification(_ notificationID: String, settings: AgentSettings) async throws {
        _ = try await send(method: "POST", path: "/notifications/\(try escape(notificationID))/ack", body: Data("{}".utf8), settings: settings)
    }

    /// POST /agent/v1/notifications/{id}/actions (simulation only; idempotent by action_id).
    func recordNotification(action: String, notificationID: String, settings: AgentSettings) async throws {
        let payload = ["action_id": UUID().uuidString, "action": action]
        _ = try await send(method: "POST", path: "/notifications/\(try escape(notificationID))/actions", body: try JSONSerialization.data(withJSONObject: payload), settings: settings)
    }

    private func escape(_ component: String) throws -> String {
        guard let value = component.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed.subtracting(CharacterSet(charactersIn: "/"))) else { throw APIError.invalidURL }
        return value
    }

    private func send(method: String, path: String, body: Data?, settings: AgentSettings, authenticated: Bool = true) async throws -> Data {
        let base = settings.serverURL.hasSuffix("/") ? String(settings.serverURL.dropLast()) : settings.serverURL
        guard let url = URL(string: base + APIClient.agentPath + path), url.scheme == "https" || url.host == "127.0.0.1" || url.host == "localhost" else { throw APIError.invalidURL }
        var request = URLRequest(url: url)
        request.httpMethod = method
        if let body {
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = body
        }
        let delegate = ClientCertificateDelegate(useIdentity: authenticated)
        let session = URLSession(configuration: .ephemeral, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let (responseData, response) = try await session.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else { throw APIError.rejected(status, String(data: responseData, encoding: .utf8) ?? "Unknown error") }
        return responseData
    }
}

/// Answers TLS client-certificate challenges with the agent identity and, when the server certificate was
/// issued by Ordinode's own CA (tls_auto), trusts that CA (pinned from the enrollment response).
final class ClientCertificateDelegate: NSObject, URLSessionTaskDelegate {
    private let useIdentity: Bool

    init(useIdentity: Bool) { self.useIdentity = useIdentity }

    func urlSession(_ session: URLSession, task: URLSessionTask, didReceive challenge: URLAuthenticationChallenge) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        switch challenge.protectionSpace.authenticationMethod {
        case NSURLAuthenticationMethodClientCertificate:
            guard useIdentity, let identity = AgentIdentity.identity() else { return (.cancelAuthenticationChallenge, nil) }
            return (.useCredential, URLCredential(identity: identity, certificates: nil, persistence: .forSession))
        case NSURLAuthenticationMethodServerTrust:
            guard let trust = challenge.protectionSpace.serverTrust else { return (.performDefaultHandling, nil) }
            let anchors = AgentIdentity.pinnedCACertificates()
            if anchors.isEmpty { return (.performDefaultHandling, nil) }
            SecTrustSetAnchorCertificates(trust, anchors as CFArray)
            SecTrustSetAnchorCertificatesOnly(trust, false)
            var error: CFError?
            return SecTrustEvaluateWithError(trust, &error) ? (.useCredential, URLCredential(trust: trust)) : (.cancelAuthenticationChallenge, nil)
        default:
            return (.performDefaultHandling, nil)
        }
    }
}

/// The agent key pair and client certificate in the user's login keychain.
///
/// TODO(M4): implement and test on macOS 13+:
///  - createKeyAndCSR: SecKeyCreateRandomKey (kSecAttrKeyTypeECSECPrimeRandom, 256 bits, permanent,
///    kSecAttrApplicationTag "com.ordinode.agent.key", kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
///    replacing a previous pending key), then build a DER PKCS#10 CertificationRequest by hand:
///    SEQUENCE { CertificationRequestInfo { version 0, subject CN=ordinode-agent-request,
///    SubjectPublicKeyInfo { id-ecPublicKey, prime256v1, SecKeyCopyExternalRepresentation(public) },
///    [0] {} }, ecdsa-with-SHA256, BIT STRING SecKeyCreateSignature(.ecdsaSignatureMessageX962SHA256) }.
///    The server ignores the subject and checks the signature.
///  - storeCertificate: SecCertificateCreateWithData + SecItemAdd(kSecClassCertificate) so that
///    SecIdentity (key + certificate) can be found; delete the previous certificate and key; persist
///    the CA certificates (pinned anchors) in Application Support.
///  - identity: SecItemCopyMatching(kSecClassIdentity, label/tag) -> SecIdentity.
enum AgentIdentity {
    static func createKeyAndCSR() throws -> Data { throw APIError.notImplemented("CSR generation (AgentIdentity.createKeyAndCSR)") }
    static func storeCertificate(_ der: Data, caCertificates: [Data]) throws { throw APIError.notImplemented("certificate storage (AgentIdentity.storeCertificate)") }
    static func identity() -> SecIdentity? { nil }
    static func pinnedCACertificates() -> [SecCertificate] { [] }
    static var isEnrolled: Bool { identity() != nil }
}

private struct EnrollmentRequest: Encodable {
    let token: String
    let csr: String
    let platform: String
    let serialNumber: String
    let hostname: String
    let model: String
    let architecture: String
    let agentVersion: String

    enum CodingKeys: String, CodingKey {
        case token, csr, platform, hostname, model, architecture
        case serialNumber = "serial_number"
        case agentVersion = "agent_version"
    }
}

private struct InventoryUpload: Encodable {
    let capturedAt: String
    let os: OSInventory
    let software: [SoftwareItem]

    enum CodingKeys: String, CodingKey {
        case os, software
        case capturedAt = "captured_at"
    }
}
