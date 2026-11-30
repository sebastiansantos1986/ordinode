import Foundation
import Security

/// The agent's key pair and client certificate (module M4; see README "Identity").
///
/// - Only the root LaunchDaemon (`ordinode-agentd`) creates and uses the identity.
/// - The key is an ECDSA P-256 key created with `SecKeyCreateRandomKey` as a permanent, non-extractable
///   item in the System keychain (`/Library/Keychains/System.keychain`, usable only by root), tagged
///   `com.ordinode.agent.key.<uuid>`, with an access list that trusts only the daemon executable. A
///   new key is created for every CSR (enrollment and renewal); the previous key is deleted once the
///   new certificate is in. Logged-in users cannot use the key, so they cannot report as this Mac.
/// - The CSR is a DER PKCS#10 `CertificationRequest` built here by hand (Security.framework has no CSR
///   API): CN=ordinode-agent-request (ignored by the server), the key's SubjectPublicKeyInfo, no
///   attributes, signed with `SecKeyCreateSignature(.ecdsaSignatureMessageX962SHA256)`.
/// - The issued certificate is added to the keychain; `SecIdentityCreateWithCertificate` joins it with the
///   key into the `SecIdentity` that answers the TLS client-certificate challenge.
/// - `identity.json` (/Library/Application Support/Ordinode, root, mode 0600) records the key tag, the
///   certificate and the Ordinode CA certificates (pinned TLS anchors). It holds no secret.
///
/// Not compiled or run in the Ordinode repository's CI (no macOS there). The Secure Enclave
/// (`kSecAttrTokenIDSecureEnclave`) needs a Developer ID-signed app with a keychain access group, so the
/// ad-hoc-signed test build uses a regular keychain key; switch once the agent is properly signed.
/// The System keychain APIs used here (SecKeychainOpen, SecAccessCreate, SecTrustedApplication) are
/// deprecated but are still the only way for a daemon to choose the System keychain and an access list;
/// expect deprecation warnings.
enum AgentIdentity {
    private static let tagPrefix = "com.ordinode.agent.key."
    private static let label = "Ordinode Agent"
    private static let lock = NSLock()
    /// Tag of the key created by the last `createKeyAndCSR` and not yet joined to a certificate.
    private static var pendingTag: String?

    private struct State: Codable {
        var keyTag: String
        var certificate: Data
        var caCertificates: [Data]
    }

    enum IdentityError: LocalizedError {
        case keychain(String, OSStatus)
        case key(String)
        case certificate(String)

        var errorDescription: String? {
            switch self {
            case let .keychain(what, status):
                let message = SecCopyErrorMessageString(status, nil) as String? ?? "OSStatus \(status)"
                return "Keychain error (\(what)): \(message)"
            case let .key(what): return "Agent key error: \(what)"
            case let .certificate(what): return "Agent certificate error: \(what)"
            }
        }
    }

    // MARK: - Public API used by APIClient / AgentModel

    /// Creates a new key in the keychain and returns a DER PKCS#10 request for it.
    static func createKeyAndCSR() throws -> Data {
        lock.lock(); defer { lock.unlock() }
        guard geteuid() == 0 else { throw IdentityError.key("the agent identity is created only by the root daemon") }
        if let stale = pendingTag { deleteKey(tag: stale) }
        let tag = tagPrefix + UUID().uuidString
        let keychain = try systemKeychain()
        let access = try daemonOnlyAccess()
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecUseKeychain as String: keychain,
            kSecAttrAccess as String: access,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrIsExtractable as String: false,
                kSecAttrApplicationTag as String: Data(tag.utf8),
                kSecAttrLabel as String: label
            ] as [String: Any]
        ]
        var error: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw IdentityError.key("SecKeyCreateRandomKey failed: \(error?.takeRetainedValue().localizedDescription ?? "unknown")")
        }
        pendingTag = tag
        do {
            return try buildCSR(privateKey: privateKey)
        } catch {
            deleteKey(tag: tag)
            pendingTag = nil
            throw error
        }
    }

    /// Stores the certificate issued for the pending key, makes it the current identity and deletes the
    /// previous certificate and key.
    static func storeCertificate(_ der: Data, caCertificates: [Data]) throws {
        lock.lock(); defer { lock.unlock() }
        guard let tag = pendingTag, let privateKey = loadKey(tag: tag) else {
            throw IdentityError.key("no pending key for this certificate (restart enrollment)")
        }
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData) else {
            throw IdentityError.certificate("the server returned an invalid certificate")
        }
        // The certificate must be for our key.
        guard let certKey = SecCertificateCopyKey(certificate),
              let certPublic = SecKeyCopyExternalRepresentation(certKey, nil) as Data?,
              let ourPublic = SecKeyCopyPublicKey(privateKey).flatMap({ SecKeyCopyExternalRepresentation($0, nil) as Data? }),
              certPublic == ourPublic else {
            throw IdentityError.certificate("the issued certificate does not match the agent key")
        }
        let keychain = try systemKeychain()
        let add: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecValueRef as String: certificate,
            kSecAttrLabel as String: label,
            kSecUseKeychain as String: keychain
        ]
        let status = SecItemAdd(add as CFDictionary, nil)
        guard status == errSecSuccess || status == errSecDuplicateItem else { throw IdentityError.keychain("add certificate", status) }
        var identity: SecIdentity?
        let idStatus = SecIdentityCreateWithCertificate(keychain, certificate, &identity)
        guard idStatus == errSecSuccess, identity != nil else { throw IdentityError.keychain("find identity", idStatus) }

        let previous = loadState()
        try saveState(State(keyTag: tag, certificate: der, caCertificates: caCertificates))
        pendingTag = nil
        if let previous, previous.keyTag != tag {
            deleteCertificate(previous.certificate)
            deleteKey(tag: previous.keyTag)
        }
    }

    /// The current client identity (key + certificate), or nil when not enrolled.
    static func identity() -> SecIdentity? {
        lock.lock(); defer { lock.unlock() }
        guard let state = loadState(), let certificate = SecCertificateCreateWithData(nil, state.certificate as CFData),
              let keychain = try? systemKeychain() else { return nil }
        var identity: SecIdentity?
        guard SecIdentityCreateWithCertificate(keychain, certificate, &identity) == errSecSuccess else { return nil }
        return identity
    }

    /// Ordinode's CA certificates from the enrollment response (extra TLS anchors).
    static func pinnedCACertificates() -> [SecCertificate] {
        lock.lock(); defer { lock.unlock() }
        return (loadState()?.caCertificates ?? []).compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
    }

    static var isEnrolled: Bool { identity() != nil }

    /// Removes the identity (certificate, key and state). Used after a 401 when a new token is available,
    /// and by uninstall.
    static func reset() {
        lock.lock(); defer { lock.unlock() }
        if let state = loadState() {
            deleteCertificate(state.certificate)
            deleteKey(tag: state.keyTag)
        }
        if let tag = pendingTag { deleteKey(tag: tag) }
        pendingTag = nil
        try? FileManager.default.removeItem(at: stateURL)
    }

    // MARK: - CSR (DER)

    private static func buildCSR(privateKey: SecKey) throws -> Data {
        guard let publicKey = SecKeyCopyPublicKey(privateKey),
              let point = SecKeyCopyExternalRepresentation(publicKey, nil) as Data?,
              point.count == 65, point.first == 0x04 else {
            throw IdentityError.key("cannot read the P-256 public key")
        }
        let oidCommonName: [UInt8] = [0x06, 0x03, 0x55, 0x04, 0x03]
        let oidECPublicKey: [UInt8] = [0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]
        let oidPrime256v1: [UInt8] = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
        let oidECDSAWithSHA256: [UInt8] = [0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]

        let subject = DER.sequence(DER.set(DER.sequence(oidCommonName + DER.utf8String("ordinode-agent-request"))))
        let spki = DER.sequence(DER.sequence(oidECPublicKey + oidPrime256v1) + DER.bitString([UInt8](point)))
        let attributes: [UInt8] = [0xA0, 0x00] // [0] IMPLICIT SET OF Attribute, empty
        let info = DER.sequence([0x02, 0x01, 0x00] + subject + spki + attributes)

        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(privateKey, .ecdsaSignatureMessageX962SHA256, Data(info) as CFData, &error) as Data? else {
            throw IdentityError.key("signing the CSR failed: \(error?.takeRetainedValue().localizedDescription ?? "unknown")")
        }
        return Data(DER.sequence(info + DER.sequence(oidECDSAWithSHA256) + DER.bitString([UInt8](signature))))
    }

    // MARK: - Keychain helpers

    /// The System keychain. Only root can use the keys in it.
    private static func systemKeychain() throws -> SecKeychain {
        var keychain: SecKeychain?
        let status = SecKeychainOpen(AgentPaths.systemKeychain, &keychain)
        guard status == errSecSuccess, let keychain else { throw IdentityError.keychain("open the System keychain", status) }
        return keychain
    }

    /// Access list for the private key: only this executable (the daemon) may use it without an
    /// administrator's authorization (an empty list would prompt; nil would allow any application).
    private static func daemonOnlyAccess() throws -> SecAccess {
        var daemon: SecTrustedApplication?
        var status = SecTrustedApplicationCreateFromPath(nil, &daemon)
        guard status == errSecSuccess, let daemon else { throw IdentityError.keychain("trusted application", status) }
        var access: SecAccess?
        status = SecAccessCreate(label as CFString, [daemon] as CFArray, &access)
        guard status == errSecSuccess, let access else { throw IdentityError.keychain("access list", status) }
        return access
    }

    /// Restricts a keychain query to the System keychain.
    private static func inSystemKeychain(_ query: [String: Any]) -> [String: Any] {
        guard let keychain = try? systemKeychain() else { return query }
        var scoped = query
        scoped[kSecMatchSearchList as String] = [keychain] as CFArray
        return scoped
    }

    private static func loadKey(tag: String) -> SecKey? {
        let query = inSystemKeychain([
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ])
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess, let item else { return nil }
        return (item as! SecKey) // swiftlint:disable:this force_cast (kSecClassKey always returns SecKey)
    }

    private static func deleteKey(tag: String) {
        let query = inSystemKeychain([kSecClass as String: kSecClassKey, kSecAttrApplicationTag as String: Data(tag.utf8)])
        SecItemDelete(query as CFDictionary)
    }

    private static func deleteCertificate(_ der: Data) {
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData) else { return }
        let query = inSystemKeychain([kSecClass as String: kSecClassCertificate, kSecValueRef as String: certificate])
        SecItemDelete(query as CFDictionary)
    }

    // MARK: - State file

    /// Root-only state directory, created and checked by AgentPaths.prepareStateDirectory().
    private static var stateURL: URL { AgentPaths.identity }

    private static func loadState() -> State? {
        guard let data = try? Data(contentsOf: stateURL) else { return nil }
        return try? JSONDecoder().decode(State.self, from: data)
    }

    private static func saveState(_ state: State) throws {
        let data = try JSONEncoder().encode(state)
        try data.write(to: stateURL, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: stateURL.path)
    }
}

/// Minimal DER encoder for the CSR.
private enum DER {
    static func length(_ count: Int) -> [UInt8] {
        if count < 0x80 { return [UInt8(count)] }
        var bytes: [UInt8] = []
        var value = count
        while value > 0 { bytes.insert(UInt8(value & 0xFF), at: 0); value >>= 8 }
        return [0x80 | UInt8(bytes.count)] + bytes
    }

    static func tlv(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] { [tag] + length(content.count) + content }
    static func sequence(_ content: [UInt8]) -> [UInt8] { tlv(0x30, content) }
    static func set(_ content: [UInt8]) -> [UInt8] { tlv(0x31, content) }
    static func utf8String(_ value: String) -> [UInt8] { tlv(0x0C, [UInt8](value.utf8)) }
    /// BIT STRING with no unused bits.
    static func bitString(_ content: [UInt8]) -> [UInt8] { tlv(0x03, [0x00] + content) }
}
