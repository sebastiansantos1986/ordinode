import CryptoKit
import Foundation

/// The Ordinode Agent for macOS: a root LaunchDaemon (`com.ordinode.agent`, executable
/// `/Library/Ordinode/ordinode-agentd`). It enrolls, reports heartbeat and inventory, and renews its
/// certificate. It never installs, removes or changes anything on the Mac.
///
/// Trust model (see README "Trust model"):
/// - All state is root-only (AgentPaths); the identity is in the System keychain (AgentIdentity).
/// - The enrollment token / install ticket is read from a root-only file or from the device-level
///   managed preferences, is hidden from other users while it waits (mode 0600), and is removed from
///   both after the first successful enrollment.
/// - Notifications: NOT handled yet. The server keeps them queued; a per-user helper will show them
///   (design in README "Notifications (TODO)"). The daemon does not poll or acknowledge them, so none
///   are lost.
final class AgentDaemon {
    private let collector = InventoryCollector()
    private let client = APIClient()
    private var settings = AgentSettings()
    private var policy = RemoteAgentPolicy()

    func run() async {
        do {
            try AgentPaths.prepareStateDirectory()
        } catch {
            agentLog("Refusing to start: \(error.localizedDescription)")
            exit(78) // EX_CONFIG: launchd's throttling keeps this from spinning
        }
        while true {
            await cycle()
            let seconds = max(60, policy.inventoryIntervalSeconds)
            try? await Task.sleep(nanoseconds: UInt64(seconds) * 1_000_000_000)
        }
    }

    private func cycle() async {
        settings = DaemonSettingsStore.load()
        guard !settings.serverURL.isEmpty else {
            agentLog("No server URL: install with install-on-mac.sh or the Ordinode configuration profile")
            return
        }
        let snapshot = collector.collect()
        DaemonSettingsStore.saveSnapshot(snapshot)
        do {
            if !AgentIdentity.isEnrolled {
                guard !settings.enrollmentToken.isEmpty else {
                    agentLog("Not enrolled and no enrollment token: reinstall with a new token from the Ordinode console")
                    return
                }
                let used = settings.enrollmentToken
                let enrollment = try await enrollWithRetry(snapshot)
                settings.agentID = enrollment.agent.id
                settings.deviceID = enrollment.deviceId
                settings.usedEnrollmentTokenHash = DaemonSettingsStore.tokenHash(used)
                settings.enrollmentToken = "" // single-use: the client certificate is the credential now
                DaemonSettingsStore.save(settings)
                ManagedPreferences.removeEnrollmentToken(used)
                agentLog("Enrolled as agent \(enrollment.agent.id) on device \(enrollment.deviceId)")
            }
            let result = try await client.upload(snapshot: snapshot, settings: settings)
            policy = result.policy
            if result.renewCertificate {
                try await client.renew(settings: settings)
                agentLog("Renewed the agent certificate")
            }
            agentLog("Reported \(snapshot.software.count) applications")
        } catch let error as APIError where error.status == 401 && AgentIdentity.isEnrolled && !settings.enrollmentToken.isEmpty {
            // Revoked, but an administrator provided a new token: start over with a new identity.
            AgentIdentity.reset()
            agentLog("Ordinode no longer accepts this agent; enrolling again with the new token")
        } catch let error as APIError where error.status == 401 {
            // Revoked agent or deleted device: do not loop on enrollment; wait for a new token.
            agentLog("Ordinode no longer accepts this agent (401). Reinstall it with a new enrollment token.")
        } catch {
            agentLog("Error: \(error.localizedDescription)")
        }
    }

    /// An MDM install ticket answers 409 until the Mac's MDM client has reported the agent
    /// installation: retry every 30 seconds for up to 10 minutes (the token is kept on failure).
    private func enrollWithRetry(_ snapshot: DeviceSnapshot) async throws -> EnrollmentResponse {
        var attempt = 0
        while true {
            do {
                return try await client.enroll(snapshot: snapshot, settings: settings)
            } catch let error as APIError where error.isRetryLater && attempt < 20 {
                attempt += 1
                agentLog("Enrollment: the MDM install is not confirmed yet; retrying in 30 seconds")
                try await Task.sleep(nanoseconds: 30 * 1_000_000_000)
            }
        }
    }
}

/// settings.json (no secrets), the enrollment-token file and the managed preferences.
enum DaemonSettingsStore {
    static func load() -> AgentSettings {
        var settings = AgentSettings()
        if let data = try? Data(contentsOf: AgentPaths.settings),
           let value = try? JSONDecoder().decode(AgentSettings.self, from: data) {
            settings = value
        }
        settings.enrollmentToken = ""
        if let token = try? String(contentsOf: AgentPaths.enrollmentToken, encoding: .utf8) {
            settings.enrollmentToken = token.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        // MDM-managed Macs: the InstallAgentConfig profile provides ServerURL / EnrollmentToken as
        // device-level managed preferences; they win over the local settings. A token that already
        // enrolled (hash) is never sent again.
        let managed = ManagedPreferences.read()
        if let url = managed.serverURL, !url.isEmpty { settings.serverURL = url }
        if let token = managed.enrollmentToken, !token.isEmpty {
            if tokenHash(token) == settings.usedEnrollmentTokenHash {
                // Restored by a profile refresh after it was used: remove it again.
                ManagedPreferences.removeEnrollmentToken(token)
            } else if !AgentIdentity.isEnrolled {
                settings.enrollmentToken = token
            }
        }
        return settings
    }

    /// Writes settings.json without the token; deletes the token file once the token is used.
    static func save(_ settings: AgentSettings) {
        var stored = settings
        stored.enrollmentToken = ""
        if let data = try? JSONEncoder().encode(stored) { writeRootOnly(data, to: AgentPaths.settings) }
        if settings.enrollmentToken.isEmpty { try? FileManager.default.removeItem(at: AgentPaths.enrollmentToken) }
    }

    static func saveSnapshot(_ snapshot: DeviceSnapshot) {
        if let data = try? JSONEncoder().encode(snapshot) { writeRootOnly(data, to: AgentPaths.inventory) }
    }

    static func tokenHash(_ token: String) -> String {
        SHA256.hash(data: Data(token.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private static func writeRootOnly(_ data: Data, to url: URL) {
        do {
            try data.write(to: url, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
        } catch {
            agentLog("Could not write \(url.path): \(error.localizedDescription)")
        }
    }
}

/// The device-level managed preferences of the com.ordinode.agent domain. They are read from the file
/// directly (never through UserDefaults, which would also merge per-user preferences) and only if the
/// file is root-owned and not writable by anyone else.
enum ManagedPreferences {
    private static var path: String { AgentPaths.managedPreferences.path }

    static func read() -> (serverURL: String?, enrollmentToken: String?) {
        guard (try? AgentPaths.requireRootOwned(path, type: .typeRegular, forbiddenModeBits: 0o022)) != nil,
              let plist = load() else { return (nil, nil) }
        let token = plist["EnrollmentToken"] as? String
        if let token, !token.isEmpty { hideFromOtherUsers() }
        return (plist["ServerURL"] as? String, token)
    }

    /// The profile installs the file world-readable (0644). While it holds an unused token, make it
    /// root-only. Best effort: macOS may rewrite the file when the profile is refreshed; the server
    /// side should remove or replace the profile once the agent has enrolled (see README).
    private static func hideFromOtherUsers() {
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
    }

    /// Removes EnrollmentToken from the managed preferences once it has been used (only if it still
    /// holds the token that enrolled). Best effort, see hideFromOtherUsers.
    static func removeEnrollmentToken(_ used: String) {
        guard (try? AgentPaths.requireRootOwned(path, type: .typeRegular, forbiddenModeBits: 0o022)) != nil,
              var plist = load(), (plist["EnrollmentToken"] as? String) == used else { return }
        plist.removeValue(forKey: "EnrollmentToken")
        guard let data = try? PropertyListSerialization.data(fromPropertyList: plist, format: .binary, options: 0) else { return }
        do {
            try data.write(to: AgentPaths.managedPreferences, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o644, .ownerAccountID: 0, .groupOwnerAccountID: 0], ofItemAtPath: path)
            agentLog("Removed the used EnrollmentToken from the managed preferences")
        } catch {
            agentLog("Could not remove the used EnrollmentToken from the managed preferences: \(error.localizedDescription)")
        }
    }

    private static func load() -> [String: Any]? {
        guard let data = FileManager.default.contents(atPath: path) else { return nil }
        return (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any]
    }
}

/// One line on stderr (launchd sends it to /Library/Logs/Ordinode/agent.log). Never logs secrets.
func agentLog(_ message: String) {
    let line = "\(ISO8601DateFormatter().string(from: Date()))  \(message)\n"
    FileHandle.standardError.write(Data(line.utf8))
}
