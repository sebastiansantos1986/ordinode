// NOT BUILT (scripts/build.sh skips Sources/NotificationHelper/). This is the former per-user SwiftUI
// agent. It is kept as the starting point of the per-user notification helper (README "Notifications
// (TODO)"). When it is turned into the helper it must NOT enroll, hold the agent identity, read the
// enrollment token or talk to Ordinode itself: it only shows what the root daemon sends it over the
// daemon's socket and returns the user's choice.
import CryptoKit
import Foundation
import SwiftUI

@MainActor
final class AgentModel: ObservableObject {
    @Published var snapshot: DeviceSnapshot?
    @Published var state: AgentState = .ready
    @Published var statusMessage = "Ready to collect read-only inventory"
    @Published var settings = AgentSettings()
    @Published var lastSync: Date?
    @Published var policy = RemoteAgentPolicy()
    @Published var selectedSection: SidebarSection? = .overview
    lazy var notifications = NotificationManager { [weak self] in self?.settings ?? AgentSettings() }

    private let collector = InventoryCollector()
    private let client = APIClient()
    private let keychain = KeychainStore()
    private var notificationPollingTask: Task<Void, Never>?
    private var managedSyncTask: Task<Void, Never>?

    init() {
        loadSettings()
        loadSnapshot()
    }

    func scan() {
        state = .scanning
        statusMessage = "Scanning applications and system details…"
        Task.detached(priority: .userInitiated) { [collector] in
            let result = collector.collect()
            await MainActor.run {
                self.snapshot = result
                self.state = .healthy
                self.statusMessage = "Collected \(result.software.count) applications"
                self.saveSnapshot(result)
            }
        }
    }

    func startManagedOperation() {
        guard managedSyncTask == nil else { return }
        startNotificationPolling()
        managedSyncTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.collectAndSync()
                try? await Task.sleep(for: .seconds(self?.policy.inventoryIntervalSeconds ?? 900))
            }
        }
    }

    private func collectAndSync() async {
        state = .scanning
        statusMessage = "Collecting managed inventory…"
        let result = await Task.detached(priority: .utility) { [collector] in collector.collect() }.value
        snapshot = result
        saveSnapshot(result)
        await upload(result)
    }

    func sync() {
        guard let snapshot else {
            statusMessage = "Collect inventory before syncing"
            return
        }
        state = .syncing
        statusMessage = "Enrolling and uploading to Ordinode…"
        Task { await upload(snapshot) }
    }

    private func upload(_ snapshot: DeviceSnapshot) async {
        state = .syncing
        statusMessage = "Uploading managed inventory…"
        do {
            if !AgentIdentity.isEnrolled {
                let enrollment = try await enrollWithRetry(snapshot)
                settings.agentID = enrollment.agent.id
                settings.deviceID = enrollment.deviceId
                settings.usedEnrollmentTokenHash = Self.tokenHash(settings.enrollmentToken)
                settings.enrollmentToken = "" // single-use: the client certificate is the credential now
                saveSettings()
            }
            let result = try await client.upload(snapshot: snapshot, settings: settings)
            policy = result.policy
            if result.renewCertificate { try await client.renew(settings: settings) }
            state = .healthy
            lastSync = Date()
            statusMessage = "Managed and connected"
            await pollForNotifications()
        } catch let error as APIError where error.status == 401 && AgentIdentity.isEnrolled && !settings.enrollmentToken.isEmpty {
            // Revoked, but an administrator provided a new token: start over with a new identity.
            AgentIdentity.reset()
            state = .failed
            statusMessage = "Ordinode no longer accepts this agent; enrolling again with the new token."
        } catch let error as APIError where error.status == 401 {
            // Revoked agent or deleted device: do not loop. Wait for an administrator to reinstall
            // (or for a new token in the managed preferences).
            state = .failed
            statusMessage = "Ordinode no longer accepts this agent. Reinstall it with a new enrollment token."
        } catch {
            state = .failed
            statusMessage = error.localizedDescription
        }
    }

    /// Enrolls; an MDM install ticket answers 409 until the Mac's MDM client has reported the agent
    /// installation, so retry every 30 seconds for up to 10 minutes (the token is kept on failure).
    private func enrollWithRetry(_ snapshot: DeviceSnapshot) async throws -> EnrollmentResponse {
        var attempt = 0
        while true {
            do {
                return try await client.enroll(snapshot: snapshot, settings: settings)
            } catch let error as APIError where error.isRetryLater && attempt < 20 {
                attempt += 1
                statusMessage = "Waiting for the MDM installation to be confirmed…"
                try await Task.sleep(for: .seconds(30))
            }
        }
    }

    func startNotificationPolling() {
        guard notificationPollingTask == nil else { return }
        notificationPollingTask = Task { [weak self] in
            while !Task.isCancelled {
                await self?.pollForNotifications()
                try? await Task.sleep(for: .seconds(self?.policy.notificationPollSeconds ?? 15))
            }
        }
    }

    func pollForNotifications() async {
        guard AgentIdentity.isEnrolled else { return }
        do {
            for notification in try await client.fetchNotifications(settings: settings) {
                try await notifications.deliver(notification)
                try await client.acknowledgeNotification(notification.id, settings: settings)
            }
        } catch {
            notifications.lastAction = "Console polling failed: \(error.localizedDescription)"
        }
    }

    func saveSettings() {
        keychain.write(settings.enrollmentToken, account: "enrollment-token")
        var publicSettings = settings
        publicSettings.enrollmentToken = ""
        guard let data = try? JSONEncoder().encode(publicSettings) else { return }
        try? data.write(to: settingsURL, options: .atomic)
    }

    private func loadSettings() {
        if let data = try? Data(contentsOf: settingsURL), let value = try? JSONDecoder().decode(AgentSettings.self, from: data) {
            settings = value
        }
        settings.enrollmentToken = keychain.read("enrollment-token") ?? ""
        // MDM-managed Macs: the InstallAgentConfig profile provides ServerURL as a managed preference.
        let managed = UserDefaults(suiteName: "com.ordinode.agent")
        if let url = managed?.string(forKey: "ServerURL"), !url.isEmpty { settings.serverURL = url }
        // The EnrollmentToken (install ticket) is read only by the root daemon (AgentDaemon.swift), never
        // by a per-user process: managed preferences are world-readable.
    }

    static func tokenHash(_ token: String) -> String {
        SHA256.hash(data: Data(token.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    private func saveSnapshot(_ value: DeviceSnapshot) {
        guard let data = try? JSONEncoder().encode(value) else { return }
        try? data.write(to: snapshotURL, options: .atomic)
    }

    private func loadSnapshot() {
        guard let data = try? Data(contentsOf: snapshotURL), let value = try? JSONDecoder().decode(DeviceSnapshot.self, from: data) else { return }
        snapshot = value
    }

    private var supportDirectory: URL {
        let url = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("OrdinodeAgent", isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }
    private var settingsURL: URL { supportDirectory.appendingPathComponent("settings.json") }
    private var snapshotURL: URL { supportDirectory.appendingPathComponent("inventory.json") }
}

enum SidebarSection: String, CaseIterable, Identifiable {
    case overview = "Overview"
    case inventory = "Inventory"
    case notifications = "Notifications"
    case settings = "Settings"
    var id: String { rawValue }
    var icon: String {
        switch self {
        case .overview: return "gauge.with.dots.needle.67percent"
        case .inventory: return "shippingbox"
        case .notifications: return "bell.badge"
        case .settings: return "gearshape"
        }
    }
}
