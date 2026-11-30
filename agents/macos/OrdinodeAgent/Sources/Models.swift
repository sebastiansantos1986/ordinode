import Foundation

struct SoftwareItem: Codable, Identifiable, Hashable {
    var id: String { bundleIdentifier + version }
    let name: String
    let publisher: String
    let version: String
    let installSource: String
    let bundleIdentifier: String

    enum CodingKeys: String, CodingKey {
        case name, publisher, version
        case installSource = "install_source"
        case bundleIdentifier = "bundle_identifier"
    }
}

struct OSInventory: Codable {
    let name: String
    let version: String
    let build: String
}

struct DeviceSnapshot: Codable {
    let capturedAt: String
    let hostname: String
    let serialNumber: String
    let model: String
    let architecture: String
    let os: OSInventory
    let uptimeSeconds: Int
    let lastRebootAt: String
    let batteryPercent: Int?
    let software: [SoftwareItem]

    enum CodingKeys: String, CodingKey {
        case hostname, model, architecture, os, software
        case capturedAt = "captured_at"
        case serialNumber = "serial_number"
        case uptimeSeconds = "uptime_seconds"
        case lastRebootAt = "last_reboot_at"
        case batteryPercent = "battery_percent"
    }
}

struct EnrolledAgent: Codable {
    let id: String
    let deviceId: String

    enum CodingKeys: String, CodingKey {
        case id
        case deviceId = "device_id"
    }
}

/// POST /agent/v1/enroll and /renew response (core.AgentEnrollResult).
struct EnrollmentResponse: Codable {
    let agent: EnrolledAgent
    let deviceId: String
    let certificate: String // base64 DER
    let caCertificates: [String] // base64 DER
    let policy: RemoteAgentPolicy

    enum CodingKeys: String, CodingKey {
        case agent, certificate, policy
        case deviceId = "device_id"
        case caCertificates = "ca_certificates"
    }
}

/// POST /agent/v1/heartbeat response (core.AgentHeartbeatResult).
struct HeartbeatResponse: Codable {
    let accepted: Bool
    let policy: RemoteAgentPolicy
    let renewCertificate: Bool

    enum CodingKeys: String, CodingKey {
        case accepted, policy
        case renewCertificate = "renew_certificate"
    }
}

struct RemoteNotification: Codable, Identifiable {
    let id: String
    let deviceID: String
    let title: String
    let subtitle: String
    let body: String
    let category: String
    let presentation: String?
    let appearance: RemoteNotificationAppearance?

    enum CodingKeys: String, CodingKey {
        case id, title, subtitle, body, category, presentation, appearance
        case deviceID = "device_id"
    }
}

struct RemoteNotificationAppearance: Codable {
    let appName: String?
    let organization: String?
    let accentColor: String?
    let symbol: String?
    let popupWidth: Int?
    let position: String?
    let sound: String?
    let primaryLabel: String?
    let secondaryLabel: String?
    let showClose: Bool?
    let maxDeferrals: Int?
    let requireDeferralReason: Bool?
    let supportEmail: String?
    let supportPhone: String?
    let helpURL: String?

    enum CodingKeys: String, CodingKey {
        case organization, symbol, position, sound
        case appName = "app_name"
        case accentColor = "accent_color"
        case popupWidth = "popup_width"
        case primaryLabel = "primary_label"
        case secondaryLabel = "secondary_label"
        case showClose = "show_close"
        case maxDeferrals = "max_deferrals"
        case requireDeferralReason = "require_deferral_reason"
        case supportEmail = "support_email"
        case supportPhone = "support_phone"
        case helpURL = "help_url"
    }
}

struct NotificationEnvelope: Codable {
    let items: [RemoteNotification]
}

struct RemoteAgentPolicy: Codable {
    var inventoryIntervalSeconds = 900
    var notificationPollSeconds = 15
    var allowCustomPopups = true
    var allowSystemNotifications = true
    var version = ""

    enum CodingKeys: String, CodingKey {
        case version
        case inventoryIntervalSeconds = "inventory_interval_seconds"
        case notificationPollSeconds = "notification_poll_seconds"
        case allowCustomPopups = "allow_custom_popups"
        case allowSystemNotifications = "allow_system_notifications"
    }
}

/// Agent settings. serverURL is the Ordinode base URL (the agent appends /agent/v1). On MDM-managed Macs
/// it comes from the device-level com.ordinode.agent managed preferences (ServerURL, EnrollmentToken)
/// installed by the InstallAgentConfig command; otherwise from install-on-mac.sh. The enrollment token
/// lives in a root-only file (/Library/Application Support/Ordinode/enrollment-token) or the managed
/// preferences until the first enrollment and is removed from both afterwards; it is never written to
/// settings.json. There is no agent token any more (the client certificate is the credential).
struct AgentSettings: Codable {
    var serverURL = ""
    var enrollmentToken = ""
    var agentID: String?
    var deviceID: String?
    /// SHA-256 (hex) of the last token or install ticket that enrolled successfully. A managed
    /// EnrollmentToken with this hash is never sent again: the server treats a reused install ticket
    /// as leaked and revokes the agent enrolled with it.
    var usedEnrollmentTokenHash: String?
}

enum AgentState: String {
    case ready = "Ready"
    case scanning = "Scanning"
    case syncing = "Syncing"
    case healthy = "Healthy"
    case failed = "Needs attention"
}
