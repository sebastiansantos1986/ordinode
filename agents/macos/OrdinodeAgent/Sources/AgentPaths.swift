import Foundation

/// Fixed, root-owned locations of the Ordinode Agent daemon (LaunchDaemon `com.ordinode.agent`).
///
/// Nothing here lives in a user's home folder: a logged-in user can neither read the enrollment
/// token or install ticket, nor use the agent identity, nor change what the agent reports.
enum AgentPaths {
    /// settings.json, identity.json, inventory.json and (until enrollment) enrollment-token.
    /// root:wheel, mode 0700.
    static let stateDirectory = URL(fileURLWithPath: "/Library/Application Support/Ordinode", isDirectory: true)
    static let settings = stateDirectory.appendingPathComponent("settings.json")
    static let identity = stateDirectory.appendingPathComponent("identity.json")
    static let inventory = stateDirectory.appendingPathComponent("inventory.json")
    /// Written by install-on-mac.sh (mode 0600), deleted after the first successful enrollment.
    static let enrollmentToken = stateDirectory.appendingPathComponent("enrollment-token")
    /// Device-level managed preferences written by the InstallAgentConfig profile
    /// (com.apple.ManagedClient.preferences, domain com.ordinode.agent).
    static let managedPreferences = URL(fileURLWithPath: "/Library/Managed Preferences/com.ordinode.agent.plist")
    /// The agent key and certificate live in the System keychain (root only).
    static let systemKeychain = "/Library/Keychains/System.keychain"

    struct InsecurePath: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    /// Creates the state directory (root:wheel 0700) if needed and checks it: a real directory (not a
    /// symbolic link), owned by root, with no access for group or others.
    static func prepareStateDirectory() throws {
        let manager = FileManager.default
        if (try? manager.attributesOfItem(atPath: stateDirectory.path)) == nil {
            try manager.createDirectory(at: stateDirectory, withIntermediateDirectories: true,
                                        attributes: [.posixPermissions: 0o700, .ownerAccountID: 0, .groupOwnerAccountID: 0])
        }
        try requireRootOwned(stateDirectory.path, type: .typeDirectory, forbiddenModeBits: 0o077)
    }

    /// Throws unless `path` (not following symbolic links) has the given type, is owned by root and
    /// has none of `forbiddenModeBits` set.
    static func requireRootOwned(_ path: String, type: FileAttributeType, forbiddenModeBits: Int) throws {
        // attributesOfItem uses lstat: a symbolic link reports .typeSymbolicLink.
        let attributes = try FileManager.default.attributesOfItem(atPath: path)
        guard (attributes[.type] as? FileAttributeType) == type else {
            throw InsecurePath(message: "\(path) is not a \(type.rawValue)")
        }
        guard (attributes[.ownerAccountID] as? NSNumber)?.intValue == 0 else {
            throw InsecurePath(message: "\(path) is not owned by root")
        }
        let mode = (attributes[.posixPermissions] as? NSNumber)?.intValue ?? 0o777
        guard (mode & forbiddenModeBits) == 0 else {
            throw InsecurePath(message: "\(path) has mode \(String(mode, radix: 8))")
        }
    }
}
