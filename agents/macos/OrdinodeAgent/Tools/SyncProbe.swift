import Foundation

// Enrolls once and uploads one inventory (development check). Run as root (sync-probe.sh uses sudo)
// on a Mac without the agent daemon. Needs ORDINODE_SERVER_URL in the environment and asks for the
// enrollment token on stdin (never pass it in the environment or argv: other users can see those).
@main
struct SyncProbe {
    static func main() async throws {
        let environment = ProcessInfo.processInfo.environment
        var settings = AgentSettings()
        settings.serverURL = environment["ORDINODE_SERVER_URL"] ?? ""
        try AgentPaths.prepareStateDirectory()
        if !AgentIdentity.isEnrolled {
            print("Enrollment token: ", terminator: "")
            settings.enrollmentToken = readLine(strippingNewline: true) ?? ""
        }

        let snapshot = InventoryCollector().collect()
        let client = APIClient()
        if !AgentIdentity.isEnrolled {
            let enrollment = try await client.enroll(snapshot: snapshot, settings: settings)
            print("Enrolled as agent \(enrollment.agent.id) on device \(enrollment.deviceId)")
        }
        _ = try await client.upload(snapshot: snapshot, settings: settings)
        print("Synced \(snapshot.hostname) with \(snapshot.software.count) applications")
    }
}
