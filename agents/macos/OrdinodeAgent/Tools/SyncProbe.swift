import Foundation

// Enrolls once and uploads one inventory (development check). Needs ORDINODE_SERVER_URL and
// ORDINODE_ENROLLMENT_TOKEN in the environment.
@main
struct SyncProbe {
    static func main() async throws {
        let environment = ProcessInfo.processInfo.environment
        var settings = AgentSettings()
        settings.serverURL = environment["ORDINODE_SERVER_URL"] ?? ""
        settings.enrollmentToken = environment["ORDINODE_ENROLLMENT_TOKEN"] ?? ""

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
