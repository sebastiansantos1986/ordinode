// NOT BUILT (scripts/build.sh skips Sources/NotificationHelper/). This is the former per-user SwiftUI
// agent. It is kept as the starting point of the per-user notification helper (README "Notifications
// (TODO)"). When it is turned into the helper it must NOT enroll, hold the agent identity, read the
// enrollment token or talk to Ordinode itself: it only shows what the root daemon sends it over the
// daemon's socket and returns the user's choice.
import AppKit
import SwiftUI

@MainActor
final class OrdinodeAgentDelegate: NSObject, NSApplicationDelegate {
    let model = AgentModel()

    func applicationDidFinishLaunching(_ notification: Notification) {
        model.startManagedOperation()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}

@main
struct OrdinodeAgentApp: App {
    @NSApplicationDelegateAdaptor(OrdinodeAgentDelegate.self) private var delegate

    var body: some Scene {
        Settings {
            EmptyView()
        }
    }
}
