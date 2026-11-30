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
