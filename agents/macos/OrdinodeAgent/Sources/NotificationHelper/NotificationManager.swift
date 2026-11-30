// NOT BUILT (scripts/build.sh skips Sources/NotificationHelper/). This is the former per-user SwiftUI
// agent. It is kept as the starting point of the per-user notification helper (README "Notifications
// (TODO)"). When it is turned into the helper it must NOT enroll, hold the agent identity, read the
// enrollment token or talk to Ordinode itself: it only shows what the root daemon sends it over the
// daemon's socket and returns the user's choice.
import AppKit
import Foundation
import UserNotifications

@MainActor
final class NotificationManager: NSObject, UNUserNotificationCenterDelegate, ObservableObject {
    private let settingsProvider: () -> AgentSettings
    @Published var authorizationGranted = false
    @Published var lastAction = "No notification action yet"

    init(settingsProvider: @escaping () -> AgentSettings) {
        self.settingsProvider = settingsProvider
        super.init()
        UNUserNotificationCenter.current().delegate = self
        registerCategories()
    }

    func requestPermission() async {
        do {
            authorizationGranted = try await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound, .badge])
        } catch {
            lastAction = "Notification permission failed: \(error.localizedDescription)"
        }
    }

    func sendUpdateNotification() async {
        if !authorizationGranted { await requestPermission() }
        let content = UNMutableNotificationContent()
        content.title = "Security updates are ready"
        content.subtitle = "Google Chrome and Zoom"
        content.body = "Two verified updates are ready. LAB MODE records your choice without installing software."
        content.sound = .default
        content.categoryIdentifier = "ORDINODE_UPDATE"
        do {
            try await UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil))
            lastAction = "Notification delivered"
        } catch {
            lastAction = "Delivery failed: \(error.localizedDescription)"
        }
    }

    func deliver(_ notification: RemoteNotification) async throws {
        if notification.presentation == "custom" {
            PushPopupPresenter.shared.show(notification) { [weak self] action in
                guard let self else { return }
                Task {
                    do {
                        try await APIClient().recordNotification(action: action, notificationID: notification.id, settings: self.settingsProvider())
                        self.lastAction = "Recorded \(action) from the PUSH-style popup"
                    } catch {
                        self.lastAction = "Action failed: \(error.localizedDescription)"
                    }
                }
            }
            lastAction = "Received custom popup from the Ordinode console"
            return
        }
        if !authorizationGranted { await requestPermission() }
        let content = UNMutableNotificationContent()
        content.title = notification.title
        content.subtitle = notification.subtitle
        content.body = notification.body
        content.sound = .default
        content.categoryIdentifier = notification.category
        content.userInfo = ["ordinode_notification_id": notification.id]
        try await UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: notification.id, content: content, trigger: nil))
        lastAction = "Received \(notification.title) from the Ordinode console"
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        [.banner, .sound, .list]
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        let action: String
        switch response.actionIdentifier {
        case "ORDINODE_INSTALL": action = "install_now"
        case "ORDINODE_LATER": action = "defer"
        case "ORDINODE_DETAILS": action = "details"
        default: action = "dismiss"
        }
        do {
            let notificationID = response.notification.request.content.userInfo["ordinode_notification_id"] as? String ?? response.notification.request.identifier
            try await APIClient().recordNotification(action: action, notificationID: notificationID, settings: settingsProvider())
            lastAction = "Recorded \(action) in simulation mode"
        } catch {
            lastAction = "Action failed: \(error.localizedDescription)"
        }
    }

    private func registerCategories() {
        let install = UNNotificationAction(identifier: "ORDINODE_INSTALL", title: "Install now", options: [.foreground])
        let later = UNNotificationAction(identifier: "ORDINODE_LATER", title: "Later")
        let details = UNNotificationAction(identifier: "ORDINODE_DETAILS", title: "Details", options: [.foreground])
        let category = UNNotificationCategory(identifier: "ORDINODE_UPDATE", actions: [install, later, details], intentIdentifiers: [])
        UNUserNotificationCenter.current().setNotificationCategories([category])
    }
}
