import Foundation

/// Entry point of `ordinode-agentd`, started by the LaunchDaemon com.ordinode.agent as root.
@main
enum OrdinodeAgentDaemon {
    static func main() async {
        guard geteuid() == 0 else {
            agentLog("ordinode-agentd must run as root (LaunchDaemon com.ordinode.agent); it refuses to run as a user")
            exit(77) // EX_NOPERM
        }
        umask(0o077) // every file the daemon creates is root-only
        await AgentDaemon().run()
    }
}
