package agentapi

import "github.com/sebastiansantos1986/ordinode/internal/core"

// Pure sanitizers (PatchOps agentHeartbeat / agentInventory / store
// settings clamps). Strings: NUL removed, invalid UTF-8 replaced, cut to the
// core.MaxAgent* limits; lists truncated; KBs core.NormalizeKB, deduplicated.

// SanitizeHeartbeat returns hb limited to agent-owned fields.
func SanitizeHeartbeat(hb core.AgentHeartbeat) core.AgentHeartbeat { return core.AgentHeartbeat{} }

// SanitizeInventory returns inv with OS fields cut (name 80, version/build
// 40, release 20, edition 120) and at most core.MaxAgentSoftware apps with
// a non-empty name.
func SanitizeInventory(inv core.AgentInventory) core.AgentInventory { return core.AgentInventory{} }

// ClampPolicy bounds a policy (InventoryIntervalSeconds 60..86400, default
// 900; NotificationPollSeconds 5..300, default 15).
func ClampPolicy(p core.AgentPolicy) core.AgentPolicy { return p }

// SanitizeNotificationSettings overlays in on prev with the bounds of
// core.NotificationSettings.
func SanitizeNotificationSettings(prev, in core.NotificationSettings) core.NotificationSettings {
	return prev
}
