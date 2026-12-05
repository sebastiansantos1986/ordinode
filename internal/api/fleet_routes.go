package api

import "github.com/sebastiansantos1986/ordinode/internal/core"

// FleetRoute is one admin API route added by the PatchOps merge
// (docs/merge-patchops.md). OWNER: architect (contract). Module M6
// registers every route below in api.go/handlers_fleet.go and its test
// asserts that each one is routed (not 404) and answers 501 when the
// backing service in core.Services is nil. Module M7 (UI) calls only these.
//
// Pattern is relative to core.PathAPIPrefix (/api/v1/). All the usual API
// rules apply (auth, CSRF, JSON envelope, list envelope, error mapping);
// viewers may call GET/HEAD only, so every non-GET route is admin-only.
// AdminOnly marks routes that viewers may not even read (403).
// Body/Response name core types unless noted.
type FleetRoute struct {
	Method   string
	Pattern  string
	Service  string // field of core.Services (or api.Config) that serves it
	Body     string
	Response string
	// AdminOnly: console viewers get 403 even on GET (admin decisions).
	AdminOnly bool
}

// FleetRoutes is the exact list of new admin API routes.
var FleetRoutes = []FleetRoute{
	// Posture (Posture dashboard, Explore, Dashboards, Vulnerabilities, Device rules)
	{"GET", "posture", "Posture", "", "PostureOverview", false},
	{"GET", "posture/summary", "Posture", "", "PostureSummaryView (Overview without devices; Home and Posture pages)", false},
	{"GET", "posture/devices", "Posture", "?q=&platform=&risk=&source=&issue=&app=&app_platform=&offset=&limit=", "FleetDevicePage (items, next_offset, count, total)", false},
	{"POST", "posture/sync", "Posture+Sources", `{"full":bool}`, "PostureOverview (Sources.Sync{Wait:true}, then Posture.Snapshot(fresh))", false},
	{"GET", "posture/export.csv", "Posture", "", "text/csv attachment posture-YYYY-MM-DD.csv", false},
	{"GET", "posture/devices/{id}", "Posture", "", "FleetDevice (id = FleetDevice.ID or Device.ID)", false},
	{"GET", "posture/vulnerabilities", "Posture", "", "VulnerabilityReport", false},
	{"GET", "posture/query", "Posture", "?q=&group_by=&limit=", "QueryResult (400 bad_request with the position on syntax errors)", false},
	{"GET", "posture/query/parse", "Posture", "?q=", "QueryParse (always 200)", false},
	{"GET", "posture/query.csv", "Posture", "?q=&tz=&name=", "text/csv, every matching device (Power BI feed; 400 on syntax errors)", false},
	{"GET", "posture/encryption", "Posture", "?status=&platform=&source=&q=&offset=&limit=", "EncryptionResult", false},
	{"GET", "posture/encryption.csv", "Posture", "?status=&platform=&source=&q=&tz=", "text/csv", false},
	{"GET", "compliance/baselines", "Compliance", "", "{items: ComplianceBaseline[]}", false},
	// Computer groups and end-user popup rules
	{"GET", "groups", "Popups", "", "{items: ComputerGroup[]} (with count)", false},
	{"POST", "groups", "Popups", "ComputerGroup", "ComputerGroup (201)", false},
	{"GET", "groups/{id}", "Popups", "", "ComputerGroup", false},
	{"PUT", "groups/{id}", "Popups", "ComputerGroup", "ComputerGroup", false},
	{"DELETE", "groups/{id}", "Popups", "", "204 (409 when a popup rule uses it)", false},
	{"GET", "groups/{id}/members", "Popups", "", "{items: GroupMember[]}", false},
	{"GET", "popup-rules", "Popups", "", "{items: PopupRule[], checks: string[]}", false},
	{"POST", "popup-rules", "Popups", "PopupRule", "PopupRule (201)", false},
	{"PUT", "popup-rules/{id}", "Popups", "PopupRule", "PopupRule", false},
	{"DELETE", "popup-rules/{id}", "Popups", "", "204", false},
	{"POST", "popup-rules/preview", "Popups", "PopupRule", "PopupPreview", false},
	{"POST", "popup-rules/send", "Popups", "PopupRule (admin)", "PopupSendResult", true},
	{"GET", "popup-icons", "Popups", "", "{items: PopupIcon[]} (image at url, public)", false},
	{"POST", "popup-icons", "Popups", "AddPopupIconRequest (base64 PNG/JPEG <= 256 KB)", "PopupIcon (201)", false},
	{"DELETE", "popup-icons/{id}", "Popups", "", "204 (409 when a popup or the logo uses it)", false},
	{"GET", "compliance/report", "Compliance", "?baseline=&macos=", "ComplianceReport", false},
	{"GET", "compliance/profiles.zip", "Compliance", "?baseline=&macos=&rules=", "application/zip of .mobileconfig", false},
	{"GET", "compliance/script", "Compliance", "?baseline=&macos=&kind=check|ea", "text/x-shellscript", false},
	{"GET", "compliance/jamf/groups", "Compliance", "(admin)", "{items: JamfGroup[]}; 501 unless MDM_JAMF_DEPLOY", true},
	{"POST", "compliance/jamf/setup", "Compliance", "ComplianceSetupRequest (admin)", "ComplianceSetupResult", true},
	{"GET", "compliance/windows", "Compliance", "?refresh=1", "WindowsComplianceReport (Intune security baselines)", false},
	{"GET", "compliance/windows/policies/{id}/devices", "Compliance", "", "{items: PolicyDeviceState[]}", false},
	{"POST", "compliance/windows/baselines", "Compliance", "{template_id} (admin)", "WindowsBaselineCreateResult; 501 unless MDM_INTUNE_WRITE", true},
	{"GET", "posture/apps", "Posture", "?name=&app=&version=&platform=&show=&sort=&offset=&limit=", "AppInventoryResult", false},
	{"GET", "posture/apps.csv", "Posture", "?name=&app=&version=&platform=&show=&tz=", "text/csv", false},
	{"GET", "posture/app-paths.csv", "Posture", "?app=|rule=&platform=&show=&tz=", "text/csv", false},
	{"GET", "posture/config", "Posture", "", "FleetConfigSummary", false},
	{"PUT", "posture/software-rules", "Posture", `{"items":[SoftwareRule]}`, `{"items":[SoftwareRule]}`, false},
	{"POST", "posture/software-rules/preview", "Posture", "SoftwareRule", "RulePreview", false},
	{"PUT", "posture/tracked-patches", "Posture", `{"items":[TrackedPatch]}`, `{"items":[TrackedPatch]}`, false},
	{"GET", "posture/dashboards", "Posture", "", `{"items":[DashboardRef]}`, false},
	{"POST", "posture/dashboards", "Posture", "Dashboard (id ignored)", "201 Dashboard", false},
	{"GET", "posture/dashboards/{id}", "Posture", "", "DashboardData", false},
	{"PUT", "posture/dashboards/{id}", "Posture", "Dashboard", "200 Dashboard", false},
	{"DELETE", "posture/dashboards/{id}", "Posture", "", "204", false},

	// Sources & feeds (Integrations / Data sources)
	{"GET", "sources", "Sources+Feeds", "", `{"items":[SourceStatus],"feeds":[FeedStatus]}`, false},
	{"GET", "sources/{source}", "Sources", "", "SourceStatus with capabilities", false},
	{"POST", "sources/sync", "Sources", "SyncRequest (wait forced false)", `202 {"items":[SourceStatus]}`, false},
	{"POST", "feeds/refresh", "Feeds", "", `202 {"items":[FeedStatus]}`, false},

	// Patch catalog, findings, remediation drafts
	{"GET", "catalog", "Patching", "", `{"items":[CatalogEntry]}`, false},
	{"POST", "catalog", "Patching", "CatalogInput", "200 CatalogEntry (upsert by identity)", false},
	{"DELETE", "catalog/{id}", "Patching", "", "204", false},
	{"GET", "findings", "Patching", "?platform=&severity=&status=&device_id=&catalog_id=&limit=&offset=", "list of Finding", false},
	{"GET", "devices/{id}/patches", "Patching", "", "DevicePatchReport", false},
	{"GET", "remediations", "Patching", "?device_id=&limit=&offset=", "list of Remediation", false},
	{"POST", "remediations", "Patching", "CreateRemediationRequest", "201 Remediation (execution_mode simulation)", false},

	// Update plans / campaigns (rings)
	{"GET", "update-plans", "Patching", "", "UpdatePlansData", false},
	{"POST", "update-plans", "Patching", "UpdatePlan (id ignored)", "201 UpdatePlan", false},
	{"POST", "update-plans/preview", "Patching", "UpdatePlan", "UpdatePlanProgress (no members)", false},
	{"GET", "update-plans/{id}", "Patching", "?members=1", "UpdatePlanProgress", false},
	{"PUT", "update-plans/{id}", "Patching", "UpdatePlan", "200 UpdatePlan", false},
	{"DELETE", "update-plans/{id}", "Patching", "", "204", false},
	{"GET", "update-plans/{id}/devices.csv", "Patching", "", "text/csv attachment", false},
	{"GET", "update-plans/deploy/titles", "Patching", "?q= (admin)", "{items: AppTitle[]} from the Jamf App Catalog; 501 unless MDM_JAMF_DEPLOY", true},
	{"GET", "update-plans/{id}/rings/{ring}/deploy", "Patching", "(admin)", "RingDeployPreview", true},
	{"POST", "update-plans/{id}/rings/{ring}/deploy", "Patching", "{app_title_id, confirm_computers} (admin)", "RingDeployment", true},
	{"POST", "update-plans/{id}/rings/{ring}/stop", "Patching", "(admin)", "RingDeployment", true},
	{"GET", "update-plans/{id}/rings/{ring}/deploy-status", "Patching", "(admin)", "installation summary (Jamf or Intune)", true},
	{"GET", "update-plans/{id}/rings/{ring}/deploy-windows", "Patching", "(admin)", "RingDeployPreview (Windows PCs)", true},
	{"POST", "update-plans/{id}/rings/{ring}/deploy-windows", "Patching", "WindowsRingDeploy (admin)", "RingDeployment; 501 unless MDM_INTUNE_WRITE", true},
	{"GET", "update-plans/{id}/windows-package", "Patching", "(admin)", "WindowsPackage (suggested winget ID)", true},
	{"GET", "update-plans/deploy/entra-groups", "Patching", "?q= (admin)", "{items: DirectoryGroup[]}", true},

	// Evidence reports
	{"GET", "reports/evidence", "Patching", "?kind=posture|update_plan&plan_id=&format=json|csv", "EvidenceReport or text/csv", false},

	// Ordinode Agent
	{"GET", "agents", "Agents", "?platform=&status=&device_id=&search=&limit=&offset=", "list of Agent", false},
	{"GET", "agents/{id}", "Agents", "", "Agent", false},
	{"POST", "agents/{id}/revoke", "Agents", "", "204", false},
	{"DELETE", "agents/{id}", "Agents", "", "204", false},
	{"GET", "devices/{id}/agent", "Agents", "", "Agent (active agent of the device; 404 if none)", false},
	{"GET", "agent-tokens", "Agents", "?limit=&offset=", "list of AgentEnrollmentToken", false},
	{"POST", "agent-tokens", "Agents", "CreateAgentTokenRequest", "201 AgentTokenCreated", false},
	{"DELETE", "agent-tokens/{id}", "Agents", "", "204 (revoke)", false},
	{"GET", "agent-policy", "Agents", "", "AgentPolicy", false},
	{"PUT", "agent-policy", "Agents", "AgentPolicy", "AgentPolicy", false},
	{"GET", "agent-deployment", "AgentDeploy", "", "AgentDeploymentSettings", false},
	{"PUT", "agent-deployment", "AgentDeploy", "AgentDeploymentSettings", "AgentDeploymentSettings", false},
	{"POST", "devices/{id}/actions/install-agent", "AgentDeploy", "", `201 {"items":[Command]}`, false},

	// Remote lock of agent-managed Windows PCs (issue #19,
	// docs/remote-lock-windows.md). POSTs: admin users and the bootstrap
	// token only (adminOnly: not API tokens). No bulk / group lock yet:
	// it needs the security review first.
	{"GET", "devices/{id}/remote-lock", "RemoteLocks", "", "RemoteLock (status \"none\" when never locked; never the code)", false},
	{"POST", "devices/{id}/remote-lock", "RemoteLocks", "RemoteLockRequest {message, reason, confirm_name}", "201 RemoteLock (200 when already locked or locking)", false},
	{"POST", "devices/{id}/remote-lock/unlock", "RemoteLocks", "RemoteUnlockRequest {reason}", "200 RemoteLock (409 when not locked)", false},
	{"POST", "devices/{id}/remote-lock/forget", "RemoteLocks", "RemoteLockForgetRequest {reason, confirm_name}", "200 RemoteLockCode (kept codes) or 204; after an unlock request so the device can be deleted; 409 while still locked", false},
	{"GET", "agents/kept-unlock-codes", "RemoteLocks", "(admin)", `{"items":[RemoteLockKept]} (forgotten locks with a kept code; never the codes)`, true},
	{"POST", "devices/{id}/remote-lock/delete-kept-code", "RemoteLocks", "RemoteUnlockRequest {reason}", "204 (kept code of a forgotten lock deleted; 404 when none; works after the device was deleted)", false},
	{"POST", "devices/{id}/remote-lock/unlock-code", "RemoteLocks", "", "200 RemoteLockCode (audited remote_lock.code_revealed; 409 when no usable code)", false},

	// Agent link review (serial-spoofing protection, internal/agentapi/links.go).
	// Served by api.Config.AgentLinks (internal/server adapts agentapi's
	// LinkApprover); 501 without it. Approval and rejection are audited by
	// the agent service ("agent.link_approved", "agent.link_rejected");
	// moving an agent that has no pending link goes through core
	// (core.AgentLinker on Services.Devices, audited "agent.linked").
	{"GET", "agents/pending-links", "AgentLinks", "", `{"items":[PendingAgentLink]}`, true},
	{"GET", "agents/install-info", "Agents", "(admin)", "AgentInstallInfo (install commands, download URLs)", true},
	{"POST", "agents/{id}/link", "AgentLinks+Devices", `{"device_id":"…"} (optional for a pending link: "" = the candidate device; required otherwise)`,
		"200 Agent (400 platform mismatch / missing device_id, 404 unknown agent or device, 409 revoked agent or another active agent)", false},
	{"DELETE", "agents/{id}/pending-link", "AgentLinks", "", "204 (agent revoked and deleted, placeholder device removed; 404 when no pending link)", false},

	// End-user notifications (simulation)
	{"GET", "notifications", "Notifications", "?device_id=&status=&limit=&offset=", "list of AgentNotification", false},
	{"POST", "notifications", "Notifications", "CreateNotificationRequest", "201 AgentNotification", false},
	{"GET", "notification-settings", "Notifications", "", "NotificationSettings", false},
	{"PUT", "notification-settings", "Notifications", "NotificationSettings", "NotificationSettings", false},
	{"GET", "notification-actions", "Notifications", "?device_id=&notification_id=&limit=&offset=", "list of NotificationAction", false},
}

// AgentTokenCreated is the POST /agent-tokens response. The secret and the
// install commands are only ever shown here: BOTH commands embed the
// secret, so they are as sensitive as the secret itself. The server never
// stores them (the store keeps only HashSecret(secret)), never logs them,
// never puts them in audit details, and the response carries
// Cache-Control: no-store. The console shows them once, in the dialog that
// follows the creation, and keeps them nowhere else.
type AgentTokenCreated struct {
	Token  core.AgentEnrollmentToken `json:"token"`
	Secret string                    `json:"secret"`
	// Ready-to-copy installer invocations with the server URL and secret
	// (values shell / PowerShell quoted).
	WindowsCommand string `json:"windows_command"` // powershell -ExecutionPolicy Bypass -File .\Install-OrdinodeAgent.ps1 -ServerUrl '<url>' -EnrollmentToken '<secret>'
	MacOSCommand   string `json:"macos_command"`   // sudo ORDINODE_SERVER_URL='<url>' sh install-on-mac.sh (prompts for Secret)
}
