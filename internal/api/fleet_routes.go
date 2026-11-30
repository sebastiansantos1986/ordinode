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
// Body/Response name core types unless noted.
type FleetRoute struct {
	Method   string
	Pattern  string
	Service  string // field of core.Services that serves it
	Body     string
	Response string
}

// FleetRoutes is the exact list of new admin API routes.
var FleetRoutes = []FleetRoute{
	// Posture (Posture dashboard, Explore, Dashboards, Vulnerabilities, Device rules)
	{"GET", "posture", "Posture", "", "PostureOverview"},
	{"POST", "posture/sync", "Posture+Sources", `{"full":bool}`, "PostureOverview (Sources.Sync{Wait:true}, then Posture.Snapshot(fresh))"},
	{"GET", "posture/export.csv", "Posture", "", "text/csv attachment posture-YYYY-MM-DD.csv"},
	{"GET", "posture/devices/{id}", "Posture", "", "FleetDevice (id = FleetDevice.ID or Device.ID)"},
	{"GET", "posture/vulnerabilities", "Posture", "", "VulnerabilityReport"},
	{"GET", "posture/query", "Posture", "?q=&group_by=&limit=", "QueryResult (400 bad_request with the position on syntax errors)"},
	{"GET", "posture/query/parse", "Posture", "?q=", "QueryParse (always 200)"},
	{"GET", "posture/config", "Posture", "", "FleetConfigSummary"},
	{"PUT", "posture/software-rules", "Posture", `{"items":[SoftwareRule]}`, `{"items":[SoftwareRule]}`},
	{"POST", "posture/software-rules/preview", "Posture", "SoftwareRule", "RulePreview"},
	{"PUT", "posture/tracked-patches", "Posture", `{"items":[TrackedPatch]}`, `{"items":[TrackedPatch]}`},
	{"GET", "posture/dashboards", "Posture", "", `{"items":[DashboardRef]}`},
	{"POST", "posture/dashboards", "Posture", "Dashboard (id ignored)", "201 Dashboard"},
	{"GET", "posture/dashboards/{id}", "Posture", "", "DashboardData"},
	{"PUT", "posture/dashboards/{id}", "Posture", "Dashboard", "200 Dashboard"},
	{"DELETE", "posture/dashboards/{id}", "Posture", "", "204"},

	// Sources & feeds (Integrations / Data sources)
	{"GET", "sources", "Sources+Feeds", "", `{"items":[SourceStatus],"feeds":[FeedStatus]}`},
	{"GET", "sources/{source}", "Sources", "", "SourceStatus with capabilities"},
	{"POST", "sources/sync", "Sources", "SyncRequest (wait forced false)", `202 {"items":[SourceStatus]}`},
	{"POST", "feeds/refresh", "Feeds", "", `202 {"items":[FeedStatus]}`},

	// Patch catalog, findings, remediation drafts
	{"GET", "catalog", "Patching", "", `{"items":[CatalogEntry]}`},
	{"POST", "catalog", "Patching", "CatalogInput", "200 CatalogEntry (upsert by identity)"},
	{"DELETE", "catalog/{id}", "Patching", "", "204"},
	{"GET", "findings", "Patching", "?platform=&severity=&status=&device_id=&catalog_id=&limit=&offset=", "list of Finding"},
	{"GET", "devices/{id}/patches", "Patching", "", "DevicePatchReport"},
	{"GET", "remediations", "Patching", "?device_id=&limit=&offset=", "list of Remediation"},
	{"POST", "remediations", "Patching", "CreateRemediationRequest", "201 Remediation (execution_mode simulation)"},

	// Update plans / campaigns (rings)
	{"GET", "update-plans", "Patching", "", "UpdatePlansData"},
	{"POST", "update-plans", "Patching", "UpdatePlan (id ignored)", "201 UpdatePlan"},
	{"POST", "update-plans/preview", "Patching", "UpdatePlan", "UpdatePlanProgress (no members)"},
	{"GET", "update-plans/{id}", "Patching", "?members=1", "UpdatePlanProgress"},
	{"PUT", "update-plans/{id}", "Patching", "UpdatePlan", "200 UpdatePlan"},
	{"DELETE", "update-plans/{id}", "Patching", "", "204"},
	{"GET", "update-plans/{id}/devices.csv", "Patching", "", "text/csv attachment"},

	// Evidence reports
	{"GET", "reports/evidence", "Patching", "?kind=posture|update_plan&plan_id=&format=json|csv", "EvidenceReport or text/csv"},

	// Ordinode Agent
	{"GET", "agents", "Agents", "?platform=&status=&device_id=&search=&limit=&offset=", "list of Agent"},
	{"GET", "agents/{id}", "Agents", "", "Agent"},
	{"POST", "agents/{id}/revoke", "Agents", "", "204"},
	{"DELETE", "agents/{id}", "Agents", "", "204"},
	{"GET", "devices/{id}/agent", "Agents", "", "Agent (active agent of the device; 404 if none)"},
	{"GET", "agent-tokens", "Agents", "?limit=&offset=", "list of AgentEnrollmentToken"},
	{"POST", "agent-tokens", "Agents", "CreateAgentTokenRequest", "201 AgentTokenCreated"},
	{"DELETE", "agent-tokens/{id}", "Agents", "", "204 (revoke)"},
	{"GET", "agent-policy", "Agents", "", "AgentPolicy"},
	{"PUT", "agent-policy", "Agents", "AgentPolicy", "AgentPolicy"},
	{"GET", "agent-deployment", "AgentDeploy", "", "AgentDeploymentSettings"},
	{"PUT", "agent-deployment", "AgentDeploy", "AgentDeploymentSettings", "AgentDeploymentSettings"},
	{"POST", "devices/{id}/actions/install-agent", "AgentDeploy", "", `201 {"items":[Command]}`},

	// End-user notifications (simulation)
	{"GET", "notifications", "Notifications", "?device_id=&status=&limit=&offset=", "list of AgentNotification"},
	{"POST", "notifications", "Notifications", "CreateNotificationRequest", "201 AgentNotification"},
	{"GET", "notification-settings", "Notifications", "", "NotificationSettings"},
	{"PUT", "notification-settings", "Notifications", "NotificationSettings", "NotificationSettings"},
	{"GET", "notification-actions", "Notifications", "?device_id=&notification_id=&limit=&offset=", "list of NotificationAction"},
}

// AgentTokenCreated is the POST /agent-tokens response; the secret and the
// install commands are only ever shown here.
type AgentTokenCreated struct {
	Token  core.AgentEnrollmentToken `json:"token"`
	Secret string                    `json:"secret"`
	// Ready-to-copy installer invocations with the server URL and secret.
	WindowsCommand string `json:"windows_command"` // powershell -ExecutionPolicy Bypass -File .\Install-OrdinodeAgent.ps1 -ServerUrl <url> -EnrollmentToken '<secret>'
	MacOSCommand   string `json:"macos_command"`   // ORDINODE_SERVER_URL=<url> sh install-on-mac.sh
}
