package core

import (
	"net/url"
	"strings"
)

// HTTP paths served by the single binary. Every package that registers a
// handler or emits a URL (enrollment profile, WAP provisioning, discovery
// response, API enrollment links) MUST use these constants.
//
// Handlers are registered on http.ServeMux with method-less patterns; each
// handler checks the HTTP method itself and answers 405 otherwise.
const (
	// SCEP (internal/scep). GET/POST ?operation=GetCACaps|GetCACert|PKIOperation
	PathSCEP = "/scep"

	// Apple (internal/apple/mdmserver)
	PathAppleEnroll  = "/mdm/apple/enroll"  // GET ?token=<enrollment secret> -> .mobileconfig
	PathAppleCheckin = "/mdm/apple/checkin" // PUT/POST plist (CheckInURL)
	PathAppleConnect = "/mdm/apple/connect" // PUT/POST plist (ServerURL)

	// Windows (internal/windows/enroll); paths are fixed by MS-MDE2 clients.
	PathWindowsDiscovery  = "/EnrollmentServer/Discovery.svc"  // GET + POST
	PathWindowsPolicy     = "/EnrollmentServer/Policy.svc"     // POST (MS-XCEP)
	PathWindowsEnrollment = "/EnrollmentServer/Enrollment.svc" // POST (MS-WSTEP)

	// Windows OMA-DM (internal/windows/omadm)
	PathWindowsManagement = "/ManagementServer/MDM.svc" // POST SyncML

	// Admin (internal/api, web)
	PathAPIPrefix = "/api/v1/" // REST JSON API; everything below requires a bearer token
	PathUIPrefix  = "/ui/"     // embedded web UI
	PathHealth    = "/healthz" // GET -> 200 "ok" (registered by cmd/ordinode)

	// Ordinode Agent API (internal/agentapi). JSON over HTTPS. Every path
	// except PathAgentEnroll requires the agent client certificate (mTLS,
	// or the proxy client-cert header in client_cert_mode "header").
	PathAgentPrefix             = "/agent/v1/"
	PathAgentEnroll             = "/agent/v1/enroll"                     // POST AgentEnrollRequest -> 201 AgentEnrollResult (no client cert)
	PathAgentRenew              = "/agent/v1/renew"                      // POST AgentRenewRequest -> 200 AgentEnrollResult
	PathAgentHeartbeat          = "/agent/v1/heartbeat"                  // POST AgentHeartbeat -> 200 AgentHeartbeatResult
	PathAgentInventory          = "/agent/v1/inventory"                  // POST AgentInventory -> 200 AgentInventoryResult
	PathAgentPolicy             = "/agent/v1/policy"                     // GET -> 200 AgentPolicy
	PathAgentComplianceScript   = "/agent/v1/compliance-script"          // GET ?macos= -> 200 text (the policy's baseline check script); 204 when off
	PathAgentNotifications      = "/agent/v1/notifications"              // GET -> 200 {"items":[AgentNotification]}
	PathAgentNotificationAck    = "/agent/v1/notifications/{id}/ack"     // POST -> 204
	PathAgentNotificationAction = "/agent/v1/notifications/{id}/actions" // POST NotificationActionInput -> 201 (200 duplicate) NotificationAction
	// App patching (internal/apppatch; 501 when patching is off).
	PathAgentPatchJobs      = "/agent/v1/patch-jobs"             // prefix
	PathAgentPatchNext      = "/agent/v1/patch-jobs/next"        // GET -> 200 AgentPatchJob | 204 nothing to do
	PathAgentPatchJobReport = "/agent/v1/patch-jobs/{id}/report" // POST PatchJobReport -> 200 {"id","status"}; 409 job finished / no deferral left
)

// JoinURL joins the external base URL (e.g. "https://mdm.example.com" or
// "https://example.com/mdm", trailing slash optional) with one of the Path
// constants. JoinURL("https://h/", "/scep") == "https://h/scep".
func JoinURL(baseURL, path string) string {
	return strings.TrimRight(baseURL, "/") + path
}

// AppleEnrollURL is the URL a macOS user opens to download the enrollment
// profile for the given enrollment token secret.
func AppleEnrollURL(baseURL, secret string) string {
	return JoinURL(baseURL, PathAppleEnroll) + "?token=" + url.QueryEscape(secret)
}

// WindowsEnrollURL is the "ms-device-enrollment:" deep link that starts
// MDM-only enrollment on Windows pointing directly at our discovery service.
// The user is then prompted for credentials: any username and the enrollment
// token secret as password (OnPremise auth policy).
func WindowsEnrollURL(baseURL string) string {
	u, err := url.Parse(baseURL)
	host := baseURL
	if err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	q := url.Values{}
	q.Set("mode", "mdm")
	q.Set("username", "enroll@"+host)
	q.Set("servername", JoinURL(baseURL, PathWindowsDiscovery))
	return "ms-device-enrollment:?" + q.Encode()
}
