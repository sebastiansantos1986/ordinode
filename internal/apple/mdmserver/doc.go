// Package mdmserver implements the Apple MDM device-facing HTTP endpoints:
// enrollment profile download, check-in and connect.
//
// OWNER: implementer #5.
// Imports allowed: standard library, mdm/internal/core, mdm/internal/plist,
// mdm/internal/cms, mdm/internal/pki, mdm/internal/identity,
// mdm/internal/apple/commands, mdm/internal/apple/enrollprofile.
//
// Endpoints (registered by Register on method-less patterns):
//
//	core.PathAppleEnroll  GET  ?token=<secret>
//	    Enrollments.CheckToken(secret, macos) (invalid -> 403 text).
//	    Topic empty -> 503 "APNs push certificate not configured".
//	    enrollprofile.Generate with Identifier = Config.ProfileIdentifier,
//	    SCEP{URL: JoinURL(ServerURL, PathSCEP), Challenge: secret,
//	    CommonName: "MDM Identity"}, ServerURL/CheckInURL from core paths,
//	    SignMessage: true, CheckOutWhenRemoved: true, AccessRights 8191,
//	    RootCertificates: [CA cert] if Config.IncludeRootCA.
//	    If Config.SignProfiles: enrollprofile.Sign with CA cert/key.
//	    Response: 200, Content-Type application/x-apple-aspen-config,
//	    Content-Disposition: attachment; filename="enroll.mobileconfig".
//
//	core.PathAppleCheckin PUT|POST plist, dispatch on MessageType:
//	    Authenticate / TokenUpdate whose Topic is set and differs from
//	                         Config.Topic -> 400 (before calling the services)
//	    Authenticate      -> Enrollments.AppleAuthenticate(msg, cert) -> 200 empty
//	    TokenUpdate       -> Identify; if UserID present (user channel) -> 200 ignore;
//	                         else Enrollments.AppleTokenUpdate -> 200 empty
//	    CheckOut          -> Identify -> Enrollments.AppleCheckOut -> 200 empty
//	    UserAuthenticate  -> 410 Gone (declines user channel; Apple-documented)
//	    SetBootstrapToken -> 200 empty (not stored in MVP)
//	    GetBootstrapToken -> 200 with plist <dict/> (no token)
//	    DeclarativeManagement -> 404
//	    other             -> 400
//
//	core.PathAppleConnect PUT|POST plist (commands.ParseResponse):
//	    Identify (identifier = Response.Identifier()).
//	    UserID present -> 200 empty (no user-channel commands).
//	    If CommandUUID != "" and Status != Idle: Commands.ReportResult(
//	        {CommandID: CommandUUID, DeviceID, Status: CoreStatus(), Raw: body,
//	         ErrorMessage: ErrorMessage()}) (ErrNotFound is logged, not fatal).
//	    Then Commands.NextForDevice(deviceID, skipNotNow = Status == "NotNow"):
//	        found -> 200, Content-Type application/xml, body = cmd.ApplePayload
//	        ErrNotFound -> 200 with EMPTY body (ends the session)
//
// Device identity (check-in and connect):
//  0. Bodies starting with "bplist" (binary plists) -> 415 before anything
//     else; devices send XML.
//  1. If header "Mdm-Signature" is present: base64-decode (std encoding,
//     ignore whitespace) and cms.VerifyDetached(sig, body); signer cert.
//  2. Else, only if Config.AllowMTLSIdentity (default false):
//     Config.ClientCerts.ClientCert(r) (mTLS or proxy header). Without it a
//     request lacking Mdm-Signature -> 401.
//  3. CA.Verify(ctx, cert). Any failure -> 401.
//  4. Except for Authenticate, Devices.Identify(ctx, macos,
//     core.CertFingerprint(cert.Raw), identifier) (ErrUnauthorized -> 401).
//     The request context then carries core.WithActor("device:"+id).
//
// Status codes: 401 only for identity failures (Apple devices may unenroll
// on 401, so never use it for transient errors); 400 malformed plist;
// 500 for store/service errors. Request bodies are limited to 32 MiB.
//
// References: Apple Developer "Device Management" -> "Check-in" (Authenticate,
// TokenUpdate, CheckOut), "Connect" (Status values, NotNow), "Mdm-Signature".
package mdmserver
