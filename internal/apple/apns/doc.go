// Package apns sends MDM push notifications through Apple Push Notification
// service using the HTTP/2 provider API with certificate authentication.
//
// OWNER: implementer #4 (also owns internal/apple/enrollprofile).
// Imports allowed: standard library, mdm/internal/core.
//
// Request: POST {BaseURL}/3/device/{lowercase hex(Token)}
//
//	headers: apns-topic: <Topic>, apns-push-type: mdm, apns-priority: 10
//	body:    {"mdm":"<PushMagic>"}
//
// The http.Client uses a tls.Config with the MDM push certificate
// (Certificates: []tls.Certificate{cfg.Certificate}) and
// ForceAttemptHTTP2 = true (ALPN h2). Non-200 responses become *PushError
// with the JSON "reason" from the body. Reference: Apple "Sending
// notification requests to APNs"; MDM protocol "Sending a push notification".
package apns
