# apns — implementer notes

* Push certificate loading: PEM only. PKCS#12 is not in the Go standard
  library, so `.p12` files must be converted first
  (`openssl pkcs12 -in push.p12 -nodes -out push.pem`, split cert/key).
  Added helper `LoadCertificatePEM(certPEM, keyPEM) (tls.Certificate, error)`
  (sets `Leaf`, errors wrap `core.ErrInvalid`).
* Headers sent: `apns-topic`, `apns-push-type: mdm`, `apns-priority: 10`,
  `apns-expiration` (now + 24h, `Expiration`), `Content-Type: application/json`.
* Non-200 → `*PushError{StatusCode, Reason, APNsID}`; Reason falls back to
  the HTTP status text if the body has no JSON `reason`. Added helpers
  `(*PushError).TokenInvalid()` (410 / BadDeviceToken / Unregistered /
  DeviceTokenNotForTopic / ExpiredToken) and `Temporary()` (429, 5xx).
  The Notifier wraps the error with `%w`, so callers can `errors.As` it.
  The contract has no store hook to clear invalid tokens, so nothing is cleared;
  `core.Services` just logs Notify errors.
* Concurrency: at most `MaxConcurrentPushes` (64) in-flight pushes per Client
  (no ClientConfig field, so the contract struct is unchanged). Per-push
  timeout `ClientConfig.Timeout` (default 15s); context cancellation honored
  while waiting for a slot and during the request.
* Invalid notifications (empty token/PushMagic/topic) → `core.ErrInvalid`.
* `TopicFromCertificate` reads the UID attribute from `Subject.Names`, falling back to
  `RawSubject`. Exported `OIDUserID`.
* **Topic** (fix agent C): `Client` pushes with its own topic, from the new
  `ClientConfig.Topic` or else derived from `Certificate`
  (`TopicFromCertificate`); `Notification.Topic` (which comes from the
  device's TokenUpdate) is used only when the client has no topic (bare
  `HTTPClient` in tests). `(*Client).Topic()` reports it.
