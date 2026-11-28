# internal/pki — implementation notes (implementer #3)

Files: `pki.go` (contract types, defaults), `bootstrap.go` (LoadOrCreate,
CA generation, PEM loading: exported helper `ParseCAPEM`), `issue.go`
(IssueFromCSR, IssueTLSServer, Verify, serials).

Decisions where the contract was silent:

* **Validity**: device templates use `Config.DeviceValidity` (default 365d);
  TLS server 825d (also the cap for `IssueOptions.Validity`); profile
  signing 2 years (`DefaultProfileSigningValidity`). Every issued cert's
  NotAfter is additionally capped at the CA's NotAfter.
* **Accepted CSR keys**: RSA >= 2048 bits, ECDSA P-256/P-384/P-521. Others
  -> `ErrInvalid`. A CSR with an empty subject and no SANs -> `ErrInvalid`.
* **SANs**: apple-identity and tls-server copy DNS/email/IP/URI SANs from
  the CSR; windows-device and profile-signing do not.
* **Serials**: 16 random bytes with the top bit cleared (positive DER
  INTEGER, <= 127 bits), retried up to 5 times on `ErrConflict`.
* **Store**: a nil `CertStore` makes issuance fail and Verify return
  `ErrUnauthorized` (fail closed). Verify wraps only `ErrUnauthorized`
  (never the store's `ErrNotFound`), and also rejects a recorded serial
  whose fingerprint differs, and CA certificates presented as identities.
* **Files**: key written first (0600) then cert (0644), each via temp file +
  rename. `LoadOrCreate` rejects a cert that is not a CA or a key that does
  not match.
