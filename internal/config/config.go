// Package config loads server configuration from an optional JSON file and
// environment variables (environment wins over the file; file wins over
// defaults).
//
// OWNER: implementer #12 (only cmd/mdmserver consumes this package, so the
// struct may grow, but keep the env names below stable — README and deploy/
// document them).
//
//	Env var                   JSON key               Default       Meaning
//	MDM_CONFIG_FILE           -                      ""            path of the JSON file
//	MDM_LISTEN_ADDR           listen_addr            ":8080"       HTTP(S) listen address
//	MDM_SERVER_URL            server_url             (required)    external base URL, e.g. https://mdm.example.com
//	MDM_DATA_DIR              data_dir               "./data"      CA files (pki.Config.Dir = <data_dir>/ca)
//	MDM_STORE                 store                  "memory"      "memory" | "postgres"
//	MDM_POSTGRES_DSN          postgres_dsn           ""            required when store=postgres
//	MDM_TLS_CERT              tls_cert               ""            PEM cert file; with MDM_TLS_KEY enables TLS
//	MDM_TLS_KEY               tls_key                ""            PEM key file
//	MDM_TLS_AUTO              tls_auto               false         serve TLS with a CA-issued cert for the server_url host
//	MDM_CLIENT_CERT_HEADER    client_cert_header     ""            proxy header carrying the client cert (identity.Extractor.Header)
//	MDM_ADMIN_TOKEN           admin_token            ""            bootstrap admin bearer secret
//	MDM_APNS_CERT             apns_cert              ""            MDM push certificate PEM
//	MDM_APNS_KEY              apns_key               ""            MDM push key PEM
//	MDM_ORG_NAME              org_name               "MDM"         organization shown in profiles / WAP doc
//	MDM_SIGN_PROFILES         sign_profiles          true          sign the Apple enrollment profile
//	MDM_WINDOWS_PROVIDER_ID   windows_provider_id    "mdm"         DMClient provider ID
//	MDM_LOG_LEVEL             log_level              "info"        debug|info|warn|error
package config

import (
	"errors"
	"fmt"
)

// Config is the resolved configuration.
type Config struct {
	ListenAddr        string `json:"listen_addr"`
	ServerURL         string `json:"server_url"`
	DataDir           string `json:"data_dir"`
	Store             string `json:"store"`
	PostgresDSN       string `json:"postgres_dsn"`
	TLSCert           string `json:"tls_cert"`
	TLSKey            string `json:"tls_key"`
	TLSAuto           bool   `json:"tls_auto"`
	ClientCertHeader  string `json:"client_cert_header"`
	AdminToken        string `json:"admin_token"`
	APNsCert          string `json:"apns_cert"`
	APNsKey           string `json:"apns_key"`
	OrgName           string `json:"org_name"`
	SignProfiles      bool   `json:"sign_profiles"`
	WindowsProviderID string `json:"windows_provider_id"`
	LogLevel          string `json:"log_level"`
}

// Load reads the configuration. getenv is os.Getenv in production (injected
// for tests). Returns an error for invalid values or missing server_url.
func Load(getenv func(string) string) (*Config, error) {
	return nil, fmt.Errorf("config.Load: %w", errors.ErrUnsupported)
}
