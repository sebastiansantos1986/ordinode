package e2e

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/cms"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/plist"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// SCEP attribute OIDs (RFC 8894 §3.2.1.2).
var (
	oidSCEPMessageType    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 2}
	oidSCEPPKIStatus      = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 3}
	oidSCEPFailInfo       = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 4}
	oidSCEPSenderNonce    = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 5}
	oidSCEPRecipientNonce = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 6}
	oidSCEPTransactionID  = asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 7}
)

// enrollmentProfile is what a Mac reads from the downloaded .mobileconfig.
type enrollmentProfile struct {
	Raw           map[string]any
	SCEPURL       string
	Challenge     string
	SCEPSubjectCN string
	KeySize       int
	ServerURL     string
	CheckInURL    string
	Topic         string
	SignMessage   bool
	IdentityUUID  string
	SCEPUUID      string
	RootCerts     []*x509.Certificate
}

// macDevice is a simulated Mac.
type macDevice struct {
	e         *env
	t         *testing.T
	UDID      string
	Serial    string
	Key       *rsa.PrivateKey
	Cert      *x509.Certificate // identity certificate from SCEP
	Token     []byte
	PushMagic string
	Profile   *enrollmentProfile
}

func newMac(e *env) *macDevice {
	return &macDevice{
		e: e, t: e.t,
		UDID:   strings.ToUpper(core.NewID()),
		Serial: "C02" + strings.ToUpper(core.NewID()[:9]),
		Key:    testutil.RSAKey(e.t),
	}
}

// downloadProfile fetches and decodes the enrollment profile.
func (m *macDevice) downloadProfile(enrollURL string) *enrollmentProfile {
	t := m.t
	t.Helper()
	st, hdr, body := m.e.do(m.e.client, "GET", enrollURL, "", nil, nil)
	if st != 200 {
		t.Fatalf("enroll download: %d %s", st, body)
	}
	if ct := hdr.Get("Content-Type"); ct != "application/x-apple-aspen-config" {
		t.Errorf("enroll Content-Type %q", ct)
	}
	content := body
	if len(body) > 0 && body[0] == 0x30 { // CMS SignedData (sign_profiles=true)
		sd, err := cms.Verify(body)
		if err != nil {
			t.Fatalf("enrollment profile signature: %v", err)
		}
		if !sd.Signer().Equal(m.e.profileSigner) {
			t.Fatalf("enrollment profile signed by %s, want %s", sd.Signer().Subject, m.e.profileSigner.Subject)
		}
		content = sd.Content
	} else {
		t.Fatalf("enrollment profile is not signed although sign_profiles defaults to true")
	}
	var raw map[string]any
	if err := plist.Unmarshal(content, &raw); err != nil {
		t.Fatalf("profile plist: %v\n%s", err, content)
	}
	p := &enrollmentProfile{Raw: raw}
	if raw["PayloadType"] != "Configuration" {
		t.Errorf("PayloadType %v", raw["PayloadType"])
	}
	payloads, _ := raw["PayloadContent"].([]any)
	for _, pl := range payloads {
		d, _ := pl.(map[string]any)
		switch d["PayloadType"] {
		case "com.apple.security.scep":
			p.SCEPUUID, _ = d["PayloadUUID"].(string)
			c, _ := d["PayloadContent"].(map[string]any)
			p.SCEPURL, _ = c["URL"].(string)
			p.Challenge, _ = c["Challenge"].(string)
			if ks, ok := c["Keysize"].(int64); ok {
				p.KeySize = int(ks)
			}
			// Subject: [[["CN", "..."]]]
			if subj, ok := c["Subject"].([]any); ok && len(subj) > 0 {
				if rdn, ok := subj[0].([]any); ok && len(rdn) > 0 {
					if atv, ok := rdn[0].([]any); ok && len(atv) == 2 {
						p.SCEPSubjectCN, _ = atv[1].(string)
					}
				}
			}
		case "com.apple.mdm":
			p.ServerURL, _ = d["ServerURL"].(string)
			p.CheckInURL, _ = d["CheckInURL"].(string)
			p.Topic, _ = d["Topic"].(string)
			p.SignMessage, _ = d["SignMessage"].(bool)
			p.IdentityUUID, _ = d["IdentityCertificateUUID"].(string)
		case "com.apple.security.root":
			der, _ := d["PayloadContent"].([]byte)
			c, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatalf("root payload: %v", err)
			}
			p.RootCerts = append(p.RootCerts, c)
		}
	}
	m.Profile = p
	return p
}

// scepEnroll runs GetCACaps, GetCACert and PKIOperation (PKCSReq) and
// stores the issued identity certificate.
func (m *macDevice) scepEnroll(challenge string) {
	t := m.t
	t.Helper()
	cert, status, failInfo := m.scepRequest(challenge)
	if status != "0" {
		t.Fatalf("SCEP pkiStatus %q failInfo %q", status, failInfo)
	}
	m.Cert = cert
}

// scepRequest performs one SCEP enrollment and returns the issued cert (on
// SUCCESS), pkiStatus and failInfo.
func (m *macDevice) scepRequest(challenge string) (*x509.Certificate, string, string) {
	m.t.Helper()
	return m.scepOperation("19", challenge, m.Key, nil, nil) // PKCSReq
}

// scepRenew sends a RenewalReq for newKey signed by signerCert/signerKey
// (normally the current identity) and returns the issued cert (on
// SUCCESS), pkiStatus and failInfo.
func (m *macDevice) scepRenew(newKey *rsa.PrivateKey, signerCert *x509.Certificate, signerKey *rsa.PrivateKey) (*x509.Certificate, string, string) {
	m.t.Helper()
	return m.scepOperation("17", "", newKey, signerCert, signerKey)
}

// scepOperation runs GetCACaps, GetCACert and one PKIOperation of the given
// messageType with a CSR for csrKey. The request is signed by signerCert
// (nil: a self-signed certificate for csrKey); the CertRep is decrypted
// with the signer's key.
func (m *macDevice) scepOperation(messageType, challenge string, csrKey *rsa.PrivateKey, signerCert *x509.Certificate, signerKey *rsa.PrivateKey) (*x509.Certificate, string, string) {
	t := m.t
	t.Helper()
	p := m.Profile
	st, _, caps := m.e.do(m.e.client, "GET", p.SCEPURL+"?operation=GetCACaps", "", nil, nil)
	if st != 200 || !strings.Contains(string(caps), "POSTPKIOperation") {
		t.Fatalf("GetCACaps: %d %q", st, caps)
	}
	alg := cms.DESEDE3CBC
	if strings.Contains(string(caps), "AES") {
		alg = cms.AES128CBC
	}
	st, hdr, caDER := m.e.do(m.e.client, "GET", p.SCEPURL+"?operation=GetCACert&message=MDM", "", nil, nil)
	if st != 200 {
		t.Fatalf("GetCACert: %d", st)
	}
	var scepCA *x509.Certificate
	if strings.Contains(hdr.Get("Content-Type"), "x-x509-ca-ra-cert") {
		sd, err := cms.Parse(caDER)
		must(t, err)
		scepCA = sd.Certificates[0]
	} else {
		c, err := x509.ParseCertificate(caDER)
		must(t, err)
		scepCA = c
	}
	if !scepCA.Equal(m.e.caCert) {
		t.Fatalf("GetCACert returned %s, not the MDM CA", scepCA.Subject)
	}

	cn := p.SCEPSubjectCN
	if cn == "" {
		cn = "MDM Identity"
	}
	csrDER, _ := testutil.CSR(t, cn, csrKey, challenge)
	if signerCert == nil {
		signerCert, signerKey = testutil.SelfSigned(t, cn, csrKey), csrKey
	}

	envelope, err := cms.Encrypt(csrDER, []*x509.Certificate{scepCA}, alg)
	must(t, err)
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	tid := hex.EncodeToString(nonce[:8])
	mt, err := cms.PrintableStringAttribute(oidSCEPMessageType, messageType)
	must(t, err)
	ta, err := cms.PrintableStringAttribute(oidSCEPTransactionID, tid)
	must(t, err)
	msg, err := cms.Sign(envelope, signerCert, signerKey, &cms.SignOptions{ExtraSignedAttributes: []cms.Attribute{
		mt, ta, cms.OctetStringAttribute(oidSCEPSenderNonce, nonce),
	}})
	must(t, err)

	st, hdr, rep := m.e.do(m.e.client, "POST", p.SCEPURL+"?operation=PKIOperation", "application/x-pki-message", msg, nil)
	if st != 200 {
		t.Fatalf("PKIOperation: %d %s", st, rep)
	}
	if ct := hdr.Get("Content-Type"); ct != "application/x-pki-message" {
		t.Errorf("CertRep Content-Type %q", ct)
	}
	sd, err := cms.Verify(rep)
	if err != nil {
		t.Fatalf("CertRep signature: %v", err)
	}
	if !sd.Signer().Equal(scepCA) {
		t.Fatalf("CertRep not signed by the CA")
	}
	attr := func(oid asn1.ObjectIdentifier) string {
		v, ok := sd.Attribute(oid)
		if !ok {
			return ""
		}
		s, err := cms.AttributeString(v)
		if err != nil {
			b, err2 := cms.AttributeOctets(v)
			if err2 != nil {
				t.Fatalf("attribute %v: %v", oid, err)
			}
			return string(b)
		}
		return s
	}
	if got := attr(oidSCEPMessageType); got != "3" {
		t.Fatalf("CertRep messageType %q", got)
	}
	if got := attr(oidSCEPTransactionID); got != tid {
		t.Errorf("transactionID %q, want %q", got, tid)
	}
	if got := attr(oidSCEPRecipientNonce); got != string(nonce) {
		t.Errorf("recipientNonce does not echo senderNonce")
	}
	status := attr(oidSCEPPKIStatus)
	if status != "0" {
		return nil, status, attr(oidSCEPFailInfo)
	}
	degenerate, err := cms.Decrypt(sd.Content, signerCert, signerKey)
	if err != nil {
		t.Fatalf("decrypt CertRep: %v", err)
	}
	certs, err := cms.Parse(degenerate)
	must(t, err)
	if len(certs.Certificates) == 0 {
		t.Fatal("CertRep has no certificate")
	}
	var issued *x509.Certificate
	for _, c := range certs.Certificates {
		if pub, ok := c.PublicKey.(*rsa.PublicKey); ok && pub.Equal(&csrKey.PublicKey) {
			issued = c
		}
	}
	if issued == nil {
		t.Fatal("no issued certificate matches our key")
	}
	if _, err := issued.Verify(x509.VerifyOptions{Roots: m.e.pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("identity cert does not chain to the CA: %v", err)
	}
	return issued, status, ""
}

// sign returns the Mdm-Signature header value for body.
func signWith(t *testing.T, cert *x509.Certificate, key *rsa.PrivateKey, body []byte) string {
	sig, err := cms.SignDetached(body, cert, key, nil)
	must(t, err)
	return base64.StdEncoding.EncodeToString(sig)
}

// put sends a plist body to url signed with the identity certificate.
func (m *macDevice) put(u string, msg map[string]any) (int, []byte) {
	m.t.Helper()
	return m.putSigned(u, msg, m.Cert, m.Key)
}

func (m *macDevice) putSigned(u string, msg map[string]any, cert *x509.Certificate, key *rsa.PrivateKey) (int, []byte) {
	m.t.Helper()
	body, err := plist.Marshal(msg)
	must(m.t, err)
	hdr := http.Header{"User-Agent": {"MDM/1.0"}}
	if cert != nil {
		hdr.Set("Mdm-Signature", signWith(m.t, cert, key, body))
	}
	st, _, b := m.e.do(m.e.client, "PUT", u, "application/x-apple-aspen-mdm-checkin", body, hdr)
	return st, b
}

func (m *macDevice) authenticate() {
	m.t.Helper()
	st, b := m.put(m.Profile.CheckInURL, map[string]any{
		"MessageType":  "Authenticate",
		"Topic":        m.Profile.Topic,
		"UDID":         m.UDID,
		"SerialNumber": m.Serial,
		"Model":        "Mac14,2",
		"ModelName":    "MacBook Air",
		"ProductName":  "Mac14,2",
		"OSVersion":    "14.5",
		"BuildVersion": "23F79",
		"DeviceName":   "Test MacBook",
	})
	if st != 200 {
		m.t.Fatalf("Authenticate: %d %s", st, b)
	}
}

func (m *macDevice) tokenUpdate() {
	m.t.Helper()
	m.Token = make([]byte, 32)
	_, _ = rand.Read(m.Token)
	m.PushMagic = strings.ToUpper(core.NewID())
	unlock := make([]byte, 64)
	_, _ = rand.Read(unlock)
	st, b := m.put(m.Profile.CheckInURL, map[string]any{
		"MessageType":           "TokenUpdate",
		"Topic":                 m.Profile.Topic,
		"UDID":                  m.UDID,
		"Token":                 m.Token,
		"PushMagic":             m.PushMagic,
		"UnlockToken":           unlock,
		"AwaitingConfiguration": false,
	})
	if st != 200 {
		m.t.Fatalf("TokenUpdate: %d %s", st, b)
	}
}

// connect sends a connect report; returns the next command (nil when the
// server answered with an empty body).
func (m *macDevice) connect(report map[string]any) map[string]any {
	m.t.Helper()
	report["UDID"] = m.UDID
	st, b := m.put(m.Profile.ServerURL, report)
	if st != 200 {
		m.t.Fatalf("connect %v: %d %s", report["Status"], st, b)
	}
	if len(b) == 0 {
		return nil
	}
	var cmd map[string]any
	if err := plist.Unmarshal(b, &cmd); err != nil {
		m.t.Fatalf("command plist: %v\n%s", err, b)
	}
	if _, ok := cmd["CommandUUID"].(string); !ok {
		m.t.Fatalf("command without CommandUUID: %s", b)
	}
	return cmd
}

func (m *macDevice) idle() map[string]any { return m.connect(map[string]any{"Status": "Idle"}) }

func requestType(cmd map[string]any) string {
	c, _ := cmd["Command"].(map[string]any)
	s, _ := c["RequestType"].(string)
	return s
}

// respond answers cmd with Acknowledged and a realistic result payload.
func (m *macDevice) ack(cmd map[string]any) map[string]any {
	m.t.Helper()
	r := map[string]any{"Status": "Acknowledged", "CommandUUID": cmd["CommandUUID"]}
	switch requestType(cmd) {
	case "DeviceInformation":
		r["QueryResponses"] = map[string]any{
			"UDID":                    m.UDID,
			"DeviceName":              "Ada's MacBook Air",
			"SerialNumber":            m.Serial,
			"Model":                   "Mac14,2",
			"ModelName":               "MacBook Air",
			"ProductName":             "Mac14,2",
			"OSVersion":               "14.5",
			"BuildVersion":            "23F79",
			"DeviceCapacity":          494.38,
			"AvailableDeviceCapacity": 321.5,
			"WiFiMAC":                 "a4:83:e7:11:22:33",
			"BluetoothMAC":            "a4:83:e7:11:22:34",
			"EthernetMACs":            []any{"ac:de:48:00:11:22"},
			"IsSupervised":            false,
			"IsActivationLockEnabled": false,
		}
	case "SecurityInfo":
		r["SecurityInfo"] = map[string]any{
			"FDE_Enabled":                      true,
			"SystemIntegrityProtectionEnabled": true,
			"FirewallSettings":                 map[string]any{"FirewallEnabled": true, "BlockAllIncoming": false},
		}
	case "InstalledApplicationList":
		r["InstalledApplicationList"] = []any{
			map[string]any{"Name": "Safari", "Identifier": "com.apple.Safari", "Version": "17.5", "ShortVersion": "17.5", "BundleSize": int64(123456)},
		}
	case "ProfileList":
		r["ProfileList"] = []any{
			map[string]any{"PayloadIdentifier": "com.ordinode.enroll", "PayloadDisplayName": "MDM", "PayloadUUID": core.NewID(), "PayloadVersion": int64(1), "IsManaged": true},
		}
	}
	return m.connect(r)
}

func appleURL(base, path string, q url.Values) string {
	u := core.JoinURL(base, path)
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	return u
}
