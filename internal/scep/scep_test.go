package scep

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/cms"
	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
	"github.com/sebastiansantos1986/ordinode/internal/testutil"
)

// ---------------------------------------------------------------------------
// fakes

type certStore struct {
	mu   sync.Mutex
	rows map[string]core.Certificate
}

func newCertStore() *certStore { return &certStore{rows: map[string]core.Certificate{}} }

func (s *certStore) CreateCertificate(_ context.Context, c *core.Certificate) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.rows[c.Serial]; ok {
		return core.ErrConflict
	}
	s.rows[c.Serial] = *c
	return nil
}

func (s *certStore) GetCertificateBySerial(_ context.Context, serial string) (*core.Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.rows[serial]
	if !ok {
		return nil, core.ErrNotFound
	}
	return &c, nil
}

func (s *certStore) revoke(serial string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.rows[serial]
	now := time.Now()
	c.RevokedAt = &now
	s.rows[serial] = c
}

// RevokeCertificate makes *certStore a pki.CertRevoker.
func (s *certStore) RevokeCertificate(_ context.Context, serial string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.rows[serial]
	if !ok {
		return core.ErrNotFound
	}
	c.RevokedAt = &at
	s.rows[serial] = c
	return nil
}

type renewCall struct {
	platform core.Platform
	oldFP    string
	cert     *x509.Certificate
}

type fakeRenewer struct {
	mu    sync.Mutex
	calls []renewCall
	err   error
}

func (f *fakeRenewer) RenewCertificate(_ context.Context, p core.Platform, oldFP string, c *x509.Certificate) (*core.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, renewCall{p, oldFP, c})
	if f.err != nil {
		return nil, f.err
	}
	return &core.Device{ID: "dev-1", Platform: p}, nil
}

func (s *certStore) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.rows)
}

type validator struct {
	mu     sync.Mutex
	calls  []string
	tokens map[string]string // challenge -> token ID
}

func (v *validator) ValidateChallenge(_ context.Context, challenge string, csr *x509.CertificateRequest) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.calls = append(v.calls, challenge)
	if csr == nil {
		return "", errors.New("nil csr")
	}
	id, ok := v.tokens[challenge]
	if !ok {
		return "", fmt.Errorf("bad challenge: %w", core.ErrTokenInvalid)
	}
	return id, nil
}

func (v *validator) numCalls() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.calls)
}

// failingCA wraps a real CA and fails issuance with err.
type failingCA struct {
	pki.CA
	err error
}

func (f failingCA) IssueFromCSR(context.Context, *x509.CertificateRequest, pki.IssueOptions) (*x509.Certificate, error) {
	return nil, f.err
}

// ---------------------------------------------------------------------------
// harness

type harness struct {
	t     *testing.T
	codec clientCodec
	ca    *pki.LocalCA
	store *certStore
	val   *validator
	ren   *fakeRenewer
	srv   *Server
	mux   *http.ServeMux
}

const (
	goodChallenge = "s3cret-Challenge_1"
	goodTokenID   = "token-123"
)

func newHarness(t *testing.T, codec clientCodec) *harness {
	t.Helper()
	tca := testutil.NewCA(t)
	store := newCertStore()
	ca := pki.New(tca.Cert, tca.Key, store, pki.Config{})
	val := &validator{tokens: map[string]string{goodChallenge: goodTokenID}}
	ren := &fakeRenewer{}
	srv, err := New(Config{CA: ca, Validator: val, Renewals: ren, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	if codec != nil {
		srv.cms = codec
	}
	mux := http.NewServeMux()
	srv.Register(mux)
	return &harness{t: t, codec: codec, ca: ca, store: store, val: val, ren: ren, srv: srv, mux: mux}
}

func (h *harness) do(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.mux.ServeHTTP(rec, req)
	return rec
}

// must fails the test on err, skipping instead if it is a cms stub error.
func must(t *testing.T, err error) {
	t.Helper()
	testutil.SkipIfNotImplemented(t, err)
	if err != nil {
		t.Fatal(err)
	}
}

type reqSpec struct {
	messageType   string
	transactionID string // "-" = omit
	nonce         []byte // nil = omit
	signerCert    *x509.Certificate
	signerKey     crypto.Signer
	csrDER        []byte
	recipient     *x509.Certificate // nil = CA
	rawEnvelope   []byte            // overrides encryption of csrDER
}

func (h *harness) build(s reqSpec) []byte {
	t := h.t
	t.Helper()
	recip := s.recipient
	if recip == nil {
		recip = h.ca.Certificate()
	}
	env := s.rawEnvelope
	if env == nil {
		var err error
		env, err = h.codec.Encrypt(s.csrDER, []*x509.Certificate{recip}, cms.AES128CBC)
		must(t, err)
	}
	var attrs []cms.Attribute
	add := func(a cms.Attribute, err error) {
		must(t, err)
		attrs = append(attrs, a)
	}
	add(printableAttr(OIDMessageType, s.messageType))
	if s.transactionID != "-" {
		add(printableAttr(OIDTransactionID, s.transactionID))
	}
	if s.nonce != nil {
		add(octetAttr(OIDSenderNonce, s.nonce))
	}
	msg, err := h.codec.Sign(env, s.signerCert, s.signerKey, &cms.SignOptions{ExtraSignedAttributes: attrs})
	must(t, err)
	return msg
}

type certRep struct {
	sd             *cms.SignedData
	messageType    string
	status         string
	failInfo       string
	transactionID  string
	recipientNonce []byte
	senderNonce    []byte
	cert           *x509.Certificate
}

func (h *harness) parseRep(body []byte, clientCert *x509.Certificate, clientKey crypto.Decrypter) certRep {
	t := h.t
	t.Helper()
	// Clients verify CertReps as attached SignedData, including FAILURE
	// replies whose content is empty.
	sd, err := h.codec.Verify(body)
	must(t, err)
	if _, err := h.codec.VerifyDetached(body, sd.Content); err != nil {
		t.Errorf("VerifyDetached over the encapsulated content: %v", err)
	}
	if !sd.Signer().Equal(h.ca.Certificate()) {
		t.Fatalf("CertRep not signed by the CA (signer %v)", sd.Signer().Subject)
	}
	var r certRep
	r.sd = sd
	str := func(oid asn1.ObjectIdentifier) string {
		v, ok := sd.Attribute(oid)
		if !ok {
			return ""
		}
		if v.Tag != asn1.TagPrintableString {
			t.Errorf("attribute %v tag %d, want PrintableString", oid, v.Tag)
		}
		s, err := decodeString(v)
		if err != nil {
			t.Fatalf("attribute %v: %v", oid, err)
		}
		return s
	}
	oct := func(oid asn1.ObjectIdentifier) []byte {
		v, ok := sd.Attribute(oid)
		if !ok {
			return nil
		}
		b, err := decodeOctets(v)
		if err != nil {
			t.Fatalf("attribute %v: %v", oid, err)
		}
		return b
	}
	r.messageType = str(OIDMessageType)
	r.status = str(OIDPKIStatus)
	r.failInfo = str(OIDFailInfo)
	r.transactionID = str(OIDTransactionID)
	r.recipientNonce = oct(OIDRecipientNonce)
	r.senderNonce = oct(OIDSenderNonce)
	if r.status == StatusSuccess {
		degen, err := h.codec.Decrypt(sd.Content, clientCert, clientKey)
		must(t, err)
		dsd, err := h.codec.Parse(degen)
		must(t, err)
		if len(dsd.Signers) != 0 {
			t.Error("degenerate SignedData has signers")
		}
		if len(dsd.Certificates) != 1 {
			t.Fatalf("degenerate has %d certs, want 1", len(dsd.Certificates))
		}
		r.cert = dsd.Certificates[0]
	} else if len(sd.Content) != 0 {
		t.Errorf("FAILURE CertRep carries %d bytes of content", len(sd.Content))
	}
	return r
}

func postPKI(msg []byte) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/scep?operation=PKIOperation", bytes.NewReader(msg))
	r.Header.Set("Content-Type", ContentTypePKIMessage)
	return r
}

// client bundles a requester identity.
type client struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
}

func newClient(t *testing.T, cn string) client {
	key := testutil.SharedRSAKey(t)
	return client{cert: testutil.SelfSigned(t, cn, key), key: key}
}

// enroll performs a successful PKCSReq and returns the issued cert + key.
func (h *harness) enroll(cn string) (*x509.Certificate, *rsa.PrivateKey) {
	t := h.t
	t.Helper()
	c := newClient(t, cn)
	csrDER, _ := testutil.CSR(t, cn, c.key, goodChallenge)
	msg := h.build(reqSpec{messageType: MessageTypePKCSReq, transactionID: "tx-" + cn, nonce: []byte("0123456789abcdef"),
		signerCert: c.cert, signerKey: c.key, csrDER: csrDER})
	rec := h.do(postPKI(msg))
	if rec.Code != http.StatusOK {
		t.Fatalf("enroll: HTTP %d %s", rec.Code, rec.Body)
	}
	rep := h.parseRep(rec.Body.Bytes(), c.cert, c.key)
	if rep.status != StatusSuccess {
		t.Fatalf("enroll: status %s failInfo %s", rep.status, rep.failInfo)
	}
	return rep.cert, c.key
}

// ---------------------------------------------------------------------------
// protocol tests (run with the fake codec and, when available, real cms)

func TestPKCSReqSuccess(t *testing.T) {
	for _, codec := range codecs() {
		t.Run(codec.name(), func(t *testing.T) {
			requireImplemented(t, codec)
			for _, mode := range []string{"POST", "POST-base64", "GET", "GET-unescaped"} {
				t.Run(mode, func(t *testing.T) {
					h := newHarness(t, codec)
					c := newClient(t, "UDID-ABC")
					csrDER, _ := testutil.CSR(t, "UDID-ABC", c.key, goodChallenge)
					nonce := []byte("nonce-0123456789")
					msg := h.build(reqSpec{messageType: MessageTypePKCSReq, transactionID: "txn-42", nonce: nonce,
						signerCert: c.cert, signerKey: c.key, csrDER: csrDER})

					var req *http.Request
					b64 := base64.StdEncoding.EncodeToString(msg)
					switch mode {
					case "POST":
						req = postPKI(msg)
					case "POST-base64":
						req = postPKI([]byte(b64))
					case "GET":
						req = httptest.NewRequest(http.MethodGet, "/scep?operation=PKIOperation&message="+url.QueryEscape(b64), nil)
					case "GET-unescaped":
						// Some clients do not escape '+' and '/'; '+' then decodes to ' '.
						req = httptest.NewRequest(http.MethodGet, "/scep?operation=PKIOperation&message="+strings.ReplaceAll(b64, "=", "%3D"), nil)
					}
					rec := h.do(req)
					if rec.Code != http.StatusOK {
						t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
					}
					if ct := rec.Header().Get("Content-Type"); ct != ContentTypePKIMessage {
						t.Errorf("Content-Type %q", ct)
					}
					rep := h.parseRep(rec.Body.Bytes(), c.cert, c.key)
					if rep.messageType != MessageTypeCertRep || rep.status != StatusSuccess || rep.failInfo != "" {
						t.Fatalf("messageType=%q status=%q failInfo=%q", rep.messageType, rep.status, rep.failInfo)
					}
					if rep.transactionID != "txn-42" {
						t.Errorf("transactionID %q", rep.transactionID)
					}
					if !bytes.Equal(rep.recipientNonce, nonce) {
						t.Errorf("recipientNonce %x, want %x", rep.recipientNonce, nonce)
					}
					if len(rep.senderNonce) != 16 || bytes.Equal(rep.senderNonce, nonce) {
						t.Errorf("senderNonce %x", rep.senderNonce)
					}
					cert := rep.cert
					// The subject is chosen by the CA, not copied from the CSR.
					if cert.Subject.CommonName != pki.DeviceIdentityCommonName {
						t.Errorf("CN %q", cert.Subject.CommonName)
					}
					if !cert.PublicKey.(*rsa.PublicKey).Equal(&c.key.PublicKey) {
						t.Error("issued cert has wrong key")
					}
					if err := h.ca.Verify(context.Background(), cert); err != nil {
						t.Errorf("issued cert fails CA.Verify: %v", err)
					}
					row, err := h.store.GetCertificateBySerial(context.Background(), core.SerialString(cert.SerialNumber))
					if err != nil {
						t.Fatal(err)
					}
					if row.EnrollmentTokenID != goodTokenID || row.Template != core.CertTemplateAppleIdentity {
						t.Errorf("row token=%q template=%q", row.EnrollmentTokenID, row.Template)
					}
					if h.val.numCalls() != 1 || h.val.calls[0] != goodChallenge {
						t.Errorf("validator calls %v", h.val.calls)
					}
				})
			}
		})
	}
}

func TestPKIOperationFailures(t *testing.T) {
	for _, codec := range codecs() {
		t.Run(codec.name(), func(t *testing.T) {
			requireImplemented(t, codec)
			tests := []struct {
				name     string
				build    func(t *testing.T, h *harness, c client) []byte
				wantFail string
				wantCall int // validator calls
			}{
				{
					name: "bad challenge", wantFail: FailBadRequest, wantCall: 1,
					build: func(t *testing.T, h *harness, c client) []byte {
						csr, _ := testutil.CSR(t, "dev", c.key, "wrong")
						return h.build(reqSpec{messageType: MessageTypePKCSReq, transactionID: "t1", nonce: []byte("n"), signerCert: c.cert, signerKey: c.key, csrDER: csr})
					},
				},
				{
					name: "missing challenge", wantFail: FailBadRequest,
					build: func(t *testing.T, h *harness, c client) []byte {
						csr, _ := testutil.CSR(t, "dev", c.key, "")
						return h.build(reqSpec{messageType: MessageTypePKCSReq, transactionID: "t1", nonce: []byte("n"), signerCert: c.cert, signerKey: c.key, csrDER: csr})
					},
				},
				{
					name: "unsupported message type", wantFail: FailBadRequest,
					build: func(t *testing.T, h *harness, c client) []byte {
						csr, _ := testutil.CSR(t, "dev", c.key, goodChallenge)
						return h.build(reqSpec{messageType: MessageTypeCertPoll, transactionID: "t1", nonce: []byte("n"), signerCert: c.cert, signerKey: c.key, csrDER: csr})
					},
				},
				{
					// Decryption and CSR failures share one failInfo (no oracle).
					name: "envelope for another recipient", wantFail: FailBadRequest,
					build: func(t *testing.T, h *harness, c client) []byte {
						csr, _ := testutil.CSR(t, "dev", c.key, goodChallenge)
						other := testutil.NewCA(t)
						return h.build(reqSpec{messageType: MessageTypePKCSReq, transactionID: "t1", nonce: []byte("n"), signerCert: c.cert, signerKey: c.key, csrDER: csr, recipient: other.Cert})
					},
				},
				{
					name: "tampered signature", wantFail: FailBadMessageCheck,
					build: func(t *testing.T, h *harness, c client) []byte {
						csr, _ := testutil.CSR(t, "dev", c.key, goodChallenge)
						return h.codec.tamper(t, h.build(reqSpec{messageType: MessageTypePKCSReq, transactionID: "t1", nonce: []byte("n"), signerCert: c.cert, signerKey: c.key, csrDER: csr}))
					},
				},
				{
					name: "CSR is garbage", wantFail: FailBadRequest,
					build: func(t *testing.T, h *harness, c client) []byte {
						return h.build(reqSpec{messageType: MessageTypePKCSReq, transactionID: "t1", nonce: []byte("n"), signerCert: c.cert, signerKey: c.key, csrDER: []byte("not a csr")})
					},
				},
				{
					name: "CSR signature broken", wantFail: FailBadRequest,
					build: func(t *testing.T, h *harness, c client) []byte {
						csr, _ := testutil.CSR(t, "devdevdev", c.key, goodChallenge)
						i := bytes.Index(csr, []byte("devdevdev"))
						csr[i] = 'X'
						return h.build(reqSpec{messageType: MessageTypePKCSReq, transactionID: "t1", nonce: []byte("n"), signerCert: c.cert, signerKey: c.key, csrDER: csr})
					},
				},
				{
					name: "weak CSR key rejected by CA", wantFail: FailBadRequest, wantCall: 1,
					build: func(t *testing.T, h *harness, c client) []byte {
						weak, err := rsa.GenerateKey(rand.Reader, 1024)
						if err != nil {
							t.Fatal(err)
						}
						csr, _ := testutil.CSR(t, "dev", weak, goodChallenge)
						return h.build(reqSpec{messageType: MessageTypePKCSReq, transactionID: "t1", nonce: []byte("n"), signerCert: c.cert, signerKey: c.key, csrDER: csr})
					},
				},
				{
					name: "EC signer cannot receive CertRep", wantFail: FailBadAlg,
					build: func(t *testing.T, h *harness, c client) []byte {
						ec := testutil.ECKey(t)
						csr, _ := testutil.CSR(t, "dev", ec, goodChallenge)
						return h.build(reqSpec{messageType: MessageTypePKCSReq, transactionID: "t1", nonce: []byte("n"), signerCert: testutil.SelfSigned(t, "ec", ec), signerKey: ec, csrDER: csr})
					},
				},
				{
					name: "renewal signed by self-signed cert", wantFail: FailBadRequest,
					build: func(t *testing.T, h *harness, c client) []byte {
						csr, _ := testutil.CSR(t, "dev", c.key, "")
						return h.build(reqSpec{messageType: MessageTypeRenewalReq, transactionID: "t1", nonce: []byte("n"), signerCert: c.cert, signerKey: c.key, csrDER: csr})
					},
				},
				{
					name: "renewal signed by foreign-CA cert", wantFail: FailBadRequest,
					build: func(t *testing.T, h *harness, c client) []byte {
						foreign := testutil.NewCA(t)
						fc := foreign.IssueClient(t, "dev", &c.key.PublicKey)
						csr, _ := testutil.CSR(t, "dev", c.key, "")
						return h.build(reqSpec{messageType: MessageTypeRenewalReq, transactionID: "t1", nonce: []byte("n"), signerCert: fc, signerKey: c.key, csrDER: csr})
					},
				},
				{
					name: "renewal signed by windows device cert", wantFail: FailBadRequest,
					build: func(t *testing.T, h *harness, c client) []byte {
						_, wcsr := testutil.CSR(t, "W", c.key, "")
						wc, err := h.ca.IssueFromCSR(context.Background(), wcsr, pki.IssueOptions{Template: core.CertTemplateWindowsDevice, CommonName: "W"})
						if err != nil {
							t.Fatal(err)
						}
						csr, _ := testutil.CSR(t, "dev", c.key, "")
						msg := h.build(reqSpec{messageType: MessageTypeRenewalReq, transactionID: "t1", nonce: []byte("n"), signerCert: wc, signerKey: c.key, csrDER: csr})
						return msg
					},
				},
				{
					name: "renewal signed by revoked cert", wantFail: FailBadRequest, wantCall: 1, // 1 = the initial enroll
					build: func(t *testing.T, h *harness, c client) []byte {
						old, oldKey := h.enroll("dev")
						h.store.revoke(core.SerialString(old.SerialNumber))
						csr, _ := testutil.CSR(t, "dev", oldKey, "")
						return h.build(reqSpec{messageType: MessageTypeRenewalReq, transactionID: "t1", nonce: []byte("n"), signerCert: old, signerKey: oldKey, csrDER: csr})
					},
				},
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					h := newHarness(t, codec)
					c := newClient(t, "dev")
					msg := tt.build(t, h, c)
					before := h.store.count()
					rec := h.do(postPKI(msg))
					if rec.Code != http.StatusOK {
						t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
					}
					rep := h.parseRep(rec.Body.Bytes(), c.cert, c.key)
					if rep.messageType != MessageTypeCertRep || rep.status != StatusFailure || rep.failInfo != tt.wantFail {
						t.Fatalf("messageType=%q status=%q failInfo=%q, want FAILURE/%s", rep.messageType, rep.status, rep.failInfo, tt.wantFail)
					}
					if rep.transactionID != "t1" {
						t.Errorf("transactionID %q", rep.transactionID)
					}
					if string(rep.recipientNonce) != "n" {
						t.Errorf("recipientNonce %q", rep.recipientNonce)
					}
					if len(rep.senderNonce) != 16 {
						t.Errorf("senderNonce %x", rep.senderNonce)
					}
					if h.store.count() != before {
						t.Error("certificate issued on failure")
					}
					if got := h.val.numCalls(); got != tt.wantCall {
						t.Errorf("validator calls = %d, want %d", got, tt.wantCall)
					}
				})
			}
		})
	}
}

func TestRenewalReq(t *testing.T) {
	for _, codec := range codecs() {
		t.Run(codec.name(), func(t *testing.T) {
			requireImplemented(t, codec)
			h := newHarness(t, codec)
			old, oldKey := h.enroll("UDID-R")
			calls := h.val.numCalls()

			// New key pair, request signed by the existing identity.
			newKey := testutil.RSAKey(t)
			csr, _ := testutil.CSR(t, "UDID-R", newKey, "")
			msg := h.build(reqSpec{messageType: MessageTypeRenewalReq, transactionID: "renew-1", nonce: []byte("renewal-nonce"),
				signerCert: old, signerKey: oldKey, csrDER: csr})
			rec := h.do(postPKI(msg))
			if rec.Code != http.StatusOK {
				t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
			}
			// The CertRep is encrypted to the signer (old cert).
			rep := h.parseRep(rec.Body.Bytes(), old, oldKey)
			if rep.status != StatusSuccess {
				t.Fatalf("status %s failInfo %s", rep.status, rep.failInfo)
			}
			if rep.transactionID != "renew-1" || string(rep.recipientNonce) != "renewal-nonce" {
				t.Errorf("tid %q nonce %q", rep.transactionID, rep.recipientNonce)
			}
			if rep.cert.SerialNumber.Cmp(old.SerialNumber) == 0 {
				t.Error("renewal reused serial")
			}
			if !rep.cert.PublicKey.(*rsa.PublicKey).Equal(&newKey.PublicKey) {
				t.Error("renewed cert has wrong key")
			}
			if err := h.ca.Verify(context.Background(), rep.cert); err != nil {
				t.Errorf("renewed cert fails Verify: %v", err)
			}
			row, _ := h.store.GetCertificateBySerial(context.Background(), core.SerialString(rep.cert.SerialNumber))
			if row == nil || row.EnrollmentTokenID != "" {
				t.Errorf("renewal row %+v, want empty token ID", row)
			}
			if h.val.numCalls() != calls {
				t.Error("validator called for RenewalReq")
			}
			if len(h.ren.calls) != 1 {
				t.Fatalf("RenewCertificate calls = %d", len(h.ren.calls))
			}
			rc := h.ren.calls[0]
			if rc.platform != core.PlatformMacOS || rc.oldFP != core.CertFingerprint(old.Raw) || !rc.cert.Equal(rep.cert) {
				t.Errorf("RenewCertificate(%s, %s, serial %v)", rc.platform, rc.oldFP, rc.cert.SerialNumber)
			}
			if rep.cert.Subject.CommonName != pki.DeviceIdentityCommonName || len(rep.cert.DNSNames) != 0 {
				t.Errorf("renewed subject %v SANs %v", rep.cert.Subject, rep.cert.DNSNames)
			}
		})
	}
}

// A renewal whose device binding fails revokes the new certificate.
func TestRenewalReqBindingFailure(t *testing.T) {
	for _, codec := range codecs() {
		t.Run(codec.name(), func(t *testing.T) {
			requireImplemented(t, codec)
			tests := []struct {
				name     string
				err      error
				noRenew  bool
				wantHTTP int
				wantRows int // certificates added by the renewal attempt
			}{
				{name: "not bound", err: fmt.Errorf("x: %w", core.ErrUnauthorized), wantHTTP: 200, wantRows: 1},
				{name: "store down", err: errors.New("db down"), wantHTTP: 500, wantRows: 1},
				{name: "core not implemented", err: core.ErrNotImplemented, wantHTTP: 500, wantRows: 1},
				{name: "renewals not configured", noRenew: true, wantHTTP: 200, wantRows: 0},
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					h := newHarness(t, codec)
					old, oldKey := h.enroll("UDID-R")
					h.ren.err = tt.err
					if tt.noRenew {
						h.srv.cfg.Renewals = nil
					}
					before := h.store.count()
					csr, _ := testutil.CSR(t, "UDID-R", testutil.RSAKey(t), "")
					msg := h.build(reqSpec{messageType: MessageTypeRenewalReq, transactionID: "renew-1", nonce: []byte("n"),
						signerCert: old, signerKey: oldKey, csrDER: csr})
					rec := h.do(postPKI(msg))
					if rec.Code != tt.wantHTTP {
						t.Fatalf("HTTP %d, want %d: %s", rec.Code, tt.wantHTTP, rec.Body)
					}
					if rec.Code == 200 {
						rep := h.parseRep(rec.Body.Bytes(), old, oldKey)
						if rep.status != StatusFailure || rep.failInfo != FailBadRequest {
							t.Fatalf("status %s failInfo %s", rep.status, rep.failInfo)
						}
					}
					if got := h.store.count() - before; got != tt.wantRows {
						t.Fatalf("rows added = %d, want %d", got, tt.wantRows)
					}
					h.store.mu.Lock()
					defer h.store.mu.Unlock()
					for serial, row := range h.store.rows {
						if serial != core.SerialString(old.SerialNumber) && row.RevokedAt == nil {
							t.Errorf("certificate %s of failed renewal not revoked", serial)
						}
					}
				})
			}
		})
	}
}

func TestPKIOperationHTTPErrors(t *testing.T) {
	for _, codec := range codecs() {
		t.Run(codec.name(), func(t *testing.T) {
			requireImplemented(t, codec)
			h := newHarness(t, codec)
			c := newClient(t, "dev")
			csr, _ := testutil.CSR(t, "dev", c.key, goodChallenge)
			noTID := h.build(reqSpec{messageType: MessageTypePKCSReq, transactionID: "-", nonce: []byte("n"), signerCert: c.cert, signerKey: c.key, csrDER: csr})
			emptyTID := h.build(reqSpec{messageType: MessageTypePKCSReq, transactionID: "", nonce: []byte("n"), signerCert: c.cert, signerKey: c.key, csrDER: csr})
			degen, err := codec.DegenerateCertificates([]*x509.Certificate{c.cert})
			must(t, err)

			tests := []struct {
				name string
				req  *http.Request
				want int
			}{
				{"garbage body", postPKI([]byte{0x30, 0x03, 0x01, 0x02, 0x03}), http.StatusBadRequest},
				{"non-DER non-base64 body", postPKI([]byte("hello world!")), http.StatusBadRequest},
				{"empty body", postPKI(nil), http.StatusBadRequest},
				{"missing transactionID", postPKI(noTID), http.StatusBadRequest},
				{"empty transactionID", postPKI(emptyTID), http.StatusBadRequest},
				{"degenerate (no signer)", postPKI(degen), http.StatusBadRequest},
				{"GET without message", httptest.NewRequest(http.MethodGet, "/scep?operation=PKIOperation", nil), http.StatusBadRequest},
				{"GET bad base64", httptest.NewRequest(http.MethodGet, "/scep?operation=PKIOperation&message=%21%21%21", nil), http.StatusBadRequest},
				{"POST too large", postPKI(bytes.Repeat([]byte{0x30}, MaxMessageSize+1)), http.StatusRequestEntityTooLarge},
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					rec := h.do(tt.req)
					if rec.Code != tt.want {
						t.Fatalf("HTTP %d, want %d (%s)", rec.Code, tt.want, rec.Body)
					}
				})
			}
		})
	}
}

func TestIssueInternalErrorIs500(t *testing.T) {
	for _, codec := range codecs() {
		t.Run(codec.name(), func(t *testing.T) {
			requireImplemented(t, codec)
			h := newHarness(t, codec)
			h.srv.cfg.CA = failingCA{CA: h.ca, err: errors.New("db down")}
			c := newClient(t, "dev")
			csr, _ := testutil.CSR(t, "dev", c.key, goodChallenge)
			msg := h.build(reqSpec{messageType: MessageTypePKCSReq, transactionID: "t", nonce: []byte("n"), signerCert: c.cert, signerKey: c.key, csrDER: csr})
			if rec := h.do(postPKI(msg)); rec.Code != http.StatusInternalServerError {
				t.Fatalf("HTTP %d, want 500", rec.Code)
			}
		})
	}
}

func TestNoSenderNonceOmitsRecipientNonce(t *testing.T) {
	h := newHarness(t, fakeCMS{})
	c := newClient(t, "dev")
	csr, _ := testutil.CSR(t, "dev", c.key, goodChallenge)
	msg := h.build(reqSpec{messageType: MessageTypePKCSReq, transactionID: "t", signerCert: c.cert, signerKey: c.key, csrDER: csr})
	rec := h.do(postPKI(msg))
	rep := h.parseRep(rec.Body.Bytes(), c.cert, c.key)
	if rep.status != StatusSuccess || rep.recipientNonce != nil {
		t.Errorf("status %s recipientNonce %x", rep.status, rep.recipientNonce)
	}
}

func TestStubCMSIs500(t *testing.T) {
	// With a codec that reports ErrNotImplemented the server must not claim
	// the client's message is malformed.
	h := newHarness(t, stubCodec{})
	if rec := h.do(postPKI([]byte{0x30, 0x00})); rec.Code != http.StatusInternalServerError {
		t.Fatalf("HTTP %d, want 500", rec.Code)
	}
}

type stubCodec struct{ fakeCMS }

func (stubCodec) Verify([]byte) (*cms.SignedData, error) { return nil, core.ErrNotImplemented }

// ---------------------------------------------------------------------------
// non-CMS endpoints

func TestGetCACapsAndCert(t *testing.T) {
	h := newHarness(t, nil)
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		rec := h.do(httptest.NewRequest(method, "/scep?operation=GetCACaps", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s GetCACaps: %d", method, rec.Code)
		}
		if !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
			t.Errorf("caps Content-Type %q", rec.Header().Get("Content-Type"))
		}
		caps := strings.Split(rec.Body.String(), "\n")
		want := map[string]bool{"AES": true, "POSTPKIOperation": true, "SHA-256": true, "SHA-1": true, "SCEPStandard": true, "Renewal": true}
		if len(caps) != len(want) {
			t.Errorf("caps = %q", caps)
		}
		for _, c := range caps {
			if !want[c] {
				t.Errorf("unexpected cap %q", c)
			}
		}
	}

	// GetCACert ignores the optional "message" (CA identifier) parameter.
	rec := h.do(httptest.NewRequest(http.MethodGet, "/scep?operation=GetCACert&message=anything", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GetCACert: %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != ContentTypeCACert {
		t.Errorf("Content-Type %q", ct)
	}
	cert, err := x509.ParseCertificate(rec.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !cert.Equal(h.ca.Certificate()) {
		t.Error("GetCACert returned a different certificate")
	}
}

func TestRoutingErrors(t *testing.T) {
	h := newHarness(t, nil)
	tests := []struct {
		method, target string
		want           int
	}{
		{http.MethodPut, "/scep?operation=GetCACaps", http.StatusMethodNotAllowed},
		{http.MethodDelete, "/scep?operation=GetCACert", http.StatusMethodNotAllowed},
		{http.MethodGet, "/scep", http.StatusBadRequest},
		{http.MethodGet, "/scep?operation=GetNextCACert", http.StatusBadRequest},
		{http.MethodGet, "/scep?operation=bogus", http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.method+" "+tt.target, func(t *testing.T) {
			rec := h.do(httptest.NewRequest(tt.method, tt.target, nil))
			if rec.Code != tt.want {
				t.Fatalf("HTTP %d, want %d", rec.Code, tt.want)
			}
			if tt.want == http.StatusMethodNotAllowed && rec.Header().Get("Allow") == "" {
				t.Error("missing Allow header")
			}
		})
	}
}

func TestNewValidation(t *testing.T) {
	tca := testutil.NewCA(t)
	ca := pki.New(tca.Cert, tca.Key, newCertStore(), pki.Config{})
	val := ValidatorFunc(func(context.Context, string, *x509.CertificateRequest) (string, error) { return "", nil })
	tests := []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"ok", Config{CA: ca, Validator: val}, true},
		{"no CA", Config{Validator: val}, false},
		{"no validator", Config{CA: ca}, false},
		{"CA without key", Config{CA: pki.New(tca.Cert, nil, nil, pki.Config{}), Validator: val}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := New(tt.cfg)
			if tt.ok {
				if err != nil || s == nil || s.log == nil || s.cms == nil {
					t.Fatalf("New: %v", err)
				}
				return
			}
			if !errors.Is(err, core.ErrInvalid) {
				t.Fatalf("err = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestValidatorFunc(t *testing.T) {
	var got string
	f := ValidatorFunc(func(_ context.Context, ch string, _ *x509.CertificateRequest) (string, error) {
		got = ch
		return "id", nil
	})
	id, err := f.ValidateChallenge(context.Background(), "x", nil)
	if err != nil || id != "id" || got != "x" {
		t.Errorf("id=%q err=%v got=%q", id, err, got)
	}
}

// ---------------------------------------------------------------------------
// helpers

func TestChallengePassword(t *testing.T) {
	key := testutil.SharedRSAKey(t)
	tests := []struct {
		name, challenge string
	}{
		{"printable", "abc-123 XYZ"},
		{"utf8", "pässwörd_!"},
		{"absent", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, csr := testutil.CSR(t, "dev", key, tt.challenge)
			got, err := challengePassword(csr)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.challenge {
				t.Errorf("got %q, want %q", got, tt.challenge)
			}
		})
	}
	// A CSR produced by crypto/x509 with extensions but no challenge.
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{DNSNames: []string{"a.example"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, _ := x509.ParseCertificateRequest(der)
	if got, err := challengePassword(csr); err != nil || got != "" {
		t.Errorf("x509 CSR: %q %v", got, err)
	}
}

func TestDecodeString(t *testing.T) {
	enc := func(tag int, b []byte) asn1.RawValue {
		full, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: tag, Bytes: b})
		return asn1.RawValue{FullBytes: full} // FullBytes only: exercises normalizeRaw
	}
	tests := []struct {
		name string
		rv   asn1.RawValue
		want string
		err  bool
	}{
		{"printable", enc(asn1.TagPrintableString, []byte("19")), "19", false},
		{"utf8", enc(asn1.TagUTF8String, []byte("é")), "é", false},
		{"ia5", enc(asn1.TagIA5String, []byte("x")), "x", false},
		{"bmp", enc(asn1.TagBMPString, []byte{0, 'h', 0, 'i'}), "hi", false},
		{"bmp odd", enc(asn1.TagBMPString, []byte{0}), "", true},
		{"integer", enc(asn1.TagInteger, []byte{1}), "", true},
		{"context", asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: []byte("x")}, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeString(tt.rv)
			if (err != nil) != tt.err || got != tt.want {
				t.Errorf("got %q err %v", got, err)
			}
		})
	}
	if _, err := decodeOctets(enc(asn1.TagPrintableString, []byte("x"))); err == nil {
		t.Error("decodeOctets accepted PrintableString")
	}
	if b, err := decodeOctets(enc(asn1.TagOctetString, []byte{1, 2})); err != nil || !bytes.Equal(b, []byte{1, 2}) {
		t.Errorf("decodeOctets: %x %v", b, err)
	}
}

func TestDecodeBase64(t *testing.T) {
	data := []byte{0xfb, 0xff, 0xfe, 0x01, 0x02}
	tests := []string{
		base64.StdEncoding.EncodeToString(data),
		base64.RawStdEncoding.EncodeToString(data),
		base64.URLEncoding.EncodeToString(data),
		base64.RawURLEncoding.EncodeToString(data),
		strings.ReplaceAll(base64.StdEncoding.EncodeToString(data), "+", " "),
		"\n" + base64.StdEncoding.EncodeToString(data)[:4] + "\r\n" + base64.StdEncoding.EncodeToString(data)[4:] + "\n",
	}
	for _, s := range tests {
		got, err := decodeBase64(s)
		if err != nil || !bytes.Equal(got, data) {
			t.Errorf("decodeBase64(%q) = %x, %v", s, got, err)
		}
	}
	if _, err := decodeBase64("!!!"); err == nil {
		t.Error("accepted garbage")
	}
}

func TestAttrEncoding(t *testing.T) {
	a, err := printableAttr(OIDPKIStatus, "0")
	if err != nil || a.Value.Tag != asn1.TagPrintableString || string(a.Value.Bytes) != "0" || len(a.Value.FullBytes) != 3 {
		t.Errorf("printable: %+v %v", a.Value, err)
	}
	o, err := octetAttr(OIDSenderNonce, []byte{9, 9})
	if err != nil || o.Value.Tag != asn1.TagOctetString || !bytes.Equal(o.Value.Bytes, []byte{9, 9}) {
		t.Errorf("octet: %+v %v", o.Value, err)
	}
	// Non-printable transaction IDs are echoed with their original encoding.
	utf8Full, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagUTF8String, Bytes: []byte("tx_é")})
	var in asn1.RawValue
	_, _ = asn1.Unmarshal(utf8Full, &in)
	r, err := rawAttr(OIDTransactionID, in)
	if err != nil || r.Value.Tag != asn1.TagUTF8String || !bytes.Equal(r.Value.FullBytes, utf8Full) {
		t.Errorf("rawAttr: %+v %v", r.Value, err)
	}
}
