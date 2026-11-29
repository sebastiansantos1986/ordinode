package e2e

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"html"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

const (
	soapContentType   = "application/soap+xml; charset=utf-8"
	syncMLContentType = "application/vnd.syncml.dm+xml"
)

// xmlTexts returns the character data of every element with the given
// local name (namespace-agnostic), in document order.
func xmlTexts(t *testing.T, doc []byte, local string) []string {
	t.Helper()
	dec := xml.NewDecoder(bytes.NewReader(doc))
	var out []string
	depth := 0
	var buf strings.Builder
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("parse XML: %v\n%s", err, doc)
		}
		switch v := tok.(type) {
		case xml.StartElement:
			if depth > 0 {
				depth++
			} else if v.Name.Local == local {
				depth = 1
				buf.Reset()
			}
		case xml.CharData:
			if depth > 0 {
				buf.Write(v)
			}
		case xml.EndElement:
			if depth > 0 {
				depth--
				if depth == 0 {
					out = append(out, strings.TrimSpace(buf.String()))
				}
			}
		}
	}
	return out
}

func xmlText(t *testing.T, doc []byte, local string) string {
	t.Helper()
	v := xmlTexts(t, doc, local)
	if len(v) == 0 {
		return ""
	}
	return v[0]
}

// winDevice is a simulated Windows 11 PC.
type winDevice struct {
	e        *env
	t        *testing.T
	DeviceID string
	HWDevID  string
	Key      *rsa.PrivateKey
	Cert     *x509.Certificate
	WAP      []byte
	MgmtURL  string
	session  int
	msgID    int
	values   map[string]string // LocURI -> value answered to Get
}

func newWin(e *env) *winDevice {
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	hw := make([]byte, 32)
	_, _ = rand.Read(hw)
	w := &winDevice{e: e, t: e.t, DeviceID: strings.ToUpper(hex.EncodeToString(id)), HWDevID: strings.ToUpper(hex.EncodeToString(hw)), Key: testKey2048(e.t)}
	w.values = map[string]string{
		"./DevInfo/DevId":                              w.DeviceID,
		"./DevInfo/Man":                                "Microsoft Corporation",
		"./DevInfo/Mod":                                "Surface Laptop 5",
		"./DevInfo/DmV":                                "1.3",
		"./DevInfo/Lang":                               "en-US",
		"./DevDetail/SwV":                              "10.0.22631.3880",
		"./DevDetail/HwV":                              "1.0",
		"./DevDetail/FwV":                              "3.1.0",
		"./DevDetail/OEM":                              "Microsoft Corporation",
		"./DevDetail/Ext/Microsoft/OSPlatform":         "Windows 11 Pro",
		"./DevDetail/Ext/Microsoft/DNSComputerName":    "DESKTOP-E2E01",
		"./DevDetail/Ext/Microsoft/DeviceName":         "DESKTOP-E2E01",
		"./DevDetail/Ext/Microsoft/SMBIOSSerialNumber": "0F12345678",
		"./DevDetail/Ext/Microsoft/TotalStorage":       "476940",
		"./DevDetail/Ext/Microsoft/TotalRAM":           "16384",
		"./DevDetail/Ext/WLANMACAddress":               "AC:67:5D:01:02:03",
	}
	return w
}

func testKey2048(t *testing.T) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	return k
}

func (w *winDevice) soap(url string, body string) (int, []byte) {
	w.t.Helper()
	st, _, b := w.e.do(w.e.client, "POST", url, soapContentType, []byte(body), http.Header{"User-Agent": {"ENROLLClient"}})
	return st, b
}

// discover performs the GET and POST discovery steps and returns the
// policy and enrollment service URLs.
func (w *winDevice) discover() (policyURL, enrollURL string) {
	t := w.t
	t.Helper()
	discURL := w.e.baseURL + core.PathWindowsDiscovery
	st, _, _ := w.e.do(w.e.client, "GET", discURL, "", nil, http.Header{"User-Agent": {"ENROLLClient"}})
	if st != 200 {
		t.Fatalf("discovery GET: %d", st)
	}
	msgID := "urn:uuid:" + core.NewID()
	req := `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Header>
    <a:Action s:mustUnderstand="1">http://schemas.microsoft.com/windows/management/2012/01/enrollment/IDiscoveryService/Discover</a:Action>
    <a:MessageID>` + msgID + `</a:MessageID>
    <a:ReplyTo><a:Address>http://www.w3.org/2005/08/addressing/anonymous</a:Address></a:ReplyTo>
    <a:To s:mustUnderstand="1">` + discURL + `</a:To>
  </s:Header>
  <s:Body>
    <Discover xmlns="http://schemas.microsoft.com/windows/management/2012/01/enrollment">
      <request xmlns:i="http://www.w3.org/2001/XMLSchema-instance">
        <EmailAddress>enroll@127.0.0.1</EmailAddress>
        <RequestVersion>5.0</RequestVersion>
        <DeviceType>CIMClient_Windows</DeviceType>
        <ApplicationVersion>10.0.22631.3880</ApplicationVersion>
        <OSEdition>48</OSEdition>
        <AuthPolicies>
          <AuthPolicy>OnPremise</AuthPolicy>
          <AuthPolicy>Federated</AuthPolicy>
        </AuthPolicies>
      </request>
    </Discover>
  </s:Body>
</s:Envelope>`
	st, resp := w.soap(discURL, req)
	if st != 200 {
		t.Fatalf("discover: %d %s", st, resp)
	}
	if got := xmlText(t, resp, "RelatesTo"); got != msgID {
		t.Errorf("RelatesTo %q, want %q", got, msgID)
	}
	if got := xmlText(t, resp, "Action"); !strings.HasSuffix(got, "IDiscoveryService/DiscoverResponse") {
		t.Errorf("response Action %q", got)
	}
	if ap := xmlText(t, resp, "AuthPolicy"); ap != "OnPremise" {
		t.Errorf("AuthPolicy %q", ap)
	}
	if v := xmlText(t, resp, "EnrollmentVersion"); v != "4.0" {
		t.Errorf("EnrollmentVersion %q", v)
	}
	return xmlText(t, resp, "EnrollmentPolicyServiceUrl"), xmlText(t, resp, "EnrollmentServiceUrl")
}

func wsseHeader(action, to, user, password string) string {
	return `<s:Header>
    <a:Action s:mustUnderstand="1">` + action + `</a:Action>
    <a:MessageID>urn:uuid:` + core.NewID() + `</a:MessageID>
    <a:ReplyTo><a:Address>http://www.w3.org/2005/08/addressing/anonymous</a:Address></a:ReplyTo>
    <a:To s:mustUnderstand="1">` + to + `</a:To>
    <wsse:Security s:mustUnderstand="1">
      <wsse:UsernameToken u:Id="uuid-` + core.NewID() + `-1">
        <wsse:Username>` + html.EscapeString(user) + `</wsse:Username>
        <wsse:Password wsse:Type="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText">` + html.EscapeString(password) + `</wsse:Password>
      </wsse:UsernameToken>
    </wsse:Security>
  </s:Header>`
}

const soapNS = `xmlns:a="http://www.w3.org/2005/08/addressing" xmlns:s="http://www.w3.org/2003/05/soap-envelope" ` +
	`xmlns:u="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" ` +
	`xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" ` +
	`xmlns:wst="http://docs.oasis-open.org/ws-sx/ws-trust/200512" xmlns:ac="http://schemas.xmlsoap.org/ws/2006/12/authorization"`

func (w *winDevice) getPolicies(policyURL, password string) (int, []byte) {
	w.t.Helper()
	req := `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope ` + soapNS + `>
  ` + wsseHeader("http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPolicies", policyURL, "enroll@127.0.0.1", password) + `
  <s:Body xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema">
    <GetPolicies xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy">
      <client><lastUpdate xsi:nil="true"/><preferredLanguage xsi:nil="true"/></client>
      <requestFilter xsi:nil="true"/>
    </GetPolicies>
  </s:Body>
</s:Envelope>`
	return w.soap(policyURL, req)
}

// requestSecurityToken sends the WSTEP request with a fresh PKCS#10 CSR.
func (w *winDevice) requestSecurityToken(enrollURL, password string) (int, []byte) {
	w.t.Helper()
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: w.DeviceID}, SignatureAlgorithm: x509.SHA256WithRSA,
	}, w.Key)
	must(w.t, err)
	ctx := func(name, value string) string {
		return `<ac:ContextItem Name="` + name + `"><ac:Value>` + value + `</ac:Value></ac:ContextItem>`
	}
	req := `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope ` + soapNS + `>
  ` + wsseHeader("http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RST/wstep", enrollURL, "enroll@127.0.0.1", password) + `
  <s:Body>
    <wst:RequestSecurityToken>
      <wst:TokenType>http://schemas.microsoft.com/5.0.0.0/ConfigurationManager/Enrollment/DeviceEnrollmentToken</wst:TokenType>
      <wst:RequestType>http://docs.oasis-open.org/ws-sx/ws-trust/200512/Issue</wst:RequestType>
      <wsse:BinarySecurityToken ValueType="http://schemas.microsoft.com/windows/pki/2009/01/enrollment#PKCS10" EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd#base64binary">` +
		base64.StdEncoding.EncodeToString(csr) + `</wsse:BinarySecurityToken>
      <ac:AdditionalContext xmlns="http://schemas.xmlsoap.org/ws/2006/12/authorization">
        ` + ctx("UXInitiated", "true") + ctx("HWDevID", w.HWDevID) + ctx("Locale", "en-US") +
		ctx("TargetedUserLoggedIn", "true") + ctx("OSEdition", "48") + ctx("DeviceName", "DESKTOP-E2E01") +
		ctx("MAC", "AC-67-5D-01-02-03") + ctx("DeviceID", w.DeviceID) + ctx("EnrollmentType", "Device") +
		ctx("DeviceType", "CIMClient_Windows") + ctx("OSVersion", "10.0.22631.3880") +
		ctx("ApplicationVersion", "10.0.22631.3880") + ctx("NotInOobe", "false") + ctx("RequestVersion", "4.0") + `
      </ac:AdditionalContext>
    </wst:RequestSecurityToken>
  </s:Body>
</s:Envelope>`
	return w.soap(enrollURL, req)
}

// wapCharacteristic is a node of the WAP provisioning document.
type wapCharacteristic struct {
	Type  string              `xml:"type,attr"`
	Parms []wapParm           `xml:"parm"`
	Chars []wapCharacteristic `xml:"characteristic"`
}

type wapParm struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

func (c wapCharacteristic) child(typ string) *wapCharacteristic {
	for i := range c.Chars {
		if c.Chars[i].Type == typ {
			return &c.Chars[i]
		}
	}
	return nil
}

func (c wapCharacteristic) parm(name string) string {
	for _, p := range c.Parms {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

func thumbprint(c *x509.Certificate) string {
	s := sha1.Sum(c.Raw)
	return strings.ToUpper(hex.EncodeToString(s[:]))
}

// enroll runs discovery, policy and WSTEP with the given token secret and
// verifies the provisioning document.
func (w *winDevice) enroll(secret string) {
	t := w.t
	t.Helper()
	policyURL, enrollURL := w.discover()
	if policyURL != w.e.baseURL+core.PathWindowsPolicy || enrollURL != w.e.baseURL+core.PathWindowsEnrollment {
		t.Fatalf("discovery URLs %q %q", policyURL, enrollURL)
	}
	st, resp := w.getPolicies(policyURL, secret)
	if st != 200 {
		t.Fatalf("GetPolicies: %d %s", st, resp)
	}
	if v := xmlText(t, resp, "minimalKeyLength"); v != "2048" {
		t.Errorf("minimalKeyLength %q", v)
	}
	st, resp = w.requestSecurityToken(enrollURL, secret)
	if st != 200 {
		t.Fatalf("RequestSecurityToken: %d %s", st, resp)
	}
	tokB64 := xmlText(t, resp, "BinarySecurityToken")
	wap, err := base64.StdEncoding.DecodeString(tokB64)
	if err != nil {
		t.Fatalf("provisioning doc base64: %v", err)
	}
	w.WAP = wap
	var doc wapCharacteristic
	if err := xml.Unmarshal(wap, &doc); err != nil {
		t.Fatalf("provisioning doc: %v\n%s", err, wap)
	}
	var cs, app *wapCharacteristic
	for i := range doc.Chars {
		switch doc.Chars[i].Type {
		case "CertificateStore":
			cs = &doc.Chars[i]
		case "APPLICATION":
			app = &doc.Chars[i]
		}
	}
	if cs == nil || app == nil {
		t.Fatalf("provisioning doc lacks CertificateStore/APPLICATION:\n%s", wap)
	}
	root := cs.child("Root")
	if root == nil || root.child("System") == nil {
		t.Fatalf("no Root/System store")
	}
	rootNode := root.child("System").child(thumbprint(w.e.caCert))
	if rootNode == nil {
		t.Fatalf("Root store lacks the CA thumbprint")
	}
	rootDER, _ := base64.StdEncoding.DecodeString(rootNode.parm("EncodedCertificate"))
	if !bytes.Equal(rootDER, w.e.caCert.Raw) {
		t.Fatal("Root EncodedCertificate is not the CA")
	}
	my := cs.child("My")
	if my == nil {
		t.Fatal("no My store")
	}
	var store *wapCharacteristic
	if store = my.child("System"); store == nil {
		store = my.child("User")
	}
	if store == nil || len(store.Chars) == 0 {
		t.Fatal("no device certificate in My store")
	}
	certDER, err := base64.StdEncoding.DecodeString(store.Chars[0].parm("EncodedCertificate"))
	must(t, err)
	cert, err := x509.ParseCertificate(certDER)
	must(t, err)
	if store.Chars[0].Type != thumbprint(cert) {
		t.Errorf("My store node %q is not the cert thumbprint", store.Chars[0].Type)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: w.e.pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("device cert does not chain to the CA: %v", err)
	}
	if pub, ok := cert.PublicKey.(*rsa.PublicKey); !ok || !pub.Equal(&w.Key.PublicKey) {
		t.Fatal("device cert does not carry our key")
	}
	if cert.Subject.CommonName != w.DeviceID {
		t.Errorf("device cert CN %q, want DeviceID", cert.Subject.CommonName)
	}
	w.Cert = cert
	if app.parm("APPID") != "w7" {
		t.Errorf("APPID %q", app.parm("APPID"))
	}
	w.MgmtURL = app.parm("ADDR")
	if w.MgmtURL != w.e.baseURL+core.PathWindowsManagement {
		t.Fatalf("ADDR %q", w.MgmtURL)
	}
}

func (w *winDevice) tlsCert() *tls.Certificate {
	return &tls.Certificate{Certificate: [][]byte{w.Cert.Raw}, PrivateKey: w.Key, Leaf: w.Cert}
}

// --- SyncML

type smlMeta struct {
	Format string `xml:"Format"`
	Type   string `xml:"Type"`
}

type smlItem struct {
	Target string   `xml:"Target>LocURI"`
	Source string   `xml:"Source>LocURI"`
	Meta   *smlMeta `xml:"Meta"`
	Data   string   `xml:"Data"`
}

type smlCmd struct {
	XMLName xml.Name
	CmdID   string    `xml:"CmdID"`
	MsgRef  string    `xml:"MsgRef"`
	CmdRef  string    `xml:"CmdRef"`
	Cmd     string    `xml:"Cmd"`
	Data    string    `xml:"Data"`
	Items   []smlItem `xml:"Item"`
	// Atomic / Sequence children.
	Children []smlCmd `xml:",any"`
}

type smlMessage struct {
	XMLName xml.Name `xml:"SyncML"`
	Hdr     struct {
		VerDTD    string `xml:"VerDTD"`
		VerProto  string `xml:"VerProto"`
		SessionID string `xml:"SessionID"`
		MsgID     string `xml:"MsgID"`
		Target    string `xml:"Target>LocURI"`
		Source    string `xml:"Source>LocURI"`
	} `xml:"SyncHdr"`
	Body struct {
		Cmds []smlCmd `xml:",any"`
	} `xml:"SyncBody"`
}

func (m *smlMessage) final() bool {
	for _, c := range m.Body.Cmds {
		if c.XMLName.Local == "Final" {
			return true
		}
	}
	return false
}

// commands returns the non-Status, non-Final elements (flattening Atomic
// and Sequence).
func (m *smlMessage) commands() []smlCmd {
	var out []smlCmd
	var walk func([]smlCmd)
	walk = func(cs []smlCmd) {
		for _, c := range cs {
			switch c.XMLName.Local {
			case "Status", "Final", "CmdID", "Results":
			case "Atomic", "Sequence":
				walk(c.Children)
			default:
				out = append(out, c)
			}
		}
	}
	walk(m.Body.Cmds)
	return out
}

func (m *smlMessage) statuses() []smlCmd {
	var out []smlCmd
	for _, c := range m.Body.Cmds {
		if c.XMLName.Local == "Status" {
			out = append(out, c)
		}
	}
	return out
}

// startSession begins a new OMA-DM session (SessionID incremented).
func (w *winDevice) startSession() {
	w.session++
	w.msgID = 0
}

func (w *winDevice) hdr() string {
	w.msgID++
	return `<SyncHdr><VerDTD>1.2</VerDTD><VerProto>DM/1.2</VerProto><SessionID>` + strconv.Itoa(w.session) +
		`</SessionID><MsgID>` + strconv.Itoa(w.msgID) + `</MsgID><Target><LocURI>` + w.MgmtURL +
		`</LocURI></Target><Source><LocURI>` + w.DeviceID + `</LocURI></Source>` +
		`<Meta><MaxMsgSize xmlns="syncml:metinf">524288</MaxMsgSize></Meta></SyncHdr>`
}

// post sends a SyncML body with the given client (nil = device cert).
func (w *winDevice) post(c *http.Client, body string) (int, *smlMessage, []byte) {
	w.t.Helper()
	if c == nil {
		c = w.e.newClient(w.tlsCert())
	}
	doc := `<?xml version="1.0" encoding="utf-8"?><SyncML xmlns="SYNCML:SYNCML1.2">` + w.hdr() + `<SyncBody>` + body + `</SyncBody></SyncML>`
	st, hdr, b := w.e.do(c, "POST", w.MgmtURL+"?mode=Maintenance&Platform=WoA", syncMLContentType, []byte(doc), http.Header{"User-Agent": {"MSFT OMA DM Client/1.2.0.1"}})
	if st != 200 {
		return st, nil, b
	}
	if ct := hdr.Get("Content-Type"); !strings.HasPrefix(ct, syncMLContentType) {
		w.t.Errorf("OMA-DM response Content-Type %q", ct)
	}
	var m smlMessage
	if err := xml.Unmarshal(b, &m); err != nil {
		w.t.Fatalf("server SyncML: %v\n%s", err, b)
	}
	if m.Hdr.SessionID != strconv.Itoa(w.session) || !strings.EqualFold(m.Hdr.Target, w.DeviceID) {
		w.t.Errorf("response SyncHdr session %q target %q", m.Hdr.SessionID, m.Hdr.Target)
	}
	return st, &m, b
}

// firstMessage is Alert 1201 + Alert 1224 + Replace DevInfo + Final.
func (w *winDevice) firstMessage() string {
	var b strings.Builder
	b.WriteString(`<Alert><CmdID>1</CmdID><Data>1201</Data></Alert>`)
	b.WriteString(`<Alert><CmdID>2</CmdID><Data>1224</Data><Item><Meta><Type xmlns="syncml:metinf">com.microsoft/MDM/LoginStatus</Type></Meta><Data>user</Data></Item></Alert>`)
	b.WriteString(`<Replace><CmdID>3</CmdID>`)
	for _, k := range []string{"./DevInfo/DevId", "./DevInfo/Man", "./DevInfo/Mod", "./DevInfo/DmV", "./DevInfo/Lang"} {
		b.WriteString(`<Item><Source><LocURI>` + k + `</LocURI></Source><Data>` + w.values[k] + `</Data></Item>`)
	}
	b.WriteString(`</Replace><Final/>`)
	return b.String()
}

// opsSeen is one server command received during a session.
type opSeen struct {
	Verb   string
	LocURI string
	Format string
	Data   string
}

// answer builds the client reply to the server's message: Status for the
// SyncHdr and every command (Get -> 200 + Results with our value or 404,
// others -> statusFor), then Final.
func (w *winDevice) answer(m *smlMessage, statusFor func(op opSeen) int, seen *[]opSeen) string {
	var b strings.Builder
	cmdID := 1
	next := func() string { s := strconv.Itoa(cmdID); cmdID++; return s }
	b.WriteString(`<Status><CmdID>` + next() + `</CmdID><MsgRef>` + m.Hdr.MsgID + `</MsgRef><CmdRef>0</CmdRef><Cmd>SyncHdr</Cmd><Data>200</Data></Status>`)
	for _, c := range m.commands() {
		verb := c.XMLName.Local
		for _, it := range c.Items {
			op := opSeen{Verb: verb, LocURI: it.Target, Data: it.Data}
			if it.Meta != nil {
				op.Format = it.Meta.Format
			}
			*seen = append(*seen, op)
		}
		if verb == "Get" {
			// One Status for the Get, one Results per found item.
			code := 200
			var res strings.Builder
			for _, it := range c.Items {
				v, ok := w.values[it.Target]
				if !ok {
					code = 404
					continue
				}
				res.WriteString(`<Item><Source><LocURI>` + it.Target + `</LocURI></Source><Meta><Format xmlns="syncml:metinf">chr</Format><Type xmlns="syncml:metinf">text/plain</Type></Meta><Data>` + html.EscapeString(v) + `</Data></Item>`)
			}
			b.WriteString(`<Status><CmdID>` + next() + `</CmdID><MsgRef>` + m.Hdr.MsgID + `</MsgRef><CmdRef>` + c.CmdID + `</CmdRef><Cmd>Get</Cmd><Data>` + strconv.Itoa(code) + `</Data></Status>`)
			if res.Len() > 0 {
				b.WriteString(`<Results><CmdID>` + next() + `</CmdID><MsgRef>` + m.Hdr.MsgID + `</MsgRef><CmdRef>` + c.CmdID + `</CmdRef>` + res.String() + `</Results>`)
			}
			continue
		}
		code := 200
		if statusFor != nil && len(c.Items) > 0 {
			code = statusFor(opSeen{Verb: verb, LocURI: c.Items[0].Target})
		}
		b.WriteString(`<Status><CmdID>` + next() + `</CmdID><MsgRef>` + m.Hdr.MsgID + `</MsgRef><CmdRef>` + c.CmdID + `</CmdRef><Cmd>` + verb + `</Cmd><Data>` + strconv.Itoa(code) + `</Data></Status>`)
	}
	b.WriteString(`<Final/>`)
	return b.String()
}

// runSession performs a complete OMA-DM session and returns every
// operation the server sent.
func (w *winDevice) runSession(statusFor func(op opSeen) int) []opSeen {
	t := w.t
	t.Helper()
	w.startSession()
	st, m, raw := w.post(nil, w.firstMessage())
	if st != 200 {
		t.Fatalf("OMA-DM first message: %d %s", st, raw)
	}
	// The server acknowledges our SyncHdr, both Alerts and the Replace.
	acked := map[string]string{}
	for _, s := range m.statuses() {
		acked[s.Cmd+"/"+s.CmdRef] = s.Data
	}
	for _, k := range []string{"SyncHdr/0", "Alert/1", "Alert/2", "Replace/3"} {
		if acked[k] != "200" {
			t.Errorf("server Status for %s = %q (all: %v)", k, acked[k], acked)
		}
	}
	var seen []opSeen
	for i := 0; ; i++ {
		if i > 20 {
			t.Fatal("OMA-DM session does not end")
		}
		if !m.final() {
			t.Fatalf("server message without Final:\n%s", raw)
		}
		if len(m.commands()) == 0 {
			return seen
		}
		st, m, raw = w.post(nil, w.answer(m, statusFor, &seen))
		if st != 200 {
			t.Fatalf("OMA-DM message %d: %d %s", w.msgID, st, raw)
		}
	}
}
