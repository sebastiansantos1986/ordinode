package enroll

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// XML namespaces and URIs used by MS-MDE2 / MS-XCEP / MS-WSTEP.
const (
	nsSOAP12      = "http://www.w3.org/2003/05/soap-envelope"
	nsAddressing  = "http://www.w3.org/2005/08/addressing"
	nsWSSecExt    = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
	nsWSSecUtil   = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd"
	nsWSTrust     = "http://docs.oasis-open.org/ws-sx/ws-trust/200512"
	nsDiagnostics = "http://schemas.microsoft.com/2004/09/ServiceModel/Diagnostics"
	nsDiscovery   = "http://schemas.microsoft.com/windows/management/2012/01/enrollment"
	nsPolicy      = "http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy"
	nsEnrollment  = "http://schemas.microsoft.com/windows/pki/2009/01/enrollment"
	nsXSI         = "http://www.w3.org/2001/XMLSchema-instance"
	nsXSD         = "http://www.w3.org/2001/XMLSchema"

	actionDiscoverResponse    = "http://schemas.microsoft.com/windows/management/2012/01/enrollment/IDiscoveryService/DiscoverResponse"
	actionGetPoliciesResponse = "http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy/IPolicy/GetPoliciesResponse"
	actionRSTRC               = "http://schemas.microsoft.com/windows/pki/2009/01/enrollment/RSTRC/wstep"
	actionFault               = "http://www.w3.org/2005/08/addressing/soap/fault"

	tokenTypeDeviceEnrollment = "http://schemas.microsoft.com/5.0.0.0/ConfigurationManager/Enrollment/DeviceEnrollmentToken"
	valueTypeProvisionDoc     = "http://schemas.microsoft.com/5.0.0.0/ConfigurationManager/Enrollment/DeviceEnrollmentProvisionDoc"
	encodingTypeBase64        = nsWSSecExt + "#base64binary"
	valueTypePKCS10Suffix     = "#PKCS10"

	contentTypeSOAP = "application/soap+xml; charset=utf-8"

	maxRequestBytes = 1 << 20
)

// ---------------------------------------------------------------------------
// Request parsing. Tags carry local names only so that any namespace prefix
// (or default namespace) matches; unknown elements are ignored.

type envelope struct {
	XMLName xml.Name   `xml:"Envelope"`
	Header  soapHeader `xml:"Header"`
	Body    soapBody   `xml:"Body"`
}

type soapHeader struct {
	Action     string      `xml:"Action"`
	MessageID  string      `xml:"MessageID"`
	To         string      `xml:"To"`
	ActivityID *activityID `xml:"ActivityId"`
	Security   *wsSecurity `xml:"Security"`
}

type activityID struct {
	CorrelationID string `xml:"CorrelationId,attr"`
	Value         string `xml:",chardata"`
}

type wsSecurity struct {
	UsernameToken *usernameToken `xml:"UsernameToken"`
}

type usernameToken struct {
	Username string `xml:"Username"`
	Password string `xml:"Password"`
}

type soapBody struct {
	Discover    *discoverMsg          `xml:"Discover"`
	GetPolicies *getPoliciesMsg       `xml:"GetPolicies"`
	RST         *requestSecurityToken `xml:"RequestSecurityToken"`
}

type discoverMsg struct {
	Request discoverRequest `xml:"request"`
}

type discoverRequest struct {
	EmailAddress       string   `xml:"EmailAddress"`
	RequestVersion     string   `xml:"RequestVersion"`
	DeviceType         string   `xml:"DeviceType"`
	ApplicationVersion string   `xml:"ApplicationVersion"`
	OSEdition          string   `xml:"OSEdition"`
	AuthPolicies       []string `xml:"AuthPolicies>AuthPolicy"`
}

type getPoliciesMsg struct {
	Client struct {
		LastUpdate        string `xml:"lastUpdate"`
		PreferredLanguage string `xml:"preferredLanguage"`
	} `xml:"client"`
}

type requestSecurityToken struct {
	TokenType           string               `xml:"TokenType"`
	RequestType         string               `xml:"RequestType"`
	BinarySecurityToken *binarySecurityToken `xml:"BinarySecurityToken"`
	ContextItems        []contextItem        `xml:"AdditionalContext>ContextItem"`
}

type binarySecurityToken struct {
	ValueType    string `xml:"ValueType,attr"`
	EncodingType string `xml:"EncodingType,attr"`
	Value        string `xml:",chardata"`
}

type contextItem struct {
	Name  string `xml:"Name,attr"`
	Value string `xml:"Value"`
}

// errMessageFormat marks request-parsing problems.
var errMessageFormat = errors.New("enroll: malformed SOAP request")

// readEnvelope reads and parses a SOAP envelope from r (bounded size).
func readEnvelope(r *http.Request) (*envelope, error) {
	data, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read body: %v", errMessageFormat, err)
	}
	if len(data) > maxRequestBytes {
		return nil, fmt.Errorf("%w: body too large", errMessageFormat)
	}
	return parseEnvelope(data)
}

func parseEnvelope(data []byte) (*envelope, error) {
	var env envelope
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = true
	if err := dec.Decode(&env); err != nil {
		return nil, fmt.Errorf("%w: %v", errMessageFormat, err)
	}
	if env.XMLName.Space != "" && env.XMLName.Space != nsSOAP12 {
		return nil, fmt.Errorf("%w: not a SOAP 1.2 envelope (%s)", errMessageFormat, env.XMLName.Space)
	}
	return &env, nil
}

// ---------------------------------------------------------------------------
// Response writing.

// esc returns s escaped for XML text and attribute values.
func esc(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// replyContext carries the WS-Addressing correlation of one request.
type replyContext struct {
	RelatesTo     string
	ActivityID    string
	CorrelationID string
}

func newReplyContext(env *envelope) replyContext {
	rc := replyContext{}
	if env != nil {
		rc.RelatesTo = strings.TrimSpace(env.Header.MessageID)
		if a := env.Header.ActivityID; a != nil {
			rc.ActivityID = strings.TrimSpace(a.Value)
			rc.CorrelationID = strings.TrimSpace(a.CorrelationID)
		}
	}
	if rc.ActivityID == "" {
		rc.ActivityID = core.NewID()
	}
	if rc.CorrelationID == "" {
		rc.CorrelationID = rc.ActivityID
	}
	return rc
}

// writeEnvelope writes a SOAP 1.2 envelope. extraHeader and body are raw,
// already-escaped XML fragments.
func writeEnvelope(w http.ResponseWriter, status int, action string, rc replyContext, extraHeader, body string) {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="utf-8"?>`)
	b.WriteString(`<s:Envelope xmlns:s="` + nsSOAP12 + `" xmlns:a="` + nsAddressing + `" xmlns:u="` + nsWSSecUtil + `">`)
	b.WriteString(`<s:Header>`)
	b.WriteString(`<a:Action s:mustUnderstand="1">` + esc(action) + `</a:Action>`)
	b.WriteString(`<ActivityId CorrelationId="` + esc(rc.CorrelationID) + `" xmlns="` + nsDiagnostics + `">` + esc(rc.ActivityID) + `</ActivityId>`)
	if rc.RelatesTo != "" {
		b.WriteString(`<a:RelatesTo>` + esc(rc.RelatesTo) + `</a:RelatesTo>`)
	}
	b.WriteString(extraHeader)
	b.WriteString(`</s:Header>`)
	b.WriteString(body)
	b.WriteString(`</s:Envelope>`)

	w.Header().Set("Content-Type", contentTypeSOAP)
	w.WriteHeader(status)
	_, _ = io.WriteString(w, b.String())
}

// securityTimestampHeader returns a wsse:Security header with a
// u:Timestamp (as in the MS-MDE2 RSTR example).
func securityTimestampHeader(now time.Time) string {
	created := now.UTC().Format("2006-01-02T15:04:05.000Z")
	expires := now.UTC().Add(5 * time.Minute).Format("2006-01-02T15:04:05.000Z")
	return `<o:Security s:mustUnderstand="1" xmlns:o="` + nsWSSecExt + `">` +
		`<u:Timestamp u:Id="_0"><u:Created>` + created + `</u:Created><u:Expires>` + expires + `</u:Expires></u:Timestamp>` +
		`</o:Security>`
}

// ---------------------------------------------------------------------------
// Faults ([MS-MDE2] 2.2.9 style).

// faultType is both the s:Subcode value (prefixed "s:") and the
// DeviceEnrollmentServiceError/ErrorType.
type faultType string

const (
	faultAuthentication   faultType = "Authentication"
	faultInvalidSecurity  faultType = "InvalidSecurity"
	faultMessageFormat    faultType = "MessageFormat"
	faultEnrollmentServer faultType = "EnrollmentServer"
)

// soapFault is an error that is rendered as a SOAP fault.
type soapFault struct {
	Type    faultType
	Message string // sent to the client; never contains secrets
	Err     error  // logged only
}

func (f *soapFault) Error() string {
	if f.Err != nil {
		return fmt.Sprintf("%s: %s: %v", f.Type, f.Message, f.Err)
	}
	return fmt.Sprintf("%s: %s", f.Type, f.Message)
}

func (f *soapFault) Unwrap() error { return f.Err }

func newFault(t faultType, msg string, err error) *soapFault {
	return &soapFault{Type: t, Message: msg, Err: err}
}

// code returns s:Sender for client-caused faults and s:Receiver otherwise.
func (f *soapFault) code() string {
	if f.Type == faultEnrollmentServer {
		return "s:Receiver"
	}
	return "s:Sender"
}

func writeFault(w http.ResponseWriter, rc replyContext, f *soapFault) {
	body := `<s:Body><s:Fault>` +
		`<s:Code><s:Value>` + f.code() + `</s:Value><s:Subcode><s:Value>s:` + string(f.Type) + `</s:Value></s:Subcode></s:Code>` +
		`<s:Reason><s:Text xml:lang="en-US">` + esc(f.Message) + `</s:Text></s:Reason>` +
		`<s:Detail><DeviceEnrollmentServiceError xmlns="` + nsEnrollment + `">` +
		`<ErrorType>` + string(f.Type) + `</ErrorType>` +
		`<Message>` + esc(f.Message) + `</Message>` +
		`<TraceId>` + esc(rc.ActivityID) + `</TraceId>` +
		`</DeviceEnrollmentServiceError></s:Detail>` +
		`</s:Fault></s:Body>`
	writeEnvelope(w, http.StatusInternalServerError, actionFault, rc, "", body)
}
