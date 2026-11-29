package omadm

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
)

// SyncML representation (OMA-TS-SyncML_RepPro 1.2 as profiled by [MS-MDM]).
//
// Decoding ignores XML namespaces (Windows sends xmlns="SYNCML:SYNCML1.2" on
// <SyncML> and xmlns="syncml:metinf" on Meta children, but tolerant parsing
// costs nothing). Encoding emits the canonical namespaces.

// Protocol constants.
const (
	ContentType     = "application/vnd.syncml.dm+xml"
	SyncMLNamespace = "SYNCML:SYNCML1.2"
	MetInfNamespace = "syncml:metinf"
	VerDTD          = "1.2"
	VerProto        = "DM/1.2"
)

// SyncML element names of body commands.
const (
	ElemAlert    = "Alert"
	ElemGet      = "Get"
	ElemAdd      = "Add"
	ElemReplace  = "Replace"
	ElemDelete   = "Delete"
	ElemExec     = "Exec"
	ElemCopy     = "Copy"
	ElemAtomic   = "Atomic"
	ElemSequence = "Sequence"
	ElemStatus   = "Status"
	ElemResults  = "Results"
	ElemFinal    = "Final"
)

// Alert codes (OMA-TS-DM_Protocol §8.7 / [MS-MDM] §2.2.7.2).
const (
	AlertServerInitiated = "1200"
	AlertClientInitiated = "1201"
	AlertNextMessage     = "1222"
	AlertSessionAbort    = "1223"
	AlertClientEvent     = "1224" // e.g. com.microsoft/MDM/LoginStatus
	AlertGeneric         = "1226"
)

// UnenrollAlertType is the Meta Type of the 1226 generic alert a device sends
// when the user removes the MDM enrollment.
const UnenrollAlertType = "com.microsoft:mdm.unenrollment.userrequest"

// Status codes used by the server.
const (
	StatusOK                   = 200
	StatusAuthAccepted         = 212
	StatusOptionalNotSupported = 406
	StatusCommandNotAllowed    = 405
)

// SyncML is the root element.
type SyncML struct {
	XMLName  xml.Name `xml:"SyncML"`
	Xmlns    string   `xml:"xmlns,attr,omitempty"`
	SyncHdr  SyncHdr  `xml:"SyncHdr"`
	SyncBody SyncBody `xml:"SyncBody"`
}

// SyncHdr is the message header.
type SyncHdr struct {
	VerDTD    string    `xml:"VerDTD"`
	VerProto  string    `xml:"VerProto"`
	SessionID string    `xml:"SessionID"`
	MsgID     string    `xml:"MsgID"`
	Target    *LocRef   `xml:"Target,omitempty"`
	Source    *LocRef   `xml:"Source,omitempty"`
	Cred      *Cred     `xml:"Cred,omitempty"`
	Meta      *Meta     `xml:"Meta,omitempty"`
	NoResp    *struct{} `xml:"NoResp,omitempty"`
}

// LocRef is a Target or Source element.
type LocRef struct {
	LocURI  string `xml:"LocURI"`
	LocName string `xml:"LocName,omitempty"`
}

// Cred carries credentials (unused with certificate authentication, but
// parsed so we can answer 212).
type Cred struct {
	Meta *Meta  `xml:"Meta,omitempty"`
	Data string `xml:"Data"`
}

// SyncBody holds the commands of a message, in document order. <Final/> is
// represented as Final = true (and is always emitted last).
type SyncBody struct {
	Commands []Command
	Final    bool
}

// Command is any SyncML body command: Alert, Get, Add, Replace, Delete, Exec,
// Copy, Atomic, Sequence, Status, Results. Name is the element name. Fields
// are emitted in DTD order and omitted when empty.
type Command struct {
	Name      string
	CmdID     string
	MsgRef    string
	CmdRef    string
	Cmd       string
	TargetRef []string
	SourceRef []string
	Meta      *Meta
	Data      string
	HasData   bool // emit <Data> even when empty (Status, Alert)
	Items     []Item
	Nested    []Command // Atomic / Sequence children
}

// Item is a SyncML Item.
type Item struct {
	Target *LocRef `xml:"Target,omitempty"`
	Source *LocRef `xml:"Source,omitempty"`
	Meta   *Meta   `xml:"Meta,omitempty"`
	Data   *Data   `xml:"Data,omitempty"`
}

// Data is Item Data. On decode, text content is unescaped; embedded XML
// elements (Format xml sent unescaped) are kept verbatim as XML text.
type Data struct {
	Value string
}

// Meta is a SyncML Meta element (MetInf children).
type Meta struct {
	Format     string
	Type       string
	MaxMsgSize string
	MaxObjSize string
	Size       string
	NextNonce  string
}

// ---------------------------------------------------------------------------
// Parsing

// ErrMalformed is returned by ParseSyncML for undecodable input.
var ErrMalformed = errors.New("omadm: malformed SyncML")

// ErrTooComplex is returned (wrapping ErrMalformed) when a message exceeds
// MaxNesting or MaxCommands.
var ErrTooComplex = fmt.Errorf("%w: message too complex", ErrMalformed)

// Parser limits. Windows nests at most Atomic/Sequence one or two levels and
// sends far fewer commands per message.
const (
	// MaxNesting bounds Atomic/Sequence nesting depth.
	MaxNesting = 8
	// MaxCommands bounds the number of body commands (nested included).
	MaxCommands = 1000
	// MaxItems bounds the total number of Items across all commands.
	MaxItems = 10000
)

// decodeLimits counts commands/items of one SyncBody while decoding.
type decodeLimits struct {
	commands, items int
}

// ParseSyncML decodes a SyncML message and checks the header fields the
// server relies on.
func ParseSyncML(b []byte) (*SyncML, error) {
	var m SyncML
	if err := xml.Unmarshal(b, &m); err != nil {
		if errors.Is(err, ErrTooComplex) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	h := &m.SyncHdr
	h.SessionID = strings.TrimSpace(h.SessionID)
	h.MsgID = strings.TrimSpace(h.MsgID)
	switch {
	case h.MsgID == "":
		return nil, fmt.Errorf("%w: missing SyncHdr/MsgID", ErrMalformed)
	case h.SessionID == "":
		return nil, fmt.Errorf("%w: missing SyncHdr/SessionID", ErrMalformed)
	case h.Source == nil || strings.TrimSpace(h.Source.LocURI) == "":
		return nil, fmt.Errorf("%w: missing SyncHdr/Source/LocURI", ErrMalformed)
	}
	h.Source.LocURI = strings.TrimSpace(h.Source.LocURI)
	if h.VerProto != "" && !strings.HasPrefix(strings.TrimSpace(h.VerProto), "DM/1.") {
		return nil, fmt.Errorf("%w: unsupported VerProto %q", ErrMalformed, h.VerProto)
	}
	return &m, nil
}

// Marshal encodes the message (without XML declaration, like Windows).
func (m *SyncML) Marshal() ([]byte, error) {
	if m.Xmlns == "" {
		m.Xmlns = SyncMLNamespace
	}
	return xml.Marshal(m)
}

// UnmarshalXML decodes the body commands in order.
func (b *SyncBody) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	cmds, final, err := decodeCommands(d, &decodeLimits{})
	if err != nil {
		return err
	}
	b.Commands, b.Final = cmds, final
	return nil
}

func decodeCommands(d *xml.Decoder, lim *decodeLimits) ([]Command, bool, error) {
	var cmds []Command
	final := false
	for {
		tok, err := d.Token()
		if err != nil {
			return nil, false, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == ElemFinal {
				final = true
				if err := d.Skip(); err != nil {
					return nil, false, err
				}
				continue
			}
			var c Command
			if err := c.decode(d, t, lim, 1); err != nil {
				return nil, false, err
			}
			cmds = append(cmds, c)
		case xml.EndElement:
			return cmds, final, nil
		}
	}
}

// commandXML is the decode shape of a command's simple children.
type commandXML struct {
	CmdID     string   `xml:"CmdID"`
	MsgRef    string   `xml:"MsgRef"`
	CmdRef    string   `xml:"CmdRef"`
	Cmd       string   `xml:"Cmd"`
	TargetRef []string `xml:"TargetRef"`
	SourceRef []string `xml:"SourceRef"`
	Meta      *Meta    `xml:"Meta"`
	Data      *Data    `xml:"Data"`
	Items     []Item   `xml:"Item"`
}

func (c *Command) decode(d *xml.Decoder, start xml.StartElement, lim *decodeLimits, depth int) error {
	c.Name = start.Name.Local
	lim.commands++
	if lim.commands > MaxCommands {
		return fmt.Errorf("%w: more than %d commands", ErrTooComplex, MaxCommands)
	}
	if c.Name == ElemAtomic || c.Name == ElemSequence {
		if depth > MaxNesting {
			return fmt.Errorf("%w: Atomic/Sequence nested deeper than %d", ErrTooComplex, MaxNesting)
		}
		// Children: CmdID, NoResp?, Meta?, then commands.
		for {
			tok, err := d.Token()
			if err != nil {
				return err
			}
			switch t := tok.(type) {
			case xml.StartElement:
				switch t.Name.Local {
				case "CmdID":
					var s string
					if err := d.DecodeElement(&s, &t); err != nil {
						return err
					}
					c.CmdID = strings.TrimSpace(s)
				case "Meta":
					c.Meta = &Meta{}
					if err := d.DecodeElement(c.Meta, &t); err != nil {
						return err
					}
				case "NoResp", "Final":
					if err := d.Skip(); err != nil {
						return err
					}
				default:
					var n Command
					if err := n.decode(d, t, lim, depth+1); err != nil {
						return err
					}
					c.Nested = append(c.Nested, n)
				}
			case xml.EndElement:
				return nil
			}
		}
	}
	var x commandXML
	if err := d.DecodeElement(&x, &start); err != nil {
		return err
	}
	c.CmdID = strings.TrimSpace(x.CmdID)
	c.MsgRef = strings.TrimSpace(x.MsgRef)
	c.CmdRef = strings.TrimSpace(x.CmdRef)
	c.Cmd = strings.TrimSpace(x.Cmd)
	c.TargetRef, c.SourceRef = x.TargetRef, x.SourceRef
	c.Meta = x.Meta
	if x.Data != nil {
		c.Data, c.HasData = strings.TrimSpace(x.Data.Value), true
	}
	c.Items = x.Items
	lim.items += len(x.Items)
	if lim.items > MaxItems {
		return fmt.Errorf("%w: more than %d items", ErrTooComplex, MaxItems)
	}
	return nil
}

// UnmarshalXML keeps text content (unescaped) or embedded XML verbatim.
func (v *Data) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	var text strings.Builder
	var raw bytes.Buffer
	enc := xml.NewEncoder(&raw)
	depth, nested := 0, false
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			nested = true
			depth++
			// Drop namespace resolution artefacts: re-emit local names only.
			t.Name.Space = ""
			attrs := t.Attr[:0:0]
			for _, a := range t.Attr {
				if a.Name.Space == "xmlns" || (a.Name.Space == "" && a.Name.Local == "xmlns") {
					continue
				}
				a.Name.Space = ""
				attrs = append(attrs, a)
			}
			t.Attr = attrs
			if err := enc.EncodeToken(t); err != nil {
				return err
			}
		case xml.EndElement:
			if depth == 0 {
				if err := enc.Flush(); err != nil {
					return err
				}
				if nested {
					v.Value = raw.String()
				} else {
					v.Value = text.String()
				}
				return nil
			}
			depth--
			t.Name.Space = ""
			if err := enc.EncodeToken(t); err != nil {
				return err
			}
		case xml.CharData:
			if depth == 0 {
				text.Write(t)
			}
			if err := enc.EncodeToken(t); err != nil {
				return err
			}
		}
	}
}

// MarshalXML emits the value as escaped character data.
func (v Data) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	return e.EncodeElement(v.Value, start)
}

type metaDecode struct {
	Format     string `xml:"Format"`
	Type       string `xml:"Type"`
	MaxMsgSize string `xml:"MaxMsgSize"`
	MaxObjSize string `xml:"MaxObjSize"`
	Size       string `xml:"Size"`
	NextNonce  string `xml:"NextNonce"`
}

// UnmarshalXML decodes MetInf children regardless of namespace.
func (m *Meta) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	var x metaDecode
	if err := d.DecodeElement(&x, &start); err != nil {
		return err
	}
	*m = Meta{
		Format: strings.TrimSpace(x.Format), Type: strings.TrimSpace(x.Type),
		MaxMsgSize: strings.TrimSpace(x.MaxMsgSize), MaxObjSize: strings.TrimSpace(x.MaxObjSize),
		Size: strings.TrimSpace(x.Size), NextNonce: strings.TrimSpace(x.NextNonce),
	}
	return nil
}

type metaEncode struct {
	Format     string `xml:"syncml:metinf Format,omitempty"`
	Type       string `xml:"syncml:metinf Type,omitempty"`
	MaxMsgSize string `xml:"syncml:metinf MaxMsgSize,omitempty"`
	MaxObjSize string `xml:"syncml:metinf MaxObjSize,omitempty"`
	Size       string `xml:"syncml:metinf Size,omitempty"`
	NextNonce  string `xml:"syncml:metinf NextNonce,omitempty"`
}

// MarshalXML emits MetInf children in the syncml:metinf namespace.
func (m Meta) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	return e.EncodeElement(metaEncode(m), start)
}

// MarshalXML emits the body commands in order followed by <Final/>.
func (b SyncBody) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	if err := e.EncodeToken(start); err != nil {
		return err
	}
	for i := range b.Commands {
		if err := b.Commands[i].encode(e); err != nil {
			return err
		}
	}
	if b.Final {
		f := xml.StartElement{Name: xml.Name{Local: ElemFinal}}
		if err := e.EncodeToken(f); err != nil {
			return err
		}
		if err := e.EncodeToken(f.End()); err != nil {
			return err
		}
	}
	return e.EncodeToken(start.End())
}

func encodeText(e *xml.Encoder, name, value string) error {
	return e.EncodeElement(value, xml.StartElement{Name: xml.Name{Local: name}})
}

func (c *Command) encode(e *xml.Encoder) error {
	start := xml.StartElement{Name: xml.Name{Local: c.Name}}
	if err := e.EncodeToken(start); err != nil {
		return err
	}
	type kv struct{ k, v string }
	for _, f := range []kv{{"CmdID", c.CmdID}, {"MsgRef", c.MsgRef}, {"CmdRef", c.CmdRef}, {"Cmd", c.Cmd}} {
		if f.v == "" {
			continue
		}
		if err := encodeText(e, f.k, f.v); err != nil {
			return err
		}
	}
	for _, r := range c.TargetRef {
		if err := encodeText(e, "TargetRef", r); err != nil {
			return err
		}
	}
	for _, r := range c.SourceRef {
		if err := encodeText(e, "SourceRef", r); err != nil {
			return err
		}
	}
	if c.Meta != nil {
		if err := e.EncodeElement(*c.Meta, xml.StartElement{Name: xml.Name{Local: "Meta"}}); err != nil {
			return err
		}
	}
	if c.HasData || c.Data != "" {
		if err := encodeText(e, "Data", c.Data); err != nil {
			return err
		}
	}
	for i := range c.Items {
		if err := e.EncodeElement(c.Items[i], xml.StartElement{Name: xml.Name{Local: "Item"}}); err != nil {
			return err
		}
	}
	for i := range c.Nested {
		if err := c.Nested[i].encode(e); err != nil {
			return err
		}
	}
	return e.EncodeToken(start.End())
}

// encodedSize returns the encoded length of c (for MaxMsgSize accounting).
func (c *Command) encodedSize() int {
	var buf bytes.Buffer
	e := xml.NewEncoder(&buf)
	if err := c.encode(e); err != nil {
		return 0
	}
	_ = e.Flush()
	return buf.Len()
}

// firstItemData returns the Data of the first item, or "".
func (c *Command) firstItemData() string {
	for _, it := range c.Items {
		if it.Data != nil {
			return it.Data.Value
		}
	}
	return ""
}

// itemMetaTypes returns the Meta Types of the command and of its items.
func (c *Command) itemMetaTypes() []string {
	var out []string
	if c.Meta != nil && c.Meta.Type != "" {
		out = append(out, c.Meta.Type)
	}
	for _, it := range c.Items {
		if it.Meta != nil && it.Meta.Type != "" {
			out = append(out, it.Meta.Type)
		}
	}
	return out
}
