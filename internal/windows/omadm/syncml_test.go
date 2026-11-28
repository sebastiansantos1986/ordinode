package omadm

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseFirstSessionFixture(t *testing.T) {
	m, err := ParseSyncML(readFixture(t, "first_session.xml"))
	if err != nil {
		t.Fatal(err)
	}
	h := m.SyncHdr
	if h.VerDTD != "1.2" || h.VerProto != "DM/1.2" || h.SessionID != "1" || h.MsgID != "1" {
		t.Fatalf("header = %+v", h)
	}
	if h.Source.LocURI != "6F2B1A3C9D8E4F7A8B1C2D3E4F5A6B7C" {
		t.Errorf("source = %q", h.Source.LocURI)
	}
	if h.Target == nil || h.Target.LocURI != "https://mdm.example.com/ManagementServer/MDM.svc" {
		t.Errorf("target = %+v", h.Target)
	}
	if h.Meta == nil || h.Meta.MaxMsgSize != "524288" {
		t.Errorf("meta = %+v", h.Meta)
	}
	if !m.SyncBody.Final {
		t.Error("Final not detected")
	}
	cmds := m.SyncBody.Commands
	if len(cmds) != 3 {
		t.Fatalf("got %d commands", len(cmds))
	}
	if cmds[0].Name != ElemAlert || cmds[0].Data != "1201" || cmds[0].CmdID != "1" {
		t.Errorf("cmd0 = %+v", cmds[0])
	}
	if cmds[1].Data != "1224" || cmds[1].itemMetaTypes()[0] != "com.microsoft/MDM/LoginStatus" || cmds[1].firstItemData() != "user" {
		t.Errorf("cmd1 = %+v", cmds[1])
	}
	if cmds[2].Name != ElemReplace || len(cmds[2].Items) != 5 {
		t.Fatalf("cmd2 = %+v", cmds[2])
	}
	if it := cmds[2].Items[2]; it.Source.LocURI != "./DevInfo/Mod" || it.Data.Value != "Surface Laptop 5" {
		t.Errorf("item = %+v", it)
	}
}

func TestParseResultsFixture(t *testing.T) {
	m, err := ParseSyncML(readFixture(t, "results_message.xml"))
	if err != nil {
		t.Fatal(err)
	}
	cmds := m.SyncBody.Commands
	if len(cmds) != 6 {
		t.Fatalf("got %d commands", len(cmds))
	}
	st := cmds[1]
	if st.Name != ElemStatus || st.MsgRef != "1" || st.CmdRef != "5" || st.Cmd != "Get" || st.Data != "200" {
		t.Errorf("status = %+v", st)
	}
	res := cmds[2]
	if res.Items[0].Meta.Format != "chr" || res.Items[0].Data.Value != "10.0.22631.4460" {
		t.Errorf("results = %+v", res.Items[0])
	}
	if got := cmds[3].Items[0].Data.Value; got != `<Policy name="a">1</Policy>` {
		t.Errorf("escaped xml data = %q", got)
	}
	if got := cmds[4].Items[0].Data.Value; got != `<Policy name="b"><Value>2</Value></Policy>` {
		t.Errorf("embedded xml data = %q", got)
	}
	at := cmds[5]
	if at.Name != ElemAtomic || at.CmdID != "6" || len(at.Nested) != 1 || at.Nested[0].Name != ElemReplace || at.Nested[0].CmdID != "7" {
		t.Errorf("atomic = %+v", at)
	}
}

func TestParseMalformed(t *testing.T) {
	hdr := func(inner string) string {
		return `<SyncML xmlns="SYNCML:SYNCML1.2"><SyncHdr>` + inner + `</SyncHdr><SyncBody><Final/></SyncBody></SyncML>`
	}
	tests := []struct{ name, in string }{
		{"empty", ""},
		{"not xml", "hello"},
		{"truncated", `<SyncML><SyncHdr><MsgID>1</MsgID>`},
		{"wrong root", `<Foo><SyncHdr/></Foo>`},
		{"missing msgid", hdr(`<VerDTD>1.2</VerDTD><SessionID>1</SessionID><Source><LocURI>X</LocURI></Source>`)},
		{"missing session", hdr(`<MsgID>1</MsgID><Source><LocURI>X</LocURI></Source>`)},
		{"missing source", hdr(`<SessionID>1</SessionID><MsgID>1</MsgID>`)},
		{"empty source", hdr(`<SessionID>1</SessionID><MsgID>1</MsgID><Source><LocURI> </LocURI></Source>`)},
		{"bad proto", hdr(`<VerProto>SyncML/1.1</VerProto><SessionID>1</SessionID><MsgID>1</MsgID><Source><LocURI>X</LocURI></Source>`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseSyncML([]byte(tt.in)); !errors.Is(err, ErrMalformed) {
				t.Fatalf("err = %v, want ErrMalformed", err)
			}
		})
	}
}

func TestMarshalRoundTrip(t *testing.T) {
	m := &SyncML{
		SyncHdr: SyncHdr{VerDTD: VerDTD, VerProto: VerProto, SessionID: "A1", MsgID: "3",
			Target: &LocRef{LocURI: "DEV"}, Source: &LocRef{LocURI: "https://h/ManagementServer/MDM.svc"}},
		SyncBody: SyncBody{Final: true, Commands: []Command{
			{Name: ElemStatus, CmdID: "1", MsgRef: "3", CmdRef: "0", Cmd: "SyncHdr", Data: "200", HasData: true},
			{Name: ElemReplace, CmdID: "2", Items: []Item{{Target: &LocRef{LocURI: "./Device/Vendor/MSFT/X"},
				Meta: &Meta{Format: "xml", Type: "text/plain"}, Data: &Data{Value: `<a b="1">&</a>`}}}},
			{Name: ElemExec, CmdID: "3", Items: []Item{{Target: &LocRef{LocURI: LocURIRemoteWipe},
				Meta: &Meta{Format: "chr"}, Data: &Data{}}}},
		}},
	}
	b, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		`<SyncML xmlns="SYNCML:SYNCML1.2">`,
		`<Format xmlns="syncml:metinf">xml</Format>`,
		`<Type xmlns="syncml:metinf">text/plain</Type>`,
		`<Data>&lt;a b=&#34;1&#34;&gt;&amp;&lt;/a&gt;</Data>`,
		`<CmdRef>0</CmdRef><Cmd>SyncHdr</Cmd>`,
		`<Data></Data>`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in\n%s", want, s)
		}
	}
	if !strings.HasSuffix(s, "<Final></Final></SyncBody></SyncML>") {
		t.Errorf("Final must be last: %s", s)
	}
	back, err := ParseSyncML(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(back.SyncBody.Commands) != 3 || !back.SyncBody.Final {
		t.Fatalf("round trip: %+v", back.SyncBody)
	}
	if got := back.SyncBody.Commands[1].Items[0].Data.Value; got != `<a b="1">&</a>` {
		t.Errorf("data round trip = %q", got)
	}
	if back.SyncBody.Commands[1].Items[0].Meta.Format != "xml" {
		t.Error("meta round trip")
	}
}

func TestDataCDATA(t *testing.T) {
	in := `<SyncML><SyncHdr><SessionID>1</SessionID><MsgID>1</MsgID><Source><LocURI>D</LocURI></Source></SyncHdr>` +
		`<SyncBody><Results><CmdID>1</CmdID><MsgRef>1</MsgRef><CmdRef>2</CmdRef><Item><Data><![CDATA[<x>1</x>]]></Data></Item></Results></SyncBody></SyncML>`
	m, err := ParseSyncML([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if got := m.SyncBody.Commands[0].Items[0].Data.Value; got != "<x>1</x>" {
		t.Errorf("cdata = %q", got)
	}
	if m.SyncBody.Final {
		t.Error("no Final expected")
	}
}
