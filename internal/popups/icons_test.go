package popups

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"image"
	"image/png"
	"testing"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func pngB64(t *testing.T, side int) string {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, side, side))); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestIconsAndResolution(t *testing.T) {
	ctx := context.Background()
	s, n, _ := setup(t)
	ic, err := s.AddIcon(ctx, core.AddPopupIconRequest{Name: "Falcon", Data: "data:image/png;base64," + pngB64(t, 64)})
	if err != nil {
		t.Fatal(err)
	}
	if len(ic.SHA256) != 64 || ic.URL != "/agent/download/icons/"+ic.SHA256 || ic.Width != 64 {
		t.Fatalf("icon = %+v", ic)
	}
	for _, bad := range []core.AddPopupIconRequest{
		{Name: "x", Data: base64.StdEncoding.EncodeToString([]byte("<svg/>"))},
		{Name: "tiny", Data: pngB64(t, 8)},
		{Name: "", Data: pngB64(t, 64)},
	} {
		if _, err := s.AddIcon(ctx, bad); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%s: %v", bad.Name, err)
		}
	}
	if _, err := s.AddIcon(ctx, core.AddPopupIconRequest{Name: "falcon", Data: pngB64(t, 32)}); !errors.Is(err, core.ErrConflict) {
		t.Errorf("duplicate name: %v", err)
	}
	img, ct, err := s.IconImage(ctx, ic.SHA256)
	if err != nil || ct != "image/png" || len(img) == 0 {
		t.Fatalf("image: %v %s", err, ct)
	}
	// A rule with the library icon, as a toast.
	r, err := s.SaveRule(ctx, core.PopupRule{Check: core.CheckCrowdStrike, Title: "t", Body: "b", Icon: "icon:" + ic.ID, Style: "toast", Position: "bottom_left"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SendNow(ctx, *r); err != nil {
		t.Fatal(err)
	}
	got := n.got[len(n.got)-1]
	if got.Icon != "img:"+ic.SHA256 || got.Style != "toast" || got.Position != "bottom_left" {
		t.Fatalf("sent %+v", got)
	}
	if err := s.DeleteIcon(ctx, ic.ID); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("delete used icon: %v", err)
	}
	// SF Symbol and organization logo (none set: agent default).
	if _, err := s.SendNow(ctx, core.PopupRule{Check: core.CheckNone, Title: "t", Body: "b", Icon: "sf:arrow.clockwise.circle.fill"}); err != nil {
		t.Fatal(err)
	}
	if got := n.got[len(n.got)-1]; got.Icon != "sf:arrow.clockwise.circle.fill" || got.Style != "alert" {
		t.Fatalf("sf: %+v", got)
	}
	if _, err := s.SendNow(ctx, core.PopupRule{Check: core.CheckNone, Title: "t", Body: "b"}); err != nil || n.got[len(n.got)-1].Icon != "" {
		t.Fatalf("logo default: %v %+v", err, n.got[len(n.got)-1])
	}
	for _, bad := range []core.PopupRule{
		{Check: core.CheckNone, Title: "t", Body: "b", Icon: "file:/etc/passwd"},
		{Check: core.CheckNone, Title: "t", Body: "b", Icon: "icon:missing"},
		{Check: core.CheckNone, Title: "t", Body: "b", Style: "toast", Position: "middle"},
	} {
		if _, err := s.SaveRule(ctx, bad); !errors.Is(err, core.ErrInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	_ = s.DeleteRule(ctx, r.ID)
	if err := s.DeleteIcon(ctx, ic.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.IconImage(ctx, ic.SHA256); err == nil {
		t.Fatal("deleted icon still served")
	}
}
