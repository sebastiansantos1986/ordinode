package popups

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg" // DecodeConfig
	_ "image/png"  // DecodeConfig
	"regexp"
	"slices"
	"strings"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Icon library: an index (SettingIcons) plus one setting per image
// (SettingIconPrefix + sha256) holding the bytes.
const (
	SettingIcons      = "popups.icons"
	SettingIconPrefix = "popups.icon."
	iconURLPrefix     = "/agent/download/icons/"
)

var (
	sfSymbolRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.]{0,80}$`)
	iconIDRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	shaRe      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type storedIcon struct {
	ContentType string `json:"content_type"`
	Data        []byte `json:"data"` // base64 in JSON
}

func (s *Service) icons(ctx context.Context) ([]core.PopupIcon, error) {
	var is []core.PopupIcon
	if err := load(ctx, s, SettingIcons, &is); err != nil {
		return nil, err
	}
	for i := range is {
		is[i].URL = iconURLPrefix + is[i].SHA256
	}
	return is, nil
}

// ListIcons implements core.PopupService.
func (s *Service) ListIcons(ctx context.Context) ([]core.PopupIcon, error) {
	is, err := s.icons(ctx)
	if err != nil {
		return nil, err
	}
	if is == nil {
		is = []core.PopupIcon{}
	}
	return is, nil
}

// AddIcon implements core.PopupService: a PNG or JPEG, decoded to check it.
func (s *Service) AddIcon(ctx context.Context, req core.AddPopupIconRequest) (*core.PopupIcon, error) {
	name := oneLine(req.Name, maxNameLen)
	if name == "" {
		return nil, invalidf("give the icon a name (e.g. Falcon)")
	}
	raw := strings.TrimSpace(req.Data)
	if i := strings.Index(raw, ";base64,"); strings.HasPrefix(raw, "data:") && i > 0 {
		raw = raw[i+len(";base64,"):]
	}
	data, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return nil, invalidf("the icon must be a base64 PNG or JPEG")
	}
	if len(data) == 0 || len(data) > core.MaxPopupIconBytes {
		return nil, invalidf("icons are at most %d KB", core.MaxPopupIconBytes>>10)
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || (format != "png" && format != "jpeg") {
		return nil, invalidf("the icon must be a PNG or JPEG image")
	}
	if cfg.Width < 16 || cfg.Height < 16 || cfg.Width > core.MaxPopupIconSide || cfg.Height > core.MaxPopupIconSide {
		return nil, invalidf("icons are 16 to %d pixels a side (512 x 512 PNG works best)", core.MaxPopupIconSide)
	}
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	is, err := s.icons(ctx)
	if err != nil {
		return nil, err
	}
	if len(is) >= core.MaxPopupIcons {
		return nil, invalidf("at most %d icons", core.MaxPopupIcons)
	}
	for _, x := range is {
		if strings.EqualFold(x.Name, name) {
			return nil, fmt.Errorf("%w: an icon named %q already exists", core.ErrConflict, name)
		}
	}
	b, err := json.Marshal(storedIcon{ContentType: "image/" + format, Data: data})
	if err != nil {
		return nil, err
	}
	if err := s.cfg.Store.PutSetting(ctx, SettingIconPrefix+sha, b, s.now()); err != nil {
		return nil, err
	}
	ic := core.PopupIcon{ID: s.cfg.IDs.NewID(), Name: name, SHA256: sha, ContentType: "image/" + format, Size: len(data),
		Width: cfg.Width, Height: cfg.Height, CreatedBy: core.ActorFromContext(ctx), CreatedAt: s.now()}
	is = append(is, ic)
	if err := s.save(ctx, SettingIcons, is); err != nil {
		return nil, err
	}
	ic.URL = iconURLPrefix + sha
	s.audit(ctx, "popup_icon.added", "popup_icon", ic.ID, map[string]string{"name": name})
	return &ic, nil
}

// DeleteIcon implements core.PopupService. An icon used by a rule or as the
// organization logo cannot be deleted (ErrConflict).
func (s *Service) DeleteIcon(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	is, err := s.icons(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(is, func(x core.PopupIcon) bool { return x.ID == id })
	if i < 0 {
		return core.ErrNotFound
	}
	rules, err := s.rules(ctx)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if r.Icon == "icon:"+id {
			return fmt.Errorf("%w: the popup %q uses this icon", core.ErrConflict, r.Name)
		}
	}
	if st, err := s.appearance(ctx); err == nil && st.Logo == "icon:"+id {
		return fmt.Errorf("%w: this icon is the organization logo (Agent settings › Notification appearance)", core.ErrConflict)
	}
	name, sha := is[i].Name, is[i].SHA256
	is = slices.Delete(is, i, i+1)
	if err := s.save(ctx, SettingIcons, is); err != nil {
		return err
	}
	if !slices.ContainsFunc(is, func(x core.PopupIcon) bool { return x.SHA256 == sha }) {
		// Keep the bytes readable for popups already queued: overwrite
		// with an empty record only when nothing references the hash.
		_ = s.cfg.Store.PutSetting(ctx, SettingIconPrefix+sha, []byte(`{"content_type":"","data":""}`), s.now())
	}
	s.audit(ctx, "popup_icon.deleted", "popup_icon", id, map[string]string{"name": name})
	return nil
}

// IconImage implements core.PopupService.
func (s *Service) IconImage(ctx context.Context, sha string) ([]byte, string, error) {
	if !shaRe.MatchString(sha) {
		return nil, "", core.ErrNotFound
	}
	var st storedIcon
	b, err := s.cfg.Store.GetSetting(ctx, SettingIconPrefix+sha)
	if err != nil {
		return nil, "", err
	}
	if err := json.Unmarshal(b, &st); err != nil || len(st.Data) == 0 {
		return nil, "", core.ErrNotFound
	}
	return st.Data, st.ContentType, nil
}

// appearance returns the notification appearance (organization logo).
func (s *Service) appearance(ctx context.Context) (*core.NotificationSettings, error) {
	st := core.DefaultNotificationSettings()
	b, err := s.cfg.Store.GetSetting(ctx, core.SettingNotificationSettings)
	if errors.Is(err, core.ErrNotFound) {
		return &st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// validIconRef reports whether ref is "", "sf:<symbol>" or "icon:<id>".
func validIconRef(ref string) bool {
	switch {
	case ref == "":
		return true
	case strings.HasPrefix(ref, "sf:"):
		return sfSymbolRe.MatchString(ref[3:])
	case strings.HasPrefix(ref, "icon:"):
		return iconIDRe.MatchString(ref[5:])
	}
	return false
}

// resolveIcon turns a rule's icon ("" = organization logo) into what the
// agent shows: "sf:<symbol>", "img:<sha256>" or "" (agent default).
func (s *Service) resolveIcon(ctx context.Context, ref string) string {
	if ref == "" {
		st, err := s.appearance(ctx)
		if err != nil || st.Logo == "" {
			return ""
		}
		ref = st.Logo
	}
	if strings.HasPrefix(ref, "sf:") {
		return ref
	}
	if id, ok := strings.CutPrefix(ref, "icon:"); ok {
		is, err := s.icons(ctx)
		if err != nil {
			return ""
		}
		for _, x := range is {
			if x.ID == id {
				return "img:" + x.SHA256
			}
		}
	}
	return ""
}
