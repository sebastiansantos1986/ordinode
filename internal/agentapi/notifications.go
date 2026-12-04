package agentapi

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Notification limits (PatchOps createNotification).
const (
	MaxNotificationTitle = 120
	MaxNotificationBody  = 1000
	MaxActionIDLen       = 100
	NotificationCategory = "ORDINODE_UPDATE"
)

// cleanBody is cleanString keeping line breaks (messages may use Markdown
// bullets and paragraphs): \r\n and \r become \n, at most two in a row.
func cleanBody(s string, max int) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(cleanString(lines[i], max), " \t")
	}
	s = strings.TrimSpace(strings.Join(lines, "\n"))
	for strings.Contains(s, "\n\n\n") {
		s = strings.ReplaceAll(s, "\n\n\n", "\n\n")
	}
	if len(s) > max {
		cut := max
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = strings.TrimSpace(s[:cut])
	}
	return s
}

// iconRefRe matches a resolved popup icon.
var iconRefRe = regexp.MustCompile(`^(sf:[a-z0-9][a-z0-9.]{0,80}|img:[0-9a-f]{64})$`)

// Settings implements core.NotificationService.
func (s *Service) Settings(ctx context.Context) (*core.NotificationSettings, error) {
	st := core.DefaultNotificationSettings()
	if _, err := s.getSetting(ctx, core.SettingNotificationSettings, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// SetSettings implements core.NotificationService.
func (s *Service) SetSettings(ctx context.Context, in core.NotificationSettings) (*core.NotificationSettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	out := SanitizeNotificationSettings(*prev, in)
	if err := s.putSetting(ctx, core.SettingNotificationSettings, out); err != nil {
		return nil, err
	}
	s.audit(ctx, "notification.settings_updated", "settings", core.SettingNotificationSettings, nil)
	return &out, nil
}

// CreateNotification implements core.NotificationService.
func (s *Service) CreateNotification(ctx context.Context, req core.CreateNotificationRequest) (*core.AgentNotification, error) {
	title := cleanString(req.Title, MaxNotificationTitle)
	body := cleanBody(req.Body, MaxNotificationBody)
	if title == "" || body == "" {
		return nil, invalidf("title and body are required")
	}
	if strings.TrimSpace(req.DeviceID) == "" {
		return nil, invalidf("device_id is required")
	}
	d, err := s.cfg.Store.GetDevice(ctx, req.DeviceID)
	if err != nil {
		return nil, err
	}
	act, err := s.activeAgents(ctx, d.ID)
	if err != nil {
		return nil, err
	}
	if len(act) == 0 {
		return nil, errConflict("device %s has no active agent", d.ID)
	}
	st, err := s.Settings(ctx)
	if err != nil {
		return nil, err
	}
	appearance := *st
	if req.Appearance != nil {
		appearance = SanitizeNotificationSettings(*st, *req.Appearance)
	}
	pres := appearance.Presentation
	if req.Presentation == "custom" || req.Presentation == "system" {
		pres = req.Presentation
	}
	n := &core.AgentNotification{
		ID:           s.cfg.IDs.NewID(),
		DeviceID:     d.ID,
		Title:        title,
		Subtitle:     cleanString(req.Subtitle, MaxNotificationTitle),
		Body:         body,
		Category:     NotificationCategory,
		Presentation: pres,
		Appearance:   appearance,
		Mode:         core.NotificationModeSimulation,
		Status:       core.NotificationQueued,
		RuleID:       req.RuleID,
		CreatedBy:    core.ActorFromContext(ctx),
		CreatedAt:    s.now(),
	}
	if req.Live {
		n.Mode = core.NotificationModeLive
		n.Category = "ORDINODE_COMPLIANCE"
		n.PrimaryAction = req.Action
		if n.PrimaryAction != core.PopupActionURL && n.PrimaryAction != core.PopupActionRestart {
			n.PrimaryAction = core.PopupActionOK
		}
		n.Button = cleanString(req.Button, 40)
		if iconRefRe.MatchString(req.Icon) {
			n.Icon = req.Icon
		}
		n.Style, n.Position = core.PopupStyleAlert, "center"
		if req.Style == core.PopupStyleToast {
			n.Style, n.Position = core.PopupStyleToast, "top_right"
		}
		if slices.Contains(core.PopupPositions, req.Position) {
			n.Position = req.Position
		}
		if n.PrimaryAction == core.PopupActionURL {
			n.URL = cleanString(req.URL, 500)
		}
	}
	if err := s.cfg.Store.CreateNotification(ctx, n); err != nil {
		return nil, err
	}
	s.audit(ctx, "notification.queued", "notification", n.ID, map[string]string{"device_id": d.ID, "mode": n.Mode})
	return n, nil
}

// ListNotifications implements core.NotificationService.
func (s *Service) ListNotifications(ctx context.Context, f core.NotificationFilter) ([]core.AgentNotification, error) {
	f.Page = f.Page.Normalize()
	return s.cfg.Store.ListNotifications(ctx, f)
}

// Pending implements core.NotificationService.
func (s *Service) Pending(ctx context.Context, agentID string) ([]core.AgentNotification, error) {
	a, err := s.activeAgent(ctx, agentID)
	if err != nil {
		return nil, err
	}
	return s.cfg.Store.ListNotifications(ctx, core.NotificationFilter{DeviceID: a.DeviceID,
		Statuses: []string{core.NotificationQueued}, Page: core.Page{Limit: core.MaxPageLimit}})
}

// agentNotification loads a notification of the agent's device (ErrNotFound
// for another device's, so its existence is not revealed).
func (s *Service) agentNotification(ctx context.Context, agentID, notificationID string) (*core.Agent, *core.AgentNotification, error) {
	a, err := s.activeAgent(ctx, agentID)
	if err != nil {
		return nil, nil, err
	}
	if notificationID == "" {
		return nil, nil, core.ErrNotFound
	}
	n, err := s.cfg.Store.GetNotification(ctx, notificationID)
	if err != nil {
		return nil, nil, err
	}
	if n.DeviceID != a.DeviceID {
		return nil, nil, core.ErrNotFound
	}
	return a, n, nil
}

// Ack implements core.NotificationService. Idempotent.
func (s *Service) Ack(ctx context.Context, agentID, notificationID string) error {
	_, n, err := s.agentNotification(ctx, agentID, notificationID)
	if err != nil {
		return err
	}
	if n.Status != core.NotificationQueued {
		return nil
	}
	now := s.now()
	n.Status = core.NotificationDelivered
	n.DeliveredAt = &now
	return s.cfg.Store.UpdateNotification(ctx, n)
}

// RecordAction implements core.NotificationService.
func (s *Service) RecordAction(ctx context.Context, agentID, notificationID string, in core.NotificationActionInput) (*core.NotificationAction, bool, error) {
	actionID := strings.TrimSpace(in.ActionID)
	if actionID == "" || len(actionID) > MaxActionIDLen || cleanString(actionID, MaxActionIDLen) != actionID {
		return nil, false, invalidf("action_id is required (<= %d printable characters)", MaxActionIDLen)
	}
	if !slices.Contains(core.NotificationActions, in.Action) {
		return nil, false, invalidf("action %q is not allowed", in.Action)
	}
	// Serialized so that two concurrent submissions cannot both pass the
	// one-action-per-agent check below.
	s.mu.Lock()
	defer s.mu.Unlock()
	a, n, err := s.agentNotification(ctx, agentID, notificationID)
	if err != nil {
		return nil, false, err
	}
	if prev, err := s.cfg.Store.GetNotificationAction(ctx, actionID); err == nil {
		return s.duplicateAction(prev, a, n)
	} else if !errors.Is(err, core.ErrNotFound) {
		return nil, false, err
	}
	// One action per notification and agent: a later submission (any
	// action_id) is answered with the recorded one, idempotently.
	if prev, err := s.agentActionFor(ctx, n.ID, a.ID); err != nil {
		return nil, false, err
	} else if prev != nil {
		return prev, true, nil
	}
	now := s.now()
	act := &core.NotificationAction{
		ActionID:       actionID,
		NotificationID: n.ID,
		DeviceID:       a.DeviceID,
		AgentID:        a.ID,
		Platform:       a.Platform,
		Action:         in.Action,
		Mode:           n.Mode,
		ReceivedAt:     now,
	}
	if err := s.cfg.Store.AddNotificationAction(ctx, act); err != nil {
		if errors.Is(err, core.ErrConflict) {
			prev, gerr := s.cfg.Store.GetNotificationAction(ctx, actionID)
			if gerr != nil {
				return nil, false, err
			}
			return s.duplicateAction(prev, a, n)
		}
		return nil, false, err
	}
	n.Status = core.NotificationAcknowledged
	n.Action = in.Action
	n.AcknowledgedAt = &now
	if n.DeliveredAt == nil {
		n.DeliveredAt = &now
	}
	if err := s.cfg.Store.UpdateNotification(ctx, n); err != nil {
		s.cfg.Log.Warn("agentapi: update notification after action", "notification", n.ID, "err", err)
	}
	return act, false, nil
}

// agentActionFor returns the action agentID recorded for notificationID, or nil.
func (s *Service) agentActionFor(ctx context.Context, notificationID, agentID string) (*core.NotificationAction, error) {
	for off := 0; ; off += core.MaxPageLimit {
		list, err := s.cfg.Store.ListNotificationActions(ctx, core.NotificationActionFilter{NotificationID: notificationID,
			Page: core.Page{Limit: core.MaxPageLimit, Offset: off}})
		if err != nil {
			return nil, err
		}
		for i := range list {
			if list[i].AgentID == agentID {
				return &list[i], nil
			}
		}
		if len(list) < core.MaxPageLimit {
			return nil, nil
		}
	}
}

// duplicateAction returns a stored action for a repeated ActionID. An
// ActionID already used for another notification is a conflict (it is
// never reported as a duplicate of someone else's action).
func (s *Service) duplicateAction(prev *core.NotificationAction, a *core.Agent, n *core.AgentNotification) (*core.NotificationAction, bool, error) {
	if prev.NotificationID != n.ID || prev.DeviceID != a.DeviceID {
		return nil, false, errConflict("action_id is already used")
	}
	return prev, true, nil
}

// ListActions implements core.NotificationService.
func (s *Service) ListActions(ctx context.Context, f core.NotificationActionFilter) ([]core.NotificationAction, error) {
	f.Page = f.Page.Normalize()
	return s.cfg.Store.ListNotificationActions(ctx, f)
}
