package api

import (
	"context"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

type fakePopups struct{}

func (fakePopups) ListGroups(context.Context) ([]core.ComputerGroup, error) {
	return []core.ComputerGroup{}, nil
}
func (fakePopups) GetGroup(_ context.Context, id string) (*core.ComputerGroup, error) {
	return &core.ComputerGroup{ID: id}, nil
}
func (fakePopups) SaveGroup(_ context.Context, g core.ComputerGroup) (*core.ComputerGroup, error) {
	return &g, nil
}
func (fakePopups) DeleteGroup(context.Context, string) error { return nil }
func (fakePopups) GroupMembers(context.Context, string) ([]core.GroupMember, error) {
	return []core.GroupMember{}, nil
}
func (fakePopups) ListRules(context.Context) ([]core.PopupRule, error) {
	return []core.PopupRule{}, nil
}
func (fakePopups) SaveRule(_ context.Context, r core.PopupRule) (*core.PopupRule, error) {
	return &r, nil
}
func (fakePopups) DeleteRule(context.Context, string) error { return nil }
func (fakePopups) Preview(context.Context, core.PopupRule) (*core.PopupPreview, error) {
	return &core.PopupPreview{}, nil
}
func (fakePopups) SendNow(context.Context, core.PopupRule) (*core.PopupSendResult, error) {
	return &core.PopupSendResult{}, nil
}
func (fakePopups) Evaluate(context.Context) error { return nil }

func (fakePopups) ListIcons(context.Context) ([]core.PopupIcon, error) {
	return []core.PopupIcon{}, nil
}
func (fakePopups) AddIcon(_ context.Context, r core.AddPopupIconRequest) (*core.PopupIcon, error) {
	return &core.PopupIcon{Name: r.Name}, nil
}
func (fakePopups) DeleteIcon(context.Context, string) error { return nil }
func (fakePopups) IconImage(context.Context, string) ([]byte, string, error) {
	return nil, "", core.ErrNotFound
}
