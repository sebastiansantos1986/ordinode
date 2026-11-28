package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

type profileService struct{ *base }

// windowsProfileFormats are the Meta Format values accepted in ProfileItem.
var windowsProfileFormats = map[string]bool{
	"int": true, "chr": true, "bool": true, "b64": true, "xml": true,
	"bin": true, "float": true, "date": true, "time": true, "null": true, "node": true,
}

// windowsProfileRoots are the LocURI prefixes accepted in ProfileItem.
var windowsProfileRoots = []string{"./Device/", "./User/", "./Vendor/"}

// validateProfileContent does the platform-independent checks and copies
// the content of in into p (only the field relevant to p.Platform).
func validateProfileContent(p *Profile, in ProfileInput, requireContent bool) error {
	switch p.Platform {
	case PlatformMacOS:
		if len(in.MobileConfig) == 0 {
			if requireContent {
				return fmt.Errorf("profile: mobileconfig required: %w", ErrInvalid)
			}
			return nil
		}
		p.MobileConfig = append([]byte(nil), in.MobileConfig...)
		p.WindowsItems = nil
	case PlatformWindows:
		if len(in.WindowsItems) == 0 {
			if requireContent {
				return fmt.Errorf("profile: windows_items required: %w", ErrInvalid)
			}
			return nil
		}
		items := make([]ProfileItem, len(in.WindowsItems))
		for i, it := range in.WindowsItems {
			it.LocURI = strings.TrimSpace(it.LocURI)
			ok := false
			for _, root := range windowsProfileRoots {
				if strings.HasPrefix(it.LocURI, root) && len(it.LocURI) > len(root) {
					ok = true
				}
			}
			if !ok {
				return fmt.Errorf("profile: windows_items[%d]: loc_uri %q must start with ./Device/, ./User/ or ./Vendor/: %w", i, it.LocURI, ErrInvalid)
			}
			if !windowsProfileFormats[it.Format] {
				return fmt.Errorf("profile: windows_items[%d]: unknown format %q: %w", i, it.Format, ErrInvalid)
			}
			switch it.Verb {
			case "":
				it.Verb = VerbReplace
			case VerbReplace, VerbAdd:
			default:
				return fmt.Errorf("profile: windows_items[%d]: verb must be Replace or Add: %w", i, ErrInvalid)
			}
			items[i] = it
		}
		p.WindowsItems = items
		p.MobileConfig = nil
	default:
		return fmt.Errorf("profile: unknown platform %q: %w", p.Platform, ErrInvalid)
	}
	return nil
}

// Create implements ProfileService.
func (s *profileService) Create(ctx context.Context, in ProfileInput) (*Profile, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, fmt.Errorf("profile: name required: %w", ErrInvalid)
	}
	if !in.Platform.Valid() {
		return nil, fmt.Errorf("profile: unknown platform %q: %w", in.Platform, ErrInvalid)
	}
	pc := s.platforms[in.Platform]
	if pc == nil {
		return nil, fmt.Errorf("profile: platform %q not configured: %w", in.Platform, ErrInvalid)
	}
	now := s.now()
	p := &Profile{
		ID:          s.newID(),
		Name:        name,
		Description: in.Description,
		Platform:    in.Platform,
		Version:     1,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := validateProfileContent(p, in, true); err != nil {
		return nil, err
	}
	if err := pc.ValidateProfile(p); err != nil {
		return nil, wrapInvalid("profile: validate", err)
	}
	// ValidateProfile may only normalize content.
	p.Name, p.Platform, p.Version, p.CreatedAt, p.UpdatedAt = name, in.Platform, 1, now, now
	if err := s.store.CreateProfile(ctx, p); err != nil {
		return nil, fmt.Errorf("profile: create: %w", err)
	}
	s.audit(ctx, "profile.created", "profile", p.ID, map[string]string{
		"name": p.Name, "platform": string(p.Platform), "identifier": p.Identifier,
	})
	return p, nil
}

// Get implements ProfileService.
func (s *profileService) Get(ctx context.Context, id string) (*Profile, error) {
	return s.store.GetProfile(ctx, id)
}

// List implements ProfileService.
func (s *profileService) List(ctx context.Context, f ProfileFilter) ([]Profile, error) {
	if f.Platform != "" && !f.Platform.Valid() {
		return nil, fmt.Errorf("profile: unknown platform %q: %w", f.Platform, ErrInvalid)
	}
	f.Page = f.Page.Normalize()
	return s.store.ListProfiles(ctx, f)
}

// Update implements ProfileService. Omitted content (empty mobileconfig /
// windows_items) keeps the stored content.
func (s *profileService) Update(ctx context.Context, id string, in ProfileInput) (*Profile, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" {
		return nil, fmt.Errorf("profile: name required: %w", ErrInvalid)
	}
	unlock := s.locks.lock("profile:" + id)
	defer unlock()
	p, err := s.store.GetProfile(ctx, id)
	if err != nil {
		return nil, err
	}
	pc := s.platforms[p.Platform]
	if pc == nil {
		return nil, fmt.Errorf("profile: platform %q not configured: %w", p.Platform, ErrInvalid)
	}
	p.Name = name
	p.Description = in.Description
	if err := validateProfileContent(p, in, false); err != nil {
		return nil, err
	}
	if err := pc.ValidateProfile(p); err != nil {
		return nil, wrapInvalid("profile: validate", err)
	}
	p.ID = id
	p.Version++
	p.UpdatedAt = s.now()
	if err := s.store.UpdateProfile(ctx, p); err != nil {
		return nil, fmt.Errorf("profile: update: %w", err)
	}
	s.audit(ctx, "profile.updated", "profile", p.ID, map[string]string{
		"name": p.Name, "version": fmt.Sprint(p.Version),
	})
	s.fanOut(ctx, p, true)
	return p, nil
}

// fanOut queues InstallProfile (install=true) or RemoveProfile for every
// enrolled device assigned to p, then notifies those devices.
func (s *profileService) fanOut(ctx context.Context, p *Profile, install bool) {
	as, err := s.store.ListAssignments(ctx, AssignmentFilter{ProfileID: p.ID})
	if err != nil {
		s.log.Warn("profile fan-out: assignments not listed", "profile_id", p.ID, "err", err)
		return
	}
	for _, a := range as {
		if dev := s.queueForDevice(ctx, p, a.DeviceID, install); dev != nil {
			s.notify(ctx, dev)
		}
	}
}

// queueForDevice queues the install/remove command of p for one device if
// it is enrolled and returns the device when a command was queued.
func (s *profileService) queueForDevice(ctx context.Context, p *Profile, deviceID string, install bool) *Device {
	unlock := s.locks.lock(deviceLockKey(deviceID))
	defer unlock()
	dev, err := s.store.GetDevice(ctx, deviceID)
	if err != nil {
		s.log.Warn("profile: device not loaded", "device_id", deviceID, "err", err)
		return nil
	}
	if dev.Status != DeviceStatusEnrolled {
		return nil
	}
	t := CommandRemoveProfile
	if install {
		t = CommandInstallProfile
	}
	if !supports(s.platforms[dev.Platform], t) {
		return nil
	}
	if install {
		_, err = s.queueProfileInstall(ctx, dev, p)
	} else {
		_, err = s.queueProfileRemove(ctx, dev, p)
	}
	if err != nil {
		s.log.Warn("profile command not queued", "device_id", deviceID, "profile_id", p.ID, "install", install, "err", err)
		return nil
	}
	return dev
}

// Delete implements ProfileService.
func (s *profileService) Delete(ctx context.Context, id string) error {
	unlock := s.locks.lock("profile:" + id)
	defer unlock()
	p, err := s.store.GetProfile(ctx, id)
	if err != nil {
		return err
	}
	s.fanOut(ctx, p, false)
	if err := s.store.DeleteProfile(ctx, id); err != nil {
		return fmt.Errorf("profile: delete: %w", err)
	}
	s.audit(ctx, "profile.deleted", "profile", id, map[string]string{"name": p.Name})
	return nil
}

// Assign implements ProfileService.
func (s *profileService) Assign(ctx context.Context, profileID, deviceID string) (*Assignment, error) {
	unlockProfile := s.locks.lock("profile:" + profileID)
	defer unlockProfile()
	p, err := s.store.GetProfile(ctx, profileID)
	if err != nil {
		return nil, err
	}
	unlock := s.locks.lock(deviceLockKey(deviceID))
	dev, err := s.store.GetDevice(ctx, deviceID)
	if err != nil {
		unlock()
		return nil, err
	}
	if p.Platform != dev.Platform {
		unlock()
		return nil, fmt.Errorf("profile: %s profile cannot be assigned to %s device: %w", p.Platform, dev.Platform, ErrInvalid)
	}
	now := s.now()
	a := &Assignment{
		ProfileID: profileID,
		DeviceID:  deviceID,
		Status:    AssignmentPending,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := s.store.CreateAssignment(ctx, a); err != nil {
		unlock()
		return nil, fmt.Errorf("profile: assign: %w", err)
	}
	s.audit(ctx, "profile.assigned", "profile", profileID, map[string]string{"device_id": deviceID})
	queued := false
	if dev.Status == DeviceStatusEnrolled && supports(s.platforms[dev.Platform], CommandInstallProfile) {
		if _, err := s.queueProfileInstall(ctx, dev, p); err != nil {
			s.log.Warn("profile: install not queued", "device_id", deviceID, "profile_id", profileID, "err", err)
		} else {
			queued = true
		}
	}
	if got, err := s.store.GetAssignment(ctx, profileID, deviceID); err == nil {
		a = got
	}
	unlock()
	if queued {
		s.notify(ctx, dev)
	}
	return a, nil
}

// Unassign implements ProfileService.
func (s *profileService) Unassign(ctx context.Context, profileID, deviceID string) error {
	unlockProfile := s.locks.lock("profile:" + profileID)
	defer unlockProfile()
	unlock := s.locks.lock(deviceLockKey(deviceID))
	if _, err := s.store.GetAssignment(ctx, profileID, deviceID); err != nil {
		unlock()
		return err
	}
	if err := s.store.DeleteAssignment(ctx, profileID, deviceID); err != nil {
		unlock()
		return fmt.Errorf("profile: unassign: %w", err)
	}
	s.audit(ctx, "profile.unassigned", "profile", profileID, map[string]string{"device_id": deviceID})
	var notifyDev *Device
	dev, derr := s.store.GetDevice(ctx, deviceID)
	p, perr := s.store.GetProfile(ctx, profileID)
	if derr == nil && perr == nil && dev.Status == DeviceStatusEnrolled &&
		supports(s.platforms[dev.Platform], CommandRemoveProfile) {
		if _, err := s.queueProfileRemove(ctx, dev, p); err != nil {
			s.log.Warn("profile: remove not queued", "device_id", deviceID, "profile_id", profileID, "err", err)
		} else {
			notifyDev = dev
		}
	} else if derr != nil && !errors.Is(derr, ErrNotFound) {
		s.log.Warn("profile: device not loaded", "device_id", deviceID, "err", derr)
	}
	unlock()
	s.notify(ctx, notifyDev)
	return nil
}

// ListAssignments implements ProfileService.
func (s *profileService) ListAssignments(ctx context.Context, f AssignmentFilter) ([]Assignment, error) {
	return s.store.ListAssignments(ctx, f)
}
