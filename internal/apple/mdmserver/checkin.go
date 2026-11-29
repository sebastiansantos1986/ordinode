package mdmserver

import (
	"crypto/x509"
	"net/http"

	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Check-in MessageType values (Apple Device Management "Check-in").
const (
	MessageAuthenticate          = "Authenticate"
	MessageTokenUpdate           = "TokenUpdate"
	MessageCheckOut              = "CheckOut"
	MessageUserAuthenticate      = "UserAuthenticate"
	MessageSetBootstrapToken     = "SetBootstrapToken"
	MessageGetBootstrapToken     = "GetBootstrapToken"
	MessageDeclarativeManagement = "DeclarativeManagement"
)

// emptyDictPlist is the GetBootstrapToken answer when no token is stored.
const emptyDictPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict/>
</plist>
`

// checkinMessage is the union of the check-in message keys we use. Field
// names equal the plist keys.
type checkinMessage struct {
	MessageType           string `plist:"MessageType"`
	UDID                  string `plist:"UDID,omitempty"`
	EnrollmentID          string `plist:"EnrollmentID,omitempty"`
	Topic                 string `plist:"Topic,omitempty"`
	SerialNumber          string `plist:"SerialNumber,omitempty"`
	Model                 string `plist:"Model,omitempty"`
	ModelName             string `plist:"ModelName,omitempty"`
	ProductName           string `plist:"ProductName,omitempty"`
	OSVersion             string `plist:"OSVersion,omitempty"`
	BuildVersion          string `plist:"BuildVersion,omitempty"`
	DeviceName            string `plist:"DeviceName,omitempty"`
	IMEI                  string `plist:"IMEI,omitempty"`
	MEID                  string `plist:"MEID,omitempty"`
	Token                 []byte `plist:"Token,omitempty"`
	PushMagic             string `plist:"PushMagic,omitempty"`
	UnlockToken           []byte `plist:"UnlockToken,omitempty"`
	AwaitingConfiguration bool   `plist:"AwaitingConfiguration,omitempty"`
	UserID                string `plist:"UserID,omitempty"`
}

func (m *checkinMessage) identifier() string {
	if m.UDID != "" {
		return m.UDID
	}
	return m.EnrollmentID
}

func (m *checkinMessage) authenticate() core.AppleAuthenticate {
	return core.AppleAuthenticate{
		UDID:         m.UDID,
		EnrollmentID: m.EnrollmentID,
		Topic:        m.Topic,
		SerialNumber: m.SerialNumber,
		Model:        m.Model,
		ModelName:    m.ModelName,
		ProductName:  m.ProductName,
		OSVersion:    m.OSVersion,
		BuildVersion: m.BuildVersion,
		DeviceName:   m.DeviceName,
		IMEI:         m.IMEI,
		MEID:         m.MEID,
	}
}

func (m *checkinMessage) tokenUpdate() core.AppleTokenUpdate {
	tu := core.AppleTokenUpdate{
		Topic:                 m.Topic,
		Token:                 m.Token,
		PushMagic:             m.PushMagic,
		AwaitingConfiguration: m.AwaitingConfiguration,
	}
	if len(m.UnlockToken) > 0 {
		tu.UnlockToken = m.UnlockToken
	}
	return tu
}

func (s *Server) serveCheckin(w http.ResponseWriter, r *http.Request) {
	if !allowMethods(w, r, http.MethodPut, http.MethodPost) {
		return
	}
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	cert, err := s.requestCertificate(ctx, r, body)
	if err != nil {
		s.writeAuthError(w, r, err)
		return
	}
	var msg checkinMessage
	if err := s.decodePlist(body, &msg); err != nil {
		s.log.WarnContext(ctx, "malformed check-in plist", "err", err)
		http.Error(w, "malformed plist", http.StatusBadRequest)
		return
	}
	log := s.log.With("message_type", msg.MessageType, "identifier", msg.identifier())

	switch msg.MessageType {
	case MessageAuthenticate:
		if msg.identifier() == "" {
			http.Error(w, "missing UDID", http.StatusBadRequest)
			return
		}
		if msg.UserID != "" {
			// Authenticate is device-channel only; tolerate and ignore.
			writeEmpty(w)
			return
		}
		if !s.checkTopic(w, r, &msg) {
			return
		}
		d, err := s.cfg.Enrollments.AppleAuthenticate(ctx, msg.authenticate(), cert)
		if err != nil {
			s.serviceError(w, r, "Authenticate", err)
			return
		}
		if d != nil {
			log.InfoContext(ctx, "device authenticated", "device_id", d.ID)
		}
		writeEmpty(w)

	case MessageTokenUpdate:
		d, ok := s.identifyCheckin(w, r, cert, &msg)
		if !ok {
			return
		}
		ctx = core.WithActor(ctx, "device:"+d.ID)
		if msg.UserID != "" {
			// User channel is not supported: acknowledge and ignore.
			log.DebugContext(ctx, "ignoring user-channel TokenUpdate", "device_id", d.ID)
			writeEmpty(w)
			return
		}
		if !s.checkTopic(w, r, &msg) {
			return
		}
		if len(msg.Token) == 0 || msg.PushMagic == "" {
			http.Error(w, "TokenUpdate requires Token and PushMagic", http.StatusBadRequest)
			return
		}
		if err := s.cfg.Enrollments.AppleTokenUpdate(ctx, d.ID, msg.tokenUpdate()); err != nil {
			s.serviceError(w, r, "TokenUpdate", err)
			return
		}
		log.InfoContext(ctx, "token update stored", "device_id", d.ID)
		writeEmpty(w)

	case MessageCheckOut:
		d, ok := s.identifyCheckin(w, r, cert, &msg)
		if !ok {
			return
		}
		ctx = core.WithActor(ctx, "device:"+d.ID)
		if msg.UserID != "" {
			writeEmpty(w)
			return
		}
		if err := s.cfg.Enrollments.AppleCheckOut(ctx, d.ID); err != nil {
			s.serviceError(w, r, "CheckOut", err)
			return
		}
		s.clearNotNow(d.ID)
		log.InfoContext(ctx, "device checked out", "device_id", d.ID)
		writeEmpty(w)

	case MessageUserAuthenticate:
		// Apple: answering 410 tells the device not to set up the user channel.
		http.Error(w, "user channel not supported", http.StatusGone)

	case MessageSetBootstrapToken:
		if _, ok := s.identifyCheckin(w, r, cert, &msg); !ok {
			return
		}
		writeEmpty(w) // not stored in the MVP

	case MessageGetBootstrapToken:
		if _, ok := s.identifyCheckin(w, r, cert, &msg); !ok {
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(emptyDictPlist))

	case MessageDeclarativeManagement:
		http.Error(w, "declarative management not supported", http.StatusNotFound)

	case "":
		http.Error(w, "missing MessageType", http.StatusBadRequest)

	default:
		log.WarnContext(ctx, "unsupported check-in message")
		http.Error(w, "unsupported MessageType", http.StatusBadRequest)
	}
}

// checkTopic rejects (400) a device-channel Authenticate / TokenUpdate whose
// Topic differs from the server's push certificate topic. A device enrolled
// with our profile always reports our topic; anything else is either a
// forged message or an enrollment for a different push certificate. (Pushes
// always use the server's topic regardless, see apns.Client.)
func (s *Server) checkTopic(w http.ResponseWriter, r *http.Request, msg *checkinMessage) bool {
	if s.cfg.Topic == "" || msg.Topic == "" || msg.Topic == s.cfg.Topic {
		return true
	}
	s.log.WarnContext(r.Context(), "check-in topic differs from push certificate topic",
		"message_type", msg.MessageType, "device_topic", msg.Topic, "topic", s.cfg.Topic)
	http.Error(w, "topic does not match the server push topic", http.StatusBadRequest)
	return false
}

// identifyCheckin runs Devices.Identify for a non-Authenticate check-in.
func (s *Server) identifyCheckin(w http.ResponseWriter, r *http.Request, cert *x509.Certificate, msg *checkinMessage) (*core.Device, bool) {
	id := msg.identifier()
	if id == "" {
		http.Error(w, "missing UDID", http.StatusBadRequest)
		return nil, false
	}
	d, err := s.identify(r.Context(), cert, id)
	if err != nil {
		s.writeAuthError(w, r, err)
		return nil, false
	}
	return d, true
}

func (s *Server) serviceError(w http.ResponseWriter, r *http.Request, op string, err error) {
	code := statusForServiceError(err)
	if code >= 500 {
		s.log.ErrorContext(r.Context(), "check-in failed", "op", op, "err", err)
	} else {
		s.log.WarnContext(r.Context(), "check-in rejected", "op", op, "status", code, "err", err)
	}
	http.Error(w, http.StatusText(code), code)
}
