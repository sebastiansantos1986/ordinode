package mdmserver

import (
	"crypto/x509"
	"errors"
	"net/http"
	"strconv"

	"github.com/sebastiansantos1986/ordinode/internal/apple/enrollprofile"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

// Enrollment profile constants.
const (
	ProfileContentType   = "application/x-apple-aspen-config"
	profileFilename      = "enroll.mobileconfig"
	identityCommonName   = "MDM Identity"
	profileAccessRights  = 8191
	errNoTopicPlainText  = "APNs push certificate not configured"
	errBadTokenPlainText = "invalid or expired enrollment token"
)

func (s *Server) serveEnroll(w http.ResponseWriter, r *http.Request) {
	if !allowMethods(w, r, http.MethodGet, http.MethodHead) {
		return
	}
	ctx := r.Context()
	secret := r.URL.Query().Get("token")
	if secret == "" {
		http.Error(w, errBadTokenPlainText, http.StatusForbidden)
		return
	}
	if _, err := s.cfg.Enrollments.CheckToken(ctx, secret, core.PlatformMacOS); err != nil {
		if errors.Is(err, core.ErrUnauthorized) || errors.Is(err, core.ErrNotFound) || errors.Is(err, core.ErrInvalid) {
			s.log.InfoContext(ctx, "enrollment profile download refused", "remote", r.RemoteAddr)
			http.Error(w, errBadTokenPlainText, http.StatusForbidden)
			return
		}
		s.log.ErrorContext(ctx, "enrollment token check failed", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if s.cfg.Topic == "" {
		http.Error(w, errNoTopicPlainText, http.StatusServiceUnavailable)
		return
	}

	opts := enrollprofile.Options{
		Identifier:   s.cfg.ProfileIdentifier,
		Organization: s.cfg.Organization,
		ServerURL:    core.JoinURL(s.cfg.ServerURL, core.PathAppleConnect),
		CheckInURL:   core.JoinURL(s.cfg.ServerURL, core.PathAppleCheckin),
		Topic:        s.cfg.Topic,
		SCEP: enrollprofile.SCEPOptions{
			URL:        core.JoinURL(s.cfg.ServerURL, core.PathSCEP),
			Challenge:  secret,
			CommonName: identityCommonName,
		},
		AccessRights:        profileAccessRights,
		SignMessage:         true,
		CheckOutWhenRemoved: true,
	}
	caCert := s.cfg.CA.Certificate()
	if s.cfg.IncludeRootCA && caCert != nil {
		opts.RootCertificates = []*x509.Certificate{caCert}
	}
	profile, err := s.generateProfile(opts)
	if err != nil {
		s.log.ErrorContext(ctx, "generate enrollment profile", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if s.cfg.SignProfiles {
		key := s.cfg.CA.PrivateKey()
		if caCert == nil || key == nil {
			s.log.ErrorContext(ctx, "cannot sign enrollment profile: CA certificate or key unavailable")
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		signed, err := s.signProfile(profile, caCert, key, nil)
		if err != nil {
			s.log.ErrorContext(ctx, "sign enrollment profile", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		profile = signed
	}
	h := w.Header()
	h.Set("Content-Type", ProfileContentType)
	h.Set("Content-Disposition", `attachment; filename="`+profileFilename+`"`)
	h.Set("Content-Length", strconv.Itoa(len(profile)))
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(profile)
	}
}
