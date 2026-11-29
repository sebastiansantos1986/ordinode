package mdmserver

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/sebastiansantos1986/ordinode/internal/apple/commands"
	"github.com/sebastiansantos1986/ordinode/internal/core"
)

func (s *Server) serveConnect(w http.ResponseWriter, r *http.Request) {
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
	resp, err := s.parseResponse(body)
	if err != nil {
		if errors.Is(err, core.ErrNotImplemented) {
			s.log.ErrorContext(ctx, "connect: response parser unavailable", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		s.log.WarnContext(ctx, "malformed connect plist", "err", err)
		http.Error(w, "malformed plist", http.StatusBadRequest)
		return
	}
	if resp == nil || resp.Identifier() == "" {
		http.Error(w, "missing UDID", http.StatusBadRequest)
		return
	}
	d, err := s.identify(ctx, cert, resp.Identifier())
	if err != nil {
		s.writeAuthError(w, r, err)
		return
	}
	ctx = core.WithActor(ctx, "device:"+d.ID)
	log := s.log.With("device_id", d.ID, "status", resp.Status)

	if resp.UserID != "" {
		// No user-channel commands in the MVP.
		writeEmpty(w)
		return
	}

	switch resp.Status {
	case commands.StatusIdle:
		// A new session: NotNow'd commands become deliverable again.
		s.clearNotNow(d.ID)
	case "":
		http.Error(w, "missing Status", http.StatusBadRequest)
		return
	default:
		st, known := resp.CoreStatus()
		if !known {
			log.WarnContext(ctx, "unknown connect status")
			http.Error(w, "unknown Status", http.StatusBadRequest)
			return
		}
		if resp.CommandUUID == "" {
			http.Error(w, "missing CommandUUID", http.StatusBadRequest)
			return
		}
		if st == core.CommandNotNow {
			s.markNotNow(d.ID)
		}
		res := core.CommandResult{
			CommandID:    resp.CommandUUID,
			DeviceID:     d.ID,
			Status:       st,
			Raw:          body,
			ErrorMessage: resp.ErrorMessage(),
		}
		if err := s.cfg.Commands.ReportResult(ctx, res); err != nil {
			switch {
			case errors.Is(err, core.ErrNotFound), errors.Is(err, core.ErrInvalid), errors.Is(err, core.ErrConflict):
				// Unknown / foreign / stale command: log and carry on so the
				// device still gets its next command.
				log.WarnContext(ctx, "connect: result not recorded", "command_id", resp.CommandUUID, "err", err)
			default:
				log.ErrorContext(ctx, "connect: report result failed", "command_id", resp.CommandUUID, "err", err)
				http.Error(w, "internal error", http.StatusInternalServerError)
				return
			}
		} else if st == core.CommandError {
			log.InfoContext(ctx, "command failed on device", "command_id", resp.CommandUUID, "error", res.ErrorMessage)
		}
	}

	skipNotNow := resp.Status == commands.StatusNotNow || s.inNotNowSession(d.ID)
	cmd, err := s.cfg.Commands.NextForDevice(ctx, d.ID, skipNotNow)
	if err != nil {
		if errors.Is(err, core.ErrNotFound) {
			writeEmpty(w) // queue empty: ends the session
			return
		}
		log.ErrorContext(ctx, "connect: next command failed", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if cmd == nil || len(cmd.ApplePayload) == 0 {
		if cmd != nil {
			// Never deliverable: fail it so it does not block the queue.
			log.ErrorContext(ctx, "connect: queued command has no Apple payload", "command_id", cmd.ID)
			_ = s.cfg.Commands.ReportResult(ctx, core.CommandResult{
				CommandID: cmd.ID, DeviceID: d.ID, Status: core.CommandError,
				ErrorMessage: "server: command has no Apple payload",
			})
		}
		writeEmpty(w)
		return
	}
	log.DebugContext(ctx, "sending command", "command_id", cmd.ID, "type", cmd.Type)
	w.Header().Set("Content-Type", "application/xml")
	w.Header().Set("Content-Length", strconv.Itoa(len(cmd.ApplePayload)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(cmd.ApplePayload)
}
