package omadm

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sebastiansantos1986/ordinode/internal/core"
	"github.com/sebastiansantos1986/ordinode/internal/identity"
	"github.com/sebastiansantos1986/ordinode/internal/pki"
)

// Config configures the management endpoint.
type Config struct {
	Devices  core.DeviceService  // required
	Commands core.CommandService // required
	CA       pki.CA              // required
	// ClientCerts extracts the device certificate (mTLS or proxy header).
	ClientCerts identity.Extractor
	// ServerURL is the external base URL (required).
	ServerURL string
	// MaxCommandsPerMessage bounds commands (not ops) per response (default 10).
	MaxCommandsPerMessage int
	// SessionTTL for in-memory session state (default 10m).
	SessionTTL time.Duration
	Clock      core.Clock   // nil -> core.SystemClock{}
	Log        *slog.Logger // nil -> slog.Default()
}

// Server is the OMA-DM handler.
type Server struct {
	cfg       Config
	serverURI string
	sessions  *sessionStore
}

const (
	defaultMaxCommands = 10
	defaultSessionTTL  = 10 * time.Minute
	maxRequestBytes    = 4 << 20
	// defaultMaxMsgSize applies when the client does not announce MaxMsgSize.
	defaultMaxMsgSize = 512 << 10
	minMaxMsgSize     = 4 << 10
	// maxMaxMsgSize caps the client-announced MaxMsgSize.
	maxMaxMsgSize = maxRequestBytes
	// maxCachedResponse: larger responses are not kept for replay.
	maxCachedResponse = 128 << 10
)

// New validates cfg and returns a Server.
func New(cfg Config) (*Server, error) {
	switch {
	case cfg.Devices == nil:
		return nil, fmt.Errorf("omadm: Devices is required: %w", core.ErrInvalid)
	case cfg.Commands == nil:
		return nil, fmt.Errorf("omadm: Commands is required: %w", core.ErrInvalid)
	case cfg.CA == nil:
		return nil, fmt.Errorf("omadm: CA is required: %w", core.ErrInvalid)
	case strings.TrimSpace(cfg.ServerURL) == "":
		return nil, fmt.Errorf("omadm: ServerURL is required: %w", core.ErrInvalid)
	}
	if cfg.MaxCommandsPerMessage <= 0 {
		cfg.MaxCommandsPerMessage = defaultMaxCommands
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = defaultSessionTTL
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	return &Server{
		cfg:       cfg,
		serverURI: core.JoinURL(cfg.ServerURL, core.PathWindowsManagement),
		sessions:  newSessionStore(cfg.SessionTTL),
	}, nil
}

// Register mounts the server at core.PathWindowsManagement.
func (s *Server) Register(mux *http.ServeMux) {
	mux.Handle(core.PathWindowsManagement, s)
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()
	log := s.cfg.Log.With("component", "omadm", "remote", r.RemoteAddr)

	// 1. Identity.
	cert, err := s.cfg.ClientCerts.ClientCert(r)
	if err != nil {
		log.Info("omadm: no client certificate", "err", err)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if err := s.cfg.CA.Verify(ctx, cert); err != nil {
		log.Info("omadm: client certificate rejected", "err", err, "subject", cert.Subject.String())
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	fp := core.CertFingerprint(cert.Raw)

	// 2. Device binding by certificate alone, BEFORE the body is parsed, so
	// an orphan/unbound certificate never reaches the SyncML parser.
	dev, err := s.cfg.Devices.Identify(ctx, core.PlatformWindows, fp, "")
	if err != nil {
		if errors.Is(err, core.ErrUnauthorized) || errors.Is(err, core.ErrNotFound) {
			log.Info("omadm: device identification failed", "err", err)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		log.Error("omadm: identify", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	if ct := strings.ToLower(r.Header.Get("Content-Type")); strings.Contains(ct, "wbxml") {
		http.Error(w, "WBXML is not supported", http.StatusUnsupportedMediaType)
		return
	}

	// 3. Parse.
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes+1))
	if err != nil {
		http.Error(w, "cannot read body", http.StatusBadRequest)
		return
	}
	if len(body) > maxRequestBytes {
		http.Error(w, "message too large", http.StatusRequestEntityTooLarge)
		return
	}
	msg, err := ParseSyncML(body)
	if err != nil {
		log.Info("omadm: malformed SyncML", "device", dev.ID, "err", err)
		code := http.StatusBadRequest
		if errors.Is(err, ErrTooComplex) {
			code = http.StatusRequestEntityTooLarge
		}
		http.Error(w, err.Error(), code)
		return
	}

	// 4. The SyncHdr Source (DeviceID) must be the device the cert is bound to.
	devID := msg.SyncHdr.Source.LocURI
	if !strings.EqualFold(devID, dev.Identifier) {
		log.Info("omadm: SyncHdr Source does not match the certificate's device", "device", dev.ID, "device_id", devID)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	ctx = core.WithActor(ctx, "device:"+dev.ID)
	log = log.With("device", dev.ID, "session", msg.SyncHdr.SessionID, "msg", msg.SyncHdr.MsgID)

	// 5. Session (one live session per device; requests of a device are
	// serialized).
	now := s.cfg.Clock.Now()
	sess, isNew, release := s.sessions.acquire(dev.ID, msg.SyncHdr.SessionID, msg.SyncHdr.MsgID == "1", now)
	defer release()
	hash := sha256.Sum256(body)
	if !isNew {
		retransmit := msg.SyncHdr.MsgID == sess.lastClientMsgID && hash == sess.lastClientHash
		switch {
		case sess.ended && msg.SyncHdr.MsgID == "1":
			// A new session that reuses the SessionID of an ended one.
			log.Debug("omadm: ended session reused, starting over")
			sess.reset()
		case retransmit && sess.lastResponse != nil:
			log.Debug("omadm: retransmitted message, replaying response")
			writeSyncML(w, sess.lastResponse)
			return
		case msg.SyncHdr.MsgID == "1":
			log.Debug("omadm: session restarted")
			sess.reset()
		}
	}

	resp, err := s.handle(ctx, log, dev, sess, msg)
	if err != nil {
		log.Error("omadm: handling message", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sess.lastClientMsgID, sess.lastClientHash, sess.lastResponse = msg.SyncHdr.MsgID, hash, resp
	if len(resp) > maxCachedResponse {
		sess.lastResponse = nil // too big to keep; a retransmission is re-processed
	}
	writeSyncML(w, resp)
}

func writeSyncML(w http.ResponseWriter, b []byte) {
	w.Header().Set("Content-Type", ContentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(b)
}

func statusFor(c *Command, msgRef, cmdID string, code int) Command {
	st := Command{Name: ElemStatus, CmdID: cmdID, MsgRef: msgRef, CmdRef: c.CmdID, Cmd: c.Name,
		Data: strconv.Itoa(code), HasData: true}
	for _, it := range c.Items {
		if it.Target != nil && it.Target.LocURI != "" && c.Name != ElemAlert && c.Name != ElemResults {
			st.TargetRef = append(st.TargetRef, it.Target.LocURI)
		}
	}
	return st
}

// handle processes one client message and returns the encoded response.
func (s *Server) handle(ctx context.Context, log *slog.Logger, dev *core.Device, sess *session, msg *SyncML) ([]byte, error) {
	hdr := &msg.SyncHdr
	prevServerMsgID := strconv.Itoa(sess.nextMsgID - 1)
	out := &SyncML{
		Xmlns: SyncMLNamespace,
		SyncHdr: SyncHdr{
			VerDTD: VerDTD, VerProto: VerProto,
			SessionID: hdr.SessionID, MsgID: sess.takeMsgID(),
			Target: &LocRef{LocURI: hdr.Source.LocURI},
			Source: &LocRef{LocURI: s.serverURI},
		},
	}
	cmdID := 0
	next := func() string { cmdID++; return strconv.Itoa(cmdID) }

	// a. Status for SyncHdr.
	hdrCode := StatusOK
	if hdr.Cred != nil {
		hdrCode = StatusAuthAccepted
	}
	hs := Command{Name: ElemStatus, CmdID: next(), MsgRef: hdr.MsgID, CmdRef: "0", Cmd: "SyncHdr",
		Data: strconv.Itoa(hdrCode), HasData: true}
	if hdr.Target != nil && hdr.Target.LocURI != "" {
		hs.TargetRef = []string{hdr.Target.LocURI}
	}
	hs.SourceRef = []string{hdr.Source.LocURI}
	body := []Command{hs}

	// b-d. Walk the client's commands.
	var unenroll, abort bool
	touched := map[string]bool{}
	devInfo := map[string]string{}
	var walk func(cmds []Command)
	walk = func(cmds []Command) {
		for i := range cmds {
			c := &cmds[i]
			code := StatusOK
			switch c.Name {
			case ElemStatus:
				s.applyStatus(log, sess, c, prevServerMsgID, touched)
				continue // never acknowledged
			case ElemResults:
				s.applyResults(sess, c, prevServerMsgID, touched)
			case ElemAlert:
				switch c.Data {
				case AlertClientInitiated, AlertServerInitiated, AlertClientEvent, AlertNextMessage:
				case AlertSessionAbort:
					abort = true
				case AlertGeneric:
					for _, t := range c.itemMetaTypes() {
						if strings.EqualFold(t, UnenrollAlertType) {
							unenroll = true
						}
					}
					log.Debug("omadm: generic alert", "types", c.itemMetaTypes(), "data", c.firstItemData())
				default:
					log.Debug("omadm: unhandled alert", "code", c.Data)
				}
			case ElemReplace, ElemAdd, ElemGet, ElemExec, ElemDelete, ElemCopy:
				for _, it := range c.Items {
					if it.Source != nil && it.Data != nil {
						log.Debug("omadm: client "+c.Name, "uri", it.Source.LocURI, "data", it.Data.Value)
						if (c.Name == ElemReplace || c.Name == ElemAdd) && strings.HasPrefix(it.Source.LocURI, "./DevInfo/") && len(devInfo) < 32 {
							devInfo[it.Source.LocURI] = it.Data.Value
						}
					}
				}
			case ElemAtomic, ElemSequence:
				body = append(body, statusFor(c, hdr.MsgID, next(), code))
				walk(c.Nested)
				continue
			default:
				code = StatusOptionalNotSupported
			}
			body = append(body, statusFor(c, hdr.MsgID, next(), code))
		}
	}
	walk(msg.SyncBody.Commands)

	if u, ok := s.cfg.Devices.(core.WindowsDevInfoUpdater); ok && len(devInfo) > 0 {
		if err := u.UpdateWindowsDevInfo(ctx, dev.ID, devInfo); err != nil {
			log.Warn("omadm: storing DevInfo", "err", err)
		}
	}

	// Report commands whose every op now has a status (in queue order).
	s.reportCompleted(ctx, log, dev, sess, touched)

	end := false
	switch {
	case unenroll:
		log.Info("omadm: unenroll alert received")
		if err := s.cfg.Devices.Unenroll(ctx, dev.ID, "unenroll_alert"); err != nil {
			log.Error("omadm: unenroll", "err", err)
		}
		end = true
	case abort:
		log.Info("omadm: session aborted by device")
		end = true
	case !msg.SyncBody.Final:
		// Client package continues in its next message: ask for it, no Final.
		body = append(body, Command{Name: ElemAlert, CmdID: next(), Data: AlertNextMessage, HasData: true,
			Items: []Item{{Target: &LocRef{LocURI: hdr.Source.LocURI}, Source: &LocRef{LocURI: s.serverURI}}}})
		out.SyncBody = SyncBody{Commands: body}
		return out.Marshal()
	default:
		if n := maxMsgSize(hdr); n > 0 {
			sess.maxMsgSize = n // remembered for later messages of the session
		}
		limit := sess.maxMsgSize
		if limit <= 0 {
			limit = defaultMaxMsgSize
		}
		added, err := s.appendCommands(ctx, log, dev, sess, out, &body, next, &cmdID, limit)
		if err != nil {
			return nil, err
		}
		end = added == 0
	}
	if end {
		// Only Status elements in this message: the device ends the session.
		// Unanswered commands stay "sent" in core and are re-delivered later.
		sess.refs = map[string]opRef{}
		sess.commands = map[string]*inflight{}
		sess.ended = true
	}
	out.SyncBody = SyncBody{Commands: body, Final: true}
	return out.Marshal()
}

// maxMsgSize returns the MaxMsgSize announced in h, or 0.
func maxMsgSize(h *SyncHdr) int {
	if h.Meta != nil && h.Meta.MaxMsgSize != "" {
		if n, err := strconv.Atoi(h.Meta.MaxMsgSize); err == nil && n > 0 {
			if n < minMaxMsgSize {
				return minMaxMsgSize
			}
			if n > maxMaxMsgSize {
				return maxMaxMsgSize
			}
			return n
		}
	}
	return 0
}

func parseCode(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 500
	}
	return n
}

func (s *Server) lookup(sess *session, c *Command, prevServerMsgID string) (*inflight, int, bool) {
	msgRef := c.MsgRef
	if msgRef == "" {
		msgRef = prevServerMsgID
	}
	ref, ok := sess.refs[refKey(msgRef, c.CmdRef)]
	if !ok {
		return nil, 0, false
	}
	f, ok := sess.commands[ref.commandID]
	if !ok || ref.op >= len(f.results) {
		return nil, 0, false
	}
	return f, ref.op, true
}

func (s *Server) applyStatus(log *slog.Logger, sess *session, c *Command, prev string, touched map[string]bool) {
	if c.CmdRef == "0" || strings.EqualFold(c.Cmd, "SyncHdr") {
		if code := parseCode(c.Data); code >= 300 {
			log.Warn("omadm: device rejected our SyncHdr", "code", code)
		}
		return
	}
	f, op, ok := s.lookup(sess, c, prev)
	if !ok {
		log.Debug("omadm: status for unknown command", "msgref", c.MsgRef, "cmdref", c.CmdRef, "cmd", c.Cmd)
		return
	}
	f.results[op].Status = parseCode(c.Data)
	f.hasStatus[op] = true
	touched[f.cmd.ID] = true
}

func (s *Server) applyResults(sess *session, c *Command, prev string, touched map[string]bool) {
	f, op, ok := s.lookup(sess, c, prev)
	if !ok || len(c.Items) == 0 {
		return
	}
	want := f.cmd.WindowsOps[op].LocURI
	it := c.Items[0]
	for _, cand := range c.Items {
		if cand.Source != nil && strings.EqualFold(cand.Source.LocURI, want) {
			it = cand
			break
		}
	}
	r := &f.results[op]
	if it.Data != nil {
		r.Data = it.Data.Value
	}
	switch {
	case it.Meta != nil && it.Meta.Format != "":
		r.Format = it.Meta.Format
	case c.Meta != nil && c.Meta.Format != "":
		r.Format = c.Meta.Format
	}
	f.hasResult[op] = true
	touched[f.cmd.ID] = true
}

// lenientGets reports whether 404/405/406 on a Get count as success.
func lenientGets(t core.CommandType) bool {
	return t == core.CommandDeviceInformation || t == core.CommandWindowsRaw
}

// outcome computes the CommandResult status and error message.
func outcome(cmd *core.Command, results []core.WindowsOpResult) (core.CommandStatus, string) {
	var fails []string
	for i, r := range results {
		if r.Status >= 200 && r.Status <= 299 {
			continue
		}
		if lenientGets(cmd.Type) && i < len(cmd.WindowsOps) && cmd.WindowsOps[i].Verb == core.VerbGet &&
			(r.Status == 404 || r.Status == 405 || r.Status == 406) {
			continue
		}
		fails = append(fails, fmt.Sprintf("%s: %d", r.LocURI, r.Status))
	}
	if len(fails) == 0 {
		return core.CommandAcknowledged, ""
	}
	return core.CommandError, strings.Join(fails, "; ")
}

func (s *Server) reportCompleted(ctx context.Context, log *slog.Logger, dev *core.Device, sess *session, touched map[string]bool) {
	var done []*inflight
	for id := range touched {
		if f, ok := sess.commands[id]; ok && f.complete() {
			done = append(done, f)
		}
	}
	sort.Slice(done, func(i, j int) bool {
		if done[i].cmd.Seq != done[j].cmd.Seq {
			return done[i].cmd.Seq < done[j].cmd.Seq
		}
		return done[i].cmd.ID < done[j].cmd.ID
	})
	for _, f := range done {
		status, msg := outcome(&f.cmd, f.results)
		res := core.CommandResult{
			CommandID: f.cmd.ID, DeviceID: dev.ID, Status: status,
			WindowsResults: append([]core.WindowsOpResult(nil), f.results...), ErrorMessage: msg,
		}
		if err := s.cfg.Commands.ReportResult(ctx, res); err != nil {
			log.Error("omadm: report result", "command", f.cmd.ID, "err", err)
		} else {
			log.Info("omadm: command completed", "command", f.cmd.ID, "type", f.cmd.Type, "status", status)
		}
		delete(sess.commands, f.cmd.ID)
		for k, ref := range sess.refs {
			if ref.commandID == f.cmd.ID {
				delete(sess.refs, k)
			}
		}
		if sess.reported == nil {
			sess.reported = map[string]bool{}
		}
		sess.reported[f.cmd.ID] = true
	}
}

// opElement builds the SyncML element for one op.
func opElement(op core.WindowsOp, cmdID string) Command {
	it := Item{Target: &LocRef{LocURI: op.LocURI}}
	if op.Format != "" || op.Type != "" {
		it.Meta = &Meta{Format: op.Format, Type: op.Type}
	}
	switch op.Verb {
	case core.VerbAdd, core.VerbReplace, core.VerbExec:
		if op.Format != "node" || op.Data != "" {
			it.Data = &Data{Value: op.Data}
		}
	default:
		if op.Data != "" {
			it.Data = &Data{Value: op.Data}
		}
	}
	return Command{Name: op.Verb, CmdID: cmdID, Items: []Item{it}}
}

// appendCommands adds pending core commands to the response. Returns the
// number of commands added.
func (s *Server) appendCommands(ctx context.Context, log *slog.Logger, dev *core.Device, sess *session,
	out *SyncML, body *[]Command, next func() string, cmdID *int, limit int) (int, error) {
	if sess.stale {
		log.Info("omadm: message of a replaced session; answering without commands")
		return 0, nil
	}
	pending, err := s.cfg.Commands.PendingForDevice(ctx, dev.ID, s.cfg.MaxCommandsPerMessage)
	if err != nil {
		return 0, fmt.Errorf("pending commands: %w", err)
	}
	// Size so far: header + statuses + Final + slack.
	out.SyncBody = SyncBody{Commands: *body, Final: true}
	cur, err := out.Marshal()
	if err != nil {
		return 0, err
	}
	size := len(cur) + 64
	added := 0
	for i := range pending {
		c := &pending[i]
		if _, busy := sess.commands[c.ID]; busy || sess.reported[c.ID] {
			continue
		}
		if c.Status.Terminal() {
			continue
		}
		if len(c.WindowsOps) == 0 {
			log.Warn("omadm: command without operations", "command", c.ID, "type", c.Type)
			if err := s.cfg.Commands.ReportResult(ctx, core.CommandResult{CommandID: c.ID, DeviceID: dev.ID,
				Status: core.CommandError, ErrorMessage: "command has no OMA-DM operations"}); err != nil {
				log.Error("omadm: report result", "command", c.ID, "err", err)
			}
			if sess.reported == nil {
				sess.reported = map[string]bool{}
			}
			sess.reported[c.ID] = true
			continue
		}
		save := *cmdID
		elems := make([]Command, 0, len(c.WindowsOps))
		csize := 0
		for _, op := range c.WindowsOps {
			e := opElement(op, next())
			csize += e.encodedSize()
			elems = append(elems, e)
		}
		if added > 0 && size+csize > limit {
			*cmdID = save
			log.Debug("omadm: MaxMsgSize reached, deferring remaining commands", "limit", limit)
			break
		}
		size += csize
		f := &inflight{
			cmd:       *c,
			results:   make([]core.WindowsOpResult, len(c.WindowsOps)),
			hasStatus: make([]bool, len(c.WindowsOps)),
			hasResult: make([]bool, len(c.WindowsOps)),
		}
		for j, op := range c.WindowsOps {
			f.results[j].LocURI = op.LocURI
			sess.refs[refKey(out.SyncHdr.MsgID, elems[j].CmdID)] = opRef{commandID: c.ID, op: j}
		}
		sess.commands[c.ID] = f
		*body = append(*body, elems...)
		added++
	}
	return added, nil
}
