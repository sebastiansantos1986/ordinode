package postgres

// A deliberately small PostgreSQL wire-protocol (v3) database/sql driver,
// used ONLY by tests so the conformance suite can run against a real server
// without the third-party pgx module (which this repo cannot download).
//
// Supported: trust / cleartext-password auth, the extended query protocol with
// text-format parameters and results, the simple protocol for parameterless
// Exec (multi-statement migrations, like pgx), transactions. Errors expose
// SQLState() like pgconn.PgError.
//
// DSN: "host=127.0.0.1 port=5432 user=postgres password= dbname=mdm".

import (
	"bufio"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const wireDriverName = "mdm-pgwire-test"

func init() { sql.Register(wireDriverName, wireDriver{}) }

type wireDriver struct{}

type wireError struct{ code, msg string }

func (e *wireError) Error() string    { return "pgwire: " + e.code + ": " + e.msg }
func (e *wireError) SQLState() string { return e.code }

func parseWireDSN(dsn string) map[string]string {
	m := map[string]string{"host": "127.0.0.1", "port": "5432", "user": "postgres", "dbname": "postgres"}
	for _, f := range strings.Fields(dsn) {
		if k, v, ok := strings.Cut(f, "="); ok {
			m[k] = v
		}
	}
	return m
}

func (wireDriver) Open(dsn string) (driver.Conn, error) {
	cfg := parseWireDSN(dsn)
	nc, err := net.DialTimeout("tcp", net.JoinHostPort(cfg["host"], cfg["port"]), 5*time.Second)
	if err != nil {
		return nil, err
	}
	c := &wireConn{nc: nc, r: bufio.NewReader(nc)}
	if err := c.startup(cfg); err != nil {
		nc.Close()
		return nil, err
	}
	return c, nil
}

type wireConn struct {
	nc  net.Conn
	r   *bufio.Reader
	bad bool
}

// --- framing ---

func (c *wireConn) send(typ byte, payload []byte) error {
	var hdr []byte
	if typ != 0 {
		hdr = append(hdr, typ)
	}
	hdr = binary.BigEndian.AppendUint32(hdr, uint32(len(payload)+4))
	_, err := c.nc.Write(append(hdr, payload...))
	if err != nil {
		c.bad = true
	}
	return err
}

func (c *wireConn) recv() (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(c.r, hdr[:]); err != nil {
		c.bad = true
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr[1:])) - 4
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.r, buf); err != nil {
		c.bad = true
		return 0, nil, err
	}
	return hdr[0], buf, nil
}

func cstr(s string) []byte { return append([]byte(s), 0) }

func parseError(b []byte) *wireError {
	e := &wireError{}
	for len(b) > 0 && b[0] != 0 {
		code := b[0]
		end := 1
		for end < len(b) && b[end] != 0 {
			end++
		}
		val := string(b[1:end])
		switch code {
		case 'C':
			e.code = val
		case 'M':
			e.msg = val
		}
		b = b[end+1:]
	}
	return e
}

func (c *wireConn) startup(cfg map[string]string) error {
	var p []byte
	p = binary.BigEndian.AppendUint32(p, 196608)
	p = append(p, cstr("user")...)
	p = append(p, cstr(cfg["user"])...)
	p = append(p, cstr("database")...)
	p = append(p, cstr(cfg["dbname"])...)
	p = append(p, cstr("TimeZone")...)
	p = append(p, cstr("Asia/Kolkata")...) // non-UTC on purpose: the store must convert
	p = append(p, 0)
	if err := c.send(0, p); err != nil {
		return err
	}
	for {
		t, b, err := c.recv()
		if err != nil {
			return err
		}
		switch t {
		case 'R':
			switch binary.BigEndian.Uint32(b) {
			case 0:
			case 3:
				if err := c.send('p', cstr(cfg["password"])); err != nil {
					return err
				}
			default:
				return fmt.Errorf("pgwire: unsupported auth method %d", binary.BigEndian.Uint32(b))
			}
		case 'E':
			return parseError(b)
		case 'Z':
			return nil
		}
	}
}

// --- driver.Conn ---

func (c *wireConn) Prepare(query string) (driver.Stmt, error) {
	return nil, errors.New("pgwire: Prepare not supported; use ExecContext/QueryContext")
}

func (c *wireConn) Close() error {
	_ = c.send('X', nil)
	return c.nc.Close()
}

func (c *wireConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}

func (c *wireConn) BeginTx(ctx context.Context, _ driver.TxOptions) (driver.Tx, error) {
	if _, err := c.simple("BEGIN"); err != nil {
		return nil, err
	}
	return wireTx{c}, nil
}

func (c *wireConn) IsValid() bool { return !c.bad }

func (c *wireConn) ResetSession(ctx context.Context) error {
	if c.bad {
		return driver.ErrBadConn
	}
	return nil
}

type wireTx struct{ c *wireConn }

func (t wireTx) Commit() error {
	_, err := t.c.simple("COMMIT")
	return err
}

func (t wireTx) Rollback() error {
	_, err := t.c.simple("ROLLBACK")
	return err
}

// result of one round trip.
type wireResult struct {
	cols  []string
	oids  []uint32
	rows  [][][]byte // nil entry = NULL
	tag   string
	isNil [][]bool
}

func (c *wireConn) readUntilReady() (*wireResult, error) {
	res := &wireResult{}
	var firstErr error
	for {
		t, b, err := c.recv()
		if err != nil {
			return nil, err
		}
		switch t {
		case 'T':
			res.cols, res.oids = nil, nil
			n := int(binary.BigEndian.Uint16(b))
			b = b[2:]
			for i := 0; i < n; i++ {
				end := 0
				for b[end] != 0 {
					end++
				}
				res.cols = append(res.cols, string(b[:end]))
				b = b[end+1:]
				res.oids = append(res.oids, binary.BigEndian.Uint32(b[6:10]))
				b = b[18:]
			}
		case 'D':
			n := int(binary.BigEndian.Uint16(b))
			b = b[2:]
			row := make([][]byte, n)
			nulls := make([]bool, n)
			for i := 0; i < n; i++ {
				l := int32(binary.BigEndian.Uint32(b))
				b = b[4:]
				if l < 0 {
					nulls[i] = true
					continue
				}
				row[i] = b[:l]
				b = b[l:]
			}
			res.rows = append(res.rows, row)
			res.isNil = append(res.isNil, nulls)
		case 'C':
			res.tag = strings.TrimRight(string(b), "\x00")
		case 'E':
			if firstErr == nil {
				firstErr = parseError(b)
			}
		case 'Z':
			if firstErr != nil {
				return nil, firstErr
			}
			return res, nil
		}
	}
}

func (c *wireConn) simple(q string) (*wireResult, error) {
	if err := c.send('Q', cstr(q)); err != nil {
		return nil, driver.ErrBadConn
	}
	return c.readUntilReady()
}

func encodeParam(v driver.Value) ([]byte, bool, error) {
	switch x := v.(type) {
	case nil:
		return nil, true, nil
	case string:
		return []byte(x), false, nil
	case []byte:
		return []byte(`\x` + hex.EncodeToString(x)), false, nil
	case int64:
		return []byte(strconv.FormatInt(x, 10)), false, nil
	case float64:
		return []byte(strconv.FormatFloat(x, 'g', -1, 64)), false, nil
	case bool:
		if x {
			return []byte("true"), false, nil
		}
		return []byte("false"), false, nil
	case time.Time:
		return []byte(x.Format("2006-01-02 15:04:05.999999999Z07:00")), false, nil
	}
	return nil, false, fmt.Errorf("pgwire: unsupported parameter type %T", v)
}

func (c *wireConn) extended(q string, args []driver.NamedValue) (*wireResult, error) {
	var parse []byte
	parse = append(parse, 0) // unnamed statement
	parse = append(parse, cstr(q)...)
	parse = binary.BigEndian.AppendUint16(parse, 0)

	var bind []byte
	bind = append(bind, 0, 0) // unnamed portal, unnamed statement
	bind = binary.BigEndian.AppendUint16(bind, 0)
	bind = binary.BigEndian.AppendUint16(bind, uint16(len(args)))
	for _, a := range args {
		b, isNull, err := encodeParam(a.Value)
		if err != nil {
			return nil, err
		}
		if isNull {
			bind = binary.BigEndian.AppendUint32(bind, 0xFFFFFFFF)
			continue
		}
		bind = binary.BigEndian.AppendUint32(bind, uint32(len(b)))
		bind = append(bind, b...)
	}
	bind = binary.BigEndian.AppendUint16(bind, 0)

	for _, m := range []struct {
		t byte
		p []byte
	}{{'P', parse}, {'B', bind}, {'D', []byte{'P', 0}}, {'E', []byte{0, 0, 0, 0, 0}}, {'S', nil}} {
		if err := c.send(m.t, m.p); err != nil {
			return nil, driver.ErrBadConn
		}
	}
	return c.readUntilReady()
}

func (c *wireConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	var res *wireResult
	var err error
	if len(args) == 0 {
		res, err = c.simple(q)
	} else {
		res, err = c.extended(q, args)
	}
	if err != nil {
		return nil, err
	}
	var n int64
	if f := strings.Fields(res.tag); len(f) > 0 {
		n, _ = strconv.ParseInt(f[len(f)-1], 10, 64)
	}
	return driver.RowsAffected(n), nil
}

func (c *wireConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	res, err := c.extended(q, args)
	if err != nil {
		return nil, err
	}
	return &wireRows{res: res}, nil
}

var (
	_ driver.ExecerContext     = (*wireConn)(nil)
	_ driver.QueryerContext    = (*wireConn)(nil)
	_ driver.ConnBeginTx       = (*wireConn)(nil)
	_ driver.SessionResetter   = (*wireConn)(nil)
	_ driver.Validator         = (*wireConn)(nil)
	_ driver.NamedValueChecker = (*wireConn)(nil)
)

// CheckNamedValue applies the default conversions (ints -> int64, named
// string types -> string, ...).
func (c *wireConn) CheckNamedValue(nv *driver.NamedValue) error {
	v, err := driver.DefaultParameterConverter.ConvertValue(nv.Value)
	if err != nil {
		return err
	}
	nv.Value = v
	return nil
}

type wireRows struct {
	res *wireResult
	i   int
}

func (r *wireRows) Columns() []string { return r.res.cols }
func (r *wireRows) Close() error      { return nil }

func (r *wireRows) Next(dest []driver.Value) error {
	if r.i >= len(r.res.rows) {
		return io.EOF
	}
	row, nulls := r.res.rows[r.i], r.res.isNil[r.i]
	r.i++
	for i := range dest {
		if nulls[i] {
			dest[i] = nil
			continue
		}
		v, err := decodeValue(r.res.oids[i], row[i])
		if err != nil {
			return err
		}
		dest[i] = v
	}
	return nil
}

func decodeValue(oid uint32, b []byte) (driver.Value, error) {
	s := string(b)
	switch oid {
	case 16: // bool
		return s == "t", nil
	case 20, 21, 23: // int8, int2, int4
		return strconv.ParseInt(s, 10, 64)
	case 17: // bytea (hex output)
		return hex.DecodeString(strings.TrimPrefix(s, `\x`))
	case 1184: // timestamptz
		for _, layout := range []string{"2006-01-02 15:04:05.999999999-07", "2006-01-02 15:04:05.999999999-07:00", "2006-01-02 15:04:05.999999999-07:00:00"} {
			if t, err := time.Parse(layout, s); err == nil {
				return t, nil
			}
		}
		return nil, fmt.Errorf("pgwire: bad timestamptz %q", s)
	}
	return s, nil
}
