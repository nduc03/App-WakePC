// Package store keeps all persistent state in a single SQLite file.
//
// Design goals (see README):
//   - No caching: every request reads from the DB, so editing the file with
//     sqlite3 / DB Browser while the server runs takes effect immediately.
//   - No long-lived locks: rollback-journal mode (single file, no -wal/-shm),
//     short transactions only, busy_timeout so we wait for an external editor
//     instead of failing instantly.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"wakepc/internal/totp"
)

var (
	ErrCodeReused = errors.New("code_reused")
	ErrUnknownKey = errors.New("unknown_key")
)

// CooldownError is returned when a wake happened less than cooldown ago.
type CooldownError struct{ RetryAfter time.Duration }

func (e *CooldownError) Error() string { return fmt.Sprintf("cooldown, retry after %s", e.RetryAfter) }

type Target struct {
	Name      string
	MAC       string
	IP        string
	Broadcast string
	WOLPort   int
	Probe     string
	UpdatedAt time.Time
}

type Key struct {
	KID          string
	Secret       []byte
	Params       totp.Params
	Skew         int
	Enabled      bool
	LastUsedStep int64
	CreatedAt    time.Time
}

type Settings struct {
	CooldownSec      int
	PollIntervalMS   int
	WakeTimeoutSec   int
	TOTP             totp.Params
	TOTPSkew         int
	BaseURL          string
	MaxFailures      int
	FailureWindowSec int
}

type WakeLog struct {
	ID       int64
	WakeID   string
	At       time.Time
	KID      string
	Client   string
	Result   string
	OnlineAt *time.Time
	Detail   string
}

type Store struct {
	db *sql.DB
	mu sync.Mutex // serialises wake transactions inside this process
}

const schema = `
CREATE TABLE IF NOT EXISTS settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  note  TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS target (
  id         INTEGER PRIMARY KEY CHECK (id = 1),
  name       TEXT    NOT NULL DEFAULT 'PC',
  mac        TEXT    NOT NULL,
  ip         TEXT    NOT NULL,
  broadcast  TEXT    NOT NULL DEFAULT '255.255.255.255',
  wol_port   INTEGER NOT NULL DEFAULT 9,
  probe      TEXT    NOT NULL DEFAULT 'auto',
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS totp_key (
  kid            TEXT PRIMARY KEY,
  secret_b32     TEXT    NOT NULL,
  alg            TEXT    NOT NULL,
  len            INTEGER NOT NULL,
  period         INTEGER NOT NULL,
  enc            TEXT    NOT NULL,
  skew           INTEGER NOT NULL DEFAULT 1,
  enabled        INTEGER NOT NULL DEFAULT 1,
  last_used_step INTEGER NOT NULL DEFAULT 0,
  created_at     INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS state (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS wake_log (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  wake_id   TEXT    NOT NULL,
  at        INTEGER NOT NULL,
  kid       TEXT    NOT NULL,
  client    TEXT    NOT NULL,
  result    TEXT    NOT NULL,
  online_at INTEGER,
  detail    TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS wake_log_at ON wake_log(at);
CREATE INDEX IF NOT EXISTS wake_log_wake_id ON wake_log(wake_id);
`

var defaultSettings = [][3]string{
	{"cooldown_sec", "60", "Số giây tối thiểu giữa 2 lần wake thật (rate limit toàn cục)"},
	{"poll_interval_ms", "1000", "Chu kỳ ping máy đích sau khi gửi magic packet (ms)"},
	{"wake_timeout_sec", "180", "Hết thời gian này mà máy chưa lên thì báo timeout (sửa được trong admin → Cài đặt)"},
	{"totp_alg", "SHA256", "SHA1 | SHA256 | SHA512 — áp dụng cho token tạo ở lần reset kế tiếp"},
	{"totp_len", "10", "Độ dài mã 6..24 (RFC: 6..8) — áp dụng ở lần reset kế tiếp"},
	{"totp_period", "30", "Chu kỳ mã (giây) 15..120 — áp dụng ở lần reset kế tiếp"},
	{"totp_enc", "C32", "C32 (Crockford base32) | DEC | RFC — áp dụng ở lần reset kế tiếp"},
	{"totp_skew", "1", "Số bước lệch giờ chấp nhận (±) — áp dụng ở lần reset kế tiếp; đổi ngay thì sửa cột totp_key.skew"},
	{"base_url", DefaultBaseURL, "Base URL app dùng để gọi API (vd https://wake.your-domain.com) — nhúng vào QR; sửa trong admin → Cài đặt"},
	{"max_failures", "10", "Sai mã bao nhiêu lần trong cửa sổ thì khoá client"},
	{"failure_window_sec", "300", "Cửa sổ đếm lỗi sai mã (giây)"},
}

// DefaultBaseURL is a placeholder (RFC 2606) the admin replaces on first setup.
const DefaultBaseURL = "https://example.com"

// Open opens (and migrates) the database at path.
func Open(path string) (*Store, error) {
	dsn := path + "?_pragma=busy_timeout(5000)" +
		"&_pragma=journal_mode(DELETE)" +
		"&_pragma=synchronous(FULL)" +
		"&_txlock=immediate"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	// Let idle connections go so we hold the file as little as possible.
	db.SetConnMaxIdleTime(30 * time.Second)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := db.ExecContext(ctx, schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	// v0.1 called it public_url.
	if _, err := db.ExecContext(ctx, `UPDATE settings SET key = 'base_url'
		WHERE key = 'public_url' AND NOT EXISTS (SELECT 1 FROM settings WHERE key = 'base_url')`); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate settings: %w", err)
	}
	for _, s := range defaultSettings {
		if _, err := db.ExecContext(ctx,
			`INSERT OR IGNORE INTO settings(key, value, note) VALUES(?, ?, ?)`, s[0], s[1], s[2]); err != nil {
			db.Close()
			return nil, fmt.Errorf("seed settings: %w", err)
		}
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func ms(t time.Time) int64     { return t.UnixMilli() }
func fromMS(v int64) time.Time { return time.UnixMilli(v) }
func atoi(s string, def int) int {
	if v, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return v
	}
	return def
}

// Settings reads every setting, falling back to defaults for bad values.
func (s *Store) Settings(ctx context.Context) (Settings, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return Settings{}, err
	}
	defer rows.Close()
	m := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return Settings{}, err
		}
		m[k] = v
	}
	if err := rows.Err(); err != nil {
		return Settings{}, err
	}
	st := Settings{
		CooldownSec:      atoi(m["cooldown_sec"], 60),
		PollIntervalMS:   atoi(m["poll_interval_ms"], 1000),
		WakeTimeoutSec:   atoi(m["wake_timeout_sec"], 180),
		TOTPSkew:         atoi(m["totp_skew"], 1),
		BaseURL:          strings.TrimRight(strings.TrimSpace(m["base_url"]), "/"),
		MaxFailures:      atoi(m["max_failures"], 10),
		FailureWindowSec: atoi(m["failure_window_sec"], 300),
		TOTP: totp.Params{
			Alg:    m["totp_alg"],
			Len:    atoi(m["totp_len"], 10),
			Period: atoi(m["totp_period"], 30),
			Enc:    m["totp_enc"],
		}.Normalized(),
	}
	if st.TOTP.Validate() != nil {
		st.TOTP = totp.DefaultParams
	}
	if st.PollIntervalMS < 200 {
		st.PollIntervalMS = 200
	}
	if st.WakeTimeoutSec < 10 {
		st.WakeTimeoutSec = 10
	}
	if st.CooldownSec < 0 {
		st.CooldownSec = 0
	}
	if st.TOTPSkew < 0 {
		st.TOTPSkew = 0
	}
	if st.TOTPSkew > 5 {
		st.TOTPSkew = 5
	}
	return st, nil
}

// Target returns the configured target, or nil if none.
func (s *Store) Target(ctx context.Context) (*Target, error) {
	var t Target
	var upd int64
	err := s.db.QueryRowContext(ctx,
		`SELECT name, mac, ip, broadcast, wol_port, probe, updated_at FROM target WHERE id = 1`).
		Scan(&t.Name, &t.MAC, &t.IP, &t.Broadcast, &t.WOLPort, &t.Probe, &upd)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t.UpdatedAt = fromMS(upd)
	return &t, nil
}

func scanKey(row interface{ Scan(...any) error }) (*Key, error) {
	var k Key
	var secret string
	var enabled int
	var created int64
	err := row.Scan(&k.KID, &secret, &k.Params.Alg, &k.Params.Len, &k.Params.Period,
		&k.Params.Enc, &k.Skew, &enabled, &k.LastUsedStep, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	k.Params = k.Params.Normalized()
	k.Enabled = enabled != 0
	k.CreatedAt = fromMS(created)
	if k.Secret, err = totp.DecodeSecret(secret); err != nil {
		return nil, fmt.Errorf("key %s: %w", k.KID, err)
	}
	return &k, nil
}

const keyCols = `kid, secret_b32, alg, len, period, enc, skew, enabled, last_used_step, created_at`

// ActiveKey returns the newest enabled key, or nil.
func (s *Store) ActiveKey(ctx context.Context) (*Key, error) {
	return scanKey(s.db.QueryRowContext(ctx,
		`SELECT `+keyCols+` FROM totp_key WHERE enabled = 1 ORDER BY created_at DESC LIMIT 1`))
}

// KeyByKID returns an enabled key by id, or nil.
func (s *Store) KeyByKID(ctx context.Context, kid string) (*Key, error) {
	return scanKey(s.db.QueryRowContext(ctx,
		`SELECT `+keyCols+` FROM totp_key WHERE kid = ? AND enabled = 1`, kid))
}

// Reset stores the target and replaces all keys with k, atomically.
func (s *Store) Reset(ctx context.Context, t Target, k Key) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := ms(time.Now())
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO target(id, name, mac, ip, broadcast, wol_port, probe, updated_at)
		VALUES(1, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name, mac=excluded.mac, ip=excluded.ip,
		  broadcast=excluded.broadcast, wol_port=excluded.wol_port, probe=excluded.probe,
		  updated_at=excluded.updated_at`,
		t.Name, t.MAC, t.IP, t.Broadcast, t.WOLPort, t.Probe, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM totp_key`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO totp_key(`+keyCols+`) VALUES(?,?,?,?,?,?,?,?,?,?)`,
		k.KID, totp.EncodeSecret(k.Secret), k.Params.Alg, k.Params.Len, k.Params.Period,
		k.Params.Enc, k.Skew, 1, 0, now); err != nil {
		return err
	}
	return tx.Commit()
}

// ChangeMAC changes the target MAC (it doubles as the admin username) and
// revokes the pairing token in the same transaction: a new machine means a
// new token, issued on the reset page.
func (s *Store) ChangeMAC(ctx context.Context, mac string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `UPDATE target SET mac = ?, updated_at = ? WHERE id = 1`, mac, ms(time.Now()))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("chưa cấu hình máy đích")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM totp_key`); err != nil {
		return err
	}
	return tx.Commit()
}

// SetSetting writes one setting (keeping its note).
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	note := ""
	for _, d := range defaultSettings {
		if d[0] == key {
			note = d[2]
		}
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO settings(key, value, note) VALUES(?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value, note)
	return err
}

// ------------------------------------------------------------ admin password
//
// Kept in the settings table so it can be edited by hand: writing a plain
// password into admin_password works (it is re-hashed on the next login).

const (
	noteAdminPassword = "Mật khẩu admin UI (hash pbkdf2). Quên mật khẩu: ghi mật khẩu mới dạng chữ thường vào đây hoặc chạy `wakepc passwd`"
	noteAdminMust     = "1 = bắt đổi mật khẩu admin ở lần đăng nhập kế tiếp"
)

// AdminPassword returns the stored admin password (hash or plaintext) and
// whether it must be changed on next login. value is "" when unset.
func (s *Store) AdminPassword(ctx context.Context) (value string, mustChange bool, err error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT key, value FROM settings WHERE key IN ('admin_password', 'admin_must_change')`)
	if err != nil {
		return "", false, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return "", false, err
		}
		switch k {
		case "admin_password":
			value = strings.TrimSpace(v)
		case "admin_must_change":
			mustChange = strings.TrimSpace(v) == "1"
		}
	}
	return value, mustChange, rows.Err()
}

func upsertSetting(ctx context.Context, tx *sql.Tx, key, value, note string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO settings(key, value, note) VALUES(?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value, note)
	return err
}

// SetAdminPassword stores value (normally a hash) and the must-change flag.
func (s *Store) SetAdminPassword(ctx context.Context, value string, mustChange bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	flag := "0"
	if mustChange {
		flag = "1"
	}
	if err := upsertSetting(ctx, tx, "admin_password", value, noteAdminPassword); err != nil {
		return err
	}
	if err := upsertSetting(ctx, tx, "admin_must_change", flag, noteAdminMust); err != nil {
		return err
	}
	return tx.Commit()
}

// InitAdminPassword sets value as a temporary (must-change) password only if
// no password is configured yet. Reports whether it did.
func (s *Store) InitAdminPassword(ctx context.Context, value string) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var cur string
	err = tx.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = 'admin_password'`).Scan(&cur)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if strings.TrimSpace(cur) != "" {
		return false, nil
	}
	if err := upsertSetting(ctx, tx, "admin_password", value, noteAdminPassword); err != nil {
		return false, err
	}
	if err := upsertSetting(ctx, tx, "admin_must_change", "1", noteAdminMust); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// StartWakeRequest carries the inputs for StartWake.
type StartWakeRequest struct {
	KID      string
	Step     int64
	Now      time.Time
	Cooldown time.Duration
	WakeID   string
	Client   string
}

// StartWake atomically checks replay + cooldown, runs send (the magic
// packet) and records the wake. If send fails nothing is recorded.
func (s *Store) StartWake(ctx context.Context, r StartWakeRequest, send func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var lastStep int64
	err = tx.QueryRowContext(ctx,
		`SELECT last_used_step FROM totp_key WHERE kid = ? AND enabled = 1`, r.KID).Scan(&lastStep)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUnknownKey
	}
	if err != nil {
		return err
	}
	if r.Step <= lastStep {
		return ErrCodeReused
	}

	var lastWake sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT value FROM state WHERE key = 'last_wake_at'`).Scan(&lastWake)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if lastWake.Valid {
		if v, perr := strconv.ParseInt(strings.TrimSpace(lastWake.String), 10, 64); perr == nil {
			next := fromMS(v).Add(r.Cooldown)
			if r.Now.Before(next) {
				return &CooldownError{RetryAfter: next.Sub(r.Now)}
			}
		}
	}

	if err := send(); err != nil {
		return err
	}

	if _, err := tx.ExecContext(ctx,
		`UPDATE totp_key SET last_used_step = ? WHERE kid = ?`, r.Step, r.KID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO state(key, value) VALUES('last_wake_at', ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`, strconv.FormatInt(ms(r.Now), 10)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO wake_log(wake_id, at, kid, client, result) VALUES(?, ?, ?, ?, 'sent')`,
		r.WakeID, ms(r.Now), r.KID, r.Client); err != nil {
		return err
	}
	return tx.Commit()
}

// LastWakeAt returns the time of the last successful magic packet, if any.
func (s *Store) LastWakeAt(ctx context.Context) (time.Time, bool, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM state WHERE key = 'last_wake_at'`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return time.Time{}, false, nil
	}
	return fromMS(n), true, nil
}

// FinishWake records the final result of a wake session.
func (s *Store) FinishWake(ctx context.Context, wakeID, result string, onlineAt *time.Time, detail string) error {
	var online any
	if onlineAt != nil {
		online = ms(*onlineAt)
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE wake_log SET result = ?, online_at = ?, detail = ? WHERE wake_id = ?`,
		result, online, detail, wakeID)
	return err
}

// RecentWakes returns the latest n wake log entries.
func (s *Store) RecentWakes(ctx context.Context, n int) ([]WakeLog, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, wake_id, at, kid, client, result, online_at, detail
		 FROM wake_log ORDER BY at DESC LIMIT ?`, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []WakeLog
	for rows.Next() {
		var w WakeLog
		var at int64
		var online sql.NullInt64
		if err := rows.Scan(&w.ID, &w.WakeID, &at, &w.KID, &w.Client, &w.Result, &online, &w.Detail); err != nil {
			return nil, err
		}
		w.At = fromMS(at)
		if online.Valid {
			t := fromMS(online.Int64)
			w.OnlineAt = &t
		}
		out = append(out, w)
	}
	return out, rows.Err()
}
