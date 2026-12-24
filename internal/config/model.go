package config

import "strings"

// Location identifies a source line in a parsed file.
type Location struct {
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
	Key  string `json:"key,omitempty"`
}

func (l Location) String() string {
	if l.File == "" {
		return ""
	}
	if l.Line <= 0 {
		return l.File
	}
	return l.File + ":" + itoa(l.Line)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// Setting is a key/value pair with its source location.
type Setting struct {
	Key   string
	Value string
	Loc   Location
}

// Database is a [databases] entry, including per-database overrides.
type Database struct {
	Name     string
	Conn     string
	Params   map[string]string
	Loc      Location
	PoolMode string
	AuthUser string
}

// UserOverride is a [users] entry.
type UserOverride struct {
	Name     string
	Params   map[string]string
	Loc      Location
	PoolMode string
}

// AuthUser is one row from an auth_file / userlist.
type AuthUser struct {
	Name     string
	Password string
	Loc      Location
}

func (u AuthUser) EmptyPassword() bool {
	return u.Password == ""
}

func (u AuthUser) SCRAMHash() bool {
	return strings.HasPrefix(u.Password, "SCRAM-SHA-256$")
}

func (u AuthUser) MD5Hash() bool {
	return len(u.Password) == 35 && strings.HasPrefix(u.Password, "md5")
}

// HBARule is one parsed auth_hba_file / pg_hba.conf record.
type HBARule struct {
	Type     string
	Database []string
	User     []string
	Address  string
	Method   string
	Options  []string
	Loc      Location
	Raw      string
}

func (r HBARule) ReplicationOnly() bool {
	if len(r.Database) == 0 {
		return false
	}
	for _, db := range r.Database {
		if !strings.EqualFold(db, "replication") {
			return false
		}
	}
	return true
}

func (r HBARule) MethodIs(names ...string) bool {
	for _, n := range names {
		if strings.EqualFold(r.Method, n) {
			return true
		}
	}
	return false
}

// File is a fully loaded static configuration snapshot.
type File struct {
	Path      string
	Settings  map[string]Setting
	Databases []Database
	Users     []UserOverride
	AuthUsers []AuthUser
	HBARules  []HBARule
	Includes  []string
	AuthFile  string
	HBAFile   string
	Warnings  []string
}

func NewFile() *File {
	return &File{Settings: make(map[string]Setting)}
}

func (f *File) Get(key string) (Setting, bool) {
	if f == nil {
		return Setting{}, false
	}
	s, ok := f.Settings[strings.ToLower(key)]
	return s, ok
}

func (f *File) Value(key string) string {
	s, ok := f.Get(key)
	if !ok {
		return ""
	}
	return s.Value
}

func (f *File) ValueOr(key, def string) string {
	if v := strings.TrimSpace(f.Value(key)); v != "" {
		return v
	}
	return def
}

func (f *File) Loc(key string) Location {
	s, ok := f.Get(key)
	if !ok {
		return Location{File: f.Path, Key: key}
	}
	return s.Loc
}

func (f *File) HasAuthUser() (string, Location, bool) {
	if v := strings.TrimSpace(f.Value("auth_user")); v != "" {
		return v, f.Loc("auth_user"), true
	}
	for _, db := range f.Databases {
		if strings.TrimSpace(db.AuthUser) != "" {
			return db.AuthUser, db.Loc, true
		}
	}
	return "", Location{}, false
}

func (f *File) EmptyPasswordUsers() []AuthUser {
	var out []AuthUser
	for _, u := range f.AuthUsers {
		if u.EmptyPassword() {
			out = append(out, u)
		}
	}
	return out
}

func (f *File) SCRAMUsers() []AuthUser {
	var out []AuthUser
	for _, u := range f.AuthUsers {
		if u.SCRAMHash() {
			out = append(out, u)
		}
	}
	return out
}

func (f *File) NonReplicationLDAP() []HBARule {
	var out []HBARule
	for _, r := range f.HBARules {
		if r.MethodIs("ldap") && !r.ReplicationOnly() {
			out = append(out, r)
		}
	}
	return out
}

func (f *File) HBAMethods(methods ...string) []HBARule {
	var out []HBARule
	for _, r := range f.HBARules {
		if r.MethodIs(methods...) {
			out = append(out, r)
		}
	}
	return out
}

// EffectiveAuthType returns the configured auth_type or the upstream default.
func (f *File) EffectiveAuthType() string {
	return strings.ToLower(f.ValueOr("auth_type", DefaultAuthType))
}

func (f *File) EffectivePoolMode() string {
	return strings.ToLower(f.ValueOr("pool_mode", DefaultPoolMode))
}

func (f *File) EffectiveMaxPreparedStatements() (int, bool) {
	return parseIntDefault(f, "max_prepared_statements", DefaultMaxPreparedStatements)
}

func (f *File) EffectiveLogConnections() (int, bool) {
	return parseIntDefault(f, "log_connections", DefaultLogConnections)
}

func (f *File) EffectiveMaxPacketSize() (uint64, bool) {
	s, set := f.Get("max_packet_size")
	if !set || strings.TrimSpace(s.Value) == "" {
		return DefaultMaxPacketSize, false
	}
	n, err := parseUint(s.Value)
	if err != nil {
		return DefaultMaxPacketSize, true
	}
	return n, true
}

func parseIntDefault(f *File, key string, def int) (int, bool) {
	s, set := f.Get(key)
	if !set || strings.TrimSpace(s.Value) == "" {
		return def, false
	}
	n, err := parseInt(s.Value)
	if err != nil {
		return def, true
	}
	return n, true
}

// Defaults from PgBouncer 1.26.2 src/main.c.
const (
	DefaultAuthType              = "md5"
	DefaultPoolMode              = "session"
	DefaultMaxPreparedStatements = 200
	DefaultLogConnections        = 1
	DefaultMaxPacketSize         = 2147483647
	DefaultAuthQuery             = "SELECT rolname, CASE WHEN rolvaliduntil < now() THEN NULL ELSE rolpassword END FROM pg_authid WHERE rolname=$1 AND rolcanlogin"
)
