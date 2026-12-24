package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseINIAndInclude(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "pgbouncer.ini")
	inc := filepath.Join(dir, "extra.ini")
	if err := os.WriteFile(inc, []byte("[pgbouncer]\npool_mode = transaction\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	body := "[databases]\napp = host=127.0.0.1 dbname=app pool_mode=statement auth_user=lookup\n\n[users]\nalice = pool_mode=session\n\n%include extra.ini\n\n[pgbouncer]\nauth_type = md5\nauth_user = pgbouncer\n"
	if err := os.WriteFile(main, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := ParseINIFile(main)
	if err != nil {
		t.Fatal(err)
	}
	if f.EffectivePoolMode() != "transaction" {
		t.Fatalf("pool_mode=%s", f.EffectivePoolMode())
	}
	if f.Value("auth_user") != "pgbouncer" {
		t.Fatalf("auth_user=%s", f.Value("auth_user"))
	}
	if len(f.Databases) != 1 || f.Databases[0].PoolMode != "statement" || f.Databases[0].AuthUser != "lookup" {
		t.Fatalf("databases=%+v", f.Databases)
	}
	if len(f.Users) != 1 || f.Users[0].PoolMode != "session" {
		t.Fatalf("users=%+v", f.Users)
	}
}

func TestIncludeCycle(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.ini")
	b := filepath.Join(dir, "b.ini")
	if err := os.WriteFile(a, []byte("%include b.ini\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(b, []byte("%include a.ini\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseINIFile(a); err == nil {
		t.Fatal("expected cycle error")
	}
}

func TestParseAuthFileQuotedAndUnquoted(t *testing.T) {
	contents := `
; comment
"admin" "SCRAM-SHA-256$4096:abc$def:ghi"
"nopw" ""
plainuser plaintext
"quoted""name" "p""w"
emptylineuser
`
	users, err := ParseAuthFileContents("userlist.txt", contents)
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 5 {
		t.Fatalf("got %d users: %+v", len(users), users)
	}
	if !users[0].SCRAMHash() {
		t.Fatal("expected SCRAM hash")
	}
	if !users[1].EmptyPassword() {
		t.Fatal("expected empty password")
	}
	if users[2].Name != "plainuser" || users[2].Password != "plaintext" {
		t.Fatalf("%+v", users[2])
	}
	if users[3].Name != `quoted"name` || users[3].Password != `p"w` {
		t.Fatalf("%+v", users[3])
	}
	if !users[4].EmptyPassword() {
		t.Fatal("username-only line should be empty password")
	}
}

func TestParseHBA(t *testing.T) {
	contents := `
# comment
local   all             all                                     trust
host    all             all             127.0.0.1/32            scram-sha-256
host    all             all             0.0.0.0/0               ldap ldapserver=127.0.0.1
host    replication     all             10.0.0.0/8              ldap ldapserver=127.0.0.1
host    all             all             192.168.1.1 255.255.255.255 md5
`
	rules, err := ParseHBAContents("pg_hba.conf", contents)
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 5 {
		t.Fatalf("got %d rules", len(rules))
	}
	if rules[0].Type != "local" || rules[0].Method != "trust" {
		t.Fatalf("%+v", rules[0])
	}
	if rules[2].Method != "ldap" || rules[2].ReplicationOnly() {
		t.Fatalf("%+v", rules[2])
	}
	if !rules[3].ReplicationOnly() {
		t.Fatal("replication ldap should be replication-only")
	}
	f := NewFile()
	f.HBARules = rules
	if len(f.NonReplicationLDAP()) != 1 {
		t.Fatalf("non-replication ldap = %d", len(f.NonReplicationLDAP()))
	}
}

func TestDefaults(t *testing.T) {
	f := NewFile()
	if f.EffectiveAuthType() != "md5" {
		t.Fatal(f.EffectiveAuthType())
	}
	n, set := f.EffectiveMaxPreparedStatements()
	if n != 200 || set {
		t.Fatalf("max_prepared_statements default %d set=%v", n, set)
	}
	n, set = f.EffectiveLogConnections()
	if n != 1 || set {
		t.Fatalf("log_connections default %d set=%v", n, set)
	}
}
