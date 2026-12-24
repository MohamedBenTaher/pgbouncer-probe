package probe

import "testing"

func TestParseMode(t *testing.T) {
	m, err := ParseMode("")
	if err != nil || m != ModeInspect {
		t.Fatalf("%v %v", m, err)
	}
	if _, err := ParseMode("explode"); err == nil {
		t.Fatal("expected error")
	}
}

func TestProbeRequiresStagingFlag(t *testing.T) {
	err := CheckGuards("postgres://admin@127.0.0.1:6432/pgbouncer", GuardOptions{Mode: ModeProbe, ExpiredUser: "expireduser"})
	if err == nil {
		t.Fatal("expected refusal without --i-understand-staging-only")
	}
}

func TestProbeRequiresFixtureUser(t *testing.T) {
	err := CheckGuards("postgres://admin@127.0.0.1:6432/pgbouncer", GuardOptions{Mode: ModeProbe, UnderstandStaging: true})
	if err == nil {
		t.Fatal("expected refusal without fixture usernames")
	}
}

func TestAllowlist(t *testing.T) {
	ok := GuardOptions{Mode: ModeProbe, UnderstandStaging: true, ExpiredUser: "expireduser"}
	for _, dsn := range []string{
		"postgres://admin@localhost:6432/pgbouncer",
		"postgres://admin@127.0.0.1:6432/pgbouncer",
		"postgres://admin@[::1]:6432/pgbouncer",
		"postgres://admin@10.1.2.3:6432/pgbouncer",
		"postgres://admin@192.168.10.4:6432/pgbouncer",
		"postgres://admin@172.17.0.2:6432/pgbouncer",
		"host=127.0.0.1 dbname=pgbouncer",
	} {
		if err := CheckGuards(dsn, ok); err != nil {
			t.Errorf("%s: %v", dsn, err)
		}
	}
}

func TestRefuseProdHostnames(t *testing.T) {
	opt := GuardOptions{Mode: ModeProbe, UnderstandStaging: true, ExpiredUser: "expireduser"}
	for _, host := range []string{"pgbouncer-prod", "db-prd-1", "live-pooler", "primary.internal"} {
		dsn := "postgres://admin@" + host + ":6432/pgbouncer"
		if err := CheckGuards(dsn, opt); err == nil {
			t.Errorf("expected refusal for %s", host)
		}
	}
}

func TestAllowRemoteBypasses(t *testing.T) {
	opt := GuardOptions{Mode: ModeProbe, UnderstandStaging: true, AllowRemote: true, ExpiredUser: "expireduser"}
	if err := CheckGuards("postgres://admin@pgbouncer-prod.example:6432/pgbouncer", opt); err != nil {
		t.Fatal(err)
	}
}

func TestInspectSkipsProbeGuards(t *testing.T) {
	if err := CheckGuards("postgres://admin@pgbouncer-prod.example:6432/pgbouncer", GuardOptions{Mode: ModeInspect}); err != nil {
		t.Fatal(err)
	}
}

func TestHostFromDSN(t *testing.T) {
	h, err := HostFromDSN("postgres://u:p@db.internal:6432/pgbouncer")
	if err != nil || h != "db.internal" {
		t.Fatalf("%s %v", h, err)
	}
}
