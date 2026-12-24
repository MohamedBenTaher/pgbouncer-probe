package rules

import (
	"testing"

	"github.com/MohamedBenTaher/pgbouncer-probe/internal/config"
	"github.com/MohamedBenTaher/pgbouncer-probe/internal/version"
)

func mustINI(t *testing.T, body string) *config.File {
	t.Helper()
	f, err := config.ParseINI("pgbouncer.ini", body)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func finding(t *testing.T, findings []Finding, id string) Finding {
	t.Helper()
	for _, f := range findings {
		if f.ID == id {
			return f
		}
	}
	t.Fatalf("missing %s", id)
	return Finding{}
}

func TestAllCVEsVulnerableAndSafe(t *testing.T) {
	vuln := mustINI(t, `
[databases]
app = host=127.0.0.1 dbname=app pool_mode=transaction auth_user=lookup

[users]
bob = pool_mode=statement

[pgbouncer]
auth_type = hba
auth_user = pgbouncer
auth_file = userlist.txt
auth_hba_file = pg_hba.conf
pool_mode = transaction
max_prepared_statements = 200
log_connections = 1
max_packet_size = 2147483648
`)
	users, err := config.ParseAuthFileContents("userlist.txt", "\"nopw\" \"\"\n\"app\" \"SCRAM-SHA-256$4096:aa$bb:cc\"\n")
	if err != nil {
		t.Fatal(err)
	}
	vuln.AuthUsers = users
	hba, err := config.ParseHBAContents("pg_hba.conf", "host all all 0.0.0.0/0 ldap ldapserver=127.0.0.1\nhost all all 0.0.0.0/0 scram-sha-256\nhost all all 0.0.0.0/0 password\nlocal all all trust\n")
	if err != nil {
		t.Fatal(err)
	}
	vuln.HBARules = hba

	got := Evaluate(Input{Config: vuln, Version: version.Must(1, 26, 1)})
	if len(got) != 10 {
		t.Fatalf("want 10 findings, got %d", len(got))
	}
	expect := map[string]Status{
		"CVE-2026-145678": StatusExposed,
		"CVE-2026-145679": StatusExposed,
		"CVE-2026-145680": StatusExposed,
		"CVE-2026-145681": StatusExposed,
		"CVE-2026-145682": StatusExposed,
		"CVE-2026-145683": StatusExposed,
		"CVE-2026-145684": StatusAdvisory,
		"CVE-2026-145685": StatusAdvisory,
		"CVE-2026-145686": StatusExposed,
		"CVE-2026-145687": StatusExposed,
	}
	for id, st := range expect {
		f := finding(t, got, id)
		if f.Status != st {
			t.Errorf("%s: got %s want %s (%s)", id, f.Status, st, f.Explanation)
		}
		if f.Explanation == "" || f.Remediation == "" {
			t.Errorf("%s missing explanation/remediation", id)
		}
	}

	safeCfg := mustINI(t, `
[databases]
app = host=127.0.0.1 dbname=app

[pgbouncer]
auth_type = scram-sha-256
auth_file = userlist.txt
pool_mode = session
max_prepared_statements = 0
log_connections = 0
max_packet_size = 2147483647
`)
	safeUsers, err := config.ParseAuthFileContents("userlist.txt", "\"app\" \"secret\"\n")
	if err != nil {
		t.Fatal(err)
	}
	safeCfg.AuthUsers = safeUsers
	safe := Evaluate(Input{Config: safeCfg, Version: version.Must(1, 26, 1)})
	safeExpect := map[string]Status{
		"CVE-2026-145678": StatusSafe,
		"CVE-2026-145679": StatusSafe,
		"CVE-2026-145680": StatusSafe,
		"CVE-2026-145681": StatusSafe,
		"CVE-2026-145682": StatusSafe,
		"CVE-2026-145683": StatusSafe,
		"CVE-2026-145684": StatusAdvisory, // version-gated
		"CVE-2026-145685": StatusAdvisory,
		"CVE-2026-145686": StatusSafe,
		"CVE-2026-145687": StatusSafe,
	}
	for id, st := range safeExpect {
		f := finding(t, safe, id)
		if f.Status != st {
			t.Errorf("safe %s: got %s want %s (%s)", id, f.Status, st, f.Explanation)
		}
	}

	patched := Evaluate(Input{Config: vuln, Version: version.Must(1, 26, 2)})
	for _, f := range patched {
		if f.Status != StatusSafe {
			t.Errorf("patched %s: got %s", f.ID, f.Status)
		}
	}
}

func TestCVE145678RequiresAuthUserAndPasswordAuth(t *testing.T) {
	cfg := mustINI(t, "[pgbouncer]\nauth_type = pam\nauth_user = lookup\n")
	f := finding(t, Evaluate(Input{Config: cfg, Version: version.Must(1, 26, 1)}), "CVE-2026-145678")
	if f.Status != StatusSafe {
		t.Fatalf("pam should be excluded, got %s", f.Status)
	}
}

func TestCVE145681DefaultPreparedStatements(t *testing.T) {
	cfg := mustINI(t, "[pgbouncer]\nauth_type = md5\n")
	f := finding(t, Evaluate(Input{Config: cfg, Version: version.Must(1, 26, 1)}), "CVE-2026-145681")
	if f.Status != StatusExposed {
		t.Fatalf("default max_prepared_statements=200 should expose, got %s", f.Status)
	}
}

func TestCVE145687OutOfRange(t *testing.T) {
	cfg := mustINI(t, "[pgbouncer]\nlog_connections = 1\n")
	f := finding(t, Evaluate(Input{Config: cfg, Version: version.Must(1, 22, 0)}), "CVE-2026-145687")
	if f.Status != StatusSafe {
		t.Fatalf("1.22.0 should be out of range, got %s", f.Status)
	}
}

func TestMergeLiveVulnerableWins(t *testing.T) {
	static := []Finding{{ID: "CVE-2026-145678", Status: StatusExposed}}
	live := []Finding{{ID: "CVE-2026-145678", Status: StatusVulnerable, Explanation: "login ok"}}
	got := MergeLive(static, live)
	if got[0].Status != StatusVulnerable {
		t.Fatalf("%+v", got[0])
	}
}
