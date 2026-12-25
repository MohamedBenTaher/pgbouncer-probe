package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLintExitCode(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "pgbouncer.ini")
	body := "[pgbouncer]\nauth_type = md5\nauth_user = lookup\npool_mode = transaction\n"
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := Run([]string{"lint", "--config", cfg, "--version", "1.26.1", "--format", "json"}, &stdout, &stderr)
	if code != 1 {
		t.Fatalf("exit %d stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}
	if !strings.Contains(stdout.String(), "CVE-2026-145678") {
		t.Fatalf("%s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	code = Run([]string{"lint", "--config", cfg, "--version", "1.26.2", "--format", "json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("patched exit %d stderr=%s", code, stderr.String())
	}
}

func TestVersionCommand(t *testing.T) {
	for _, arg := range []string{"version", "--version", "-v"} {
		var stdout, stderr bytes.Buffer
		code := Run([]string{arg}, &stdout, &stderr)
		if code != 0 {
			t.Fatalf("%s exit %d stderr=%s", arg, code, stderr.String())
		}
		out := stdout.String()
		if !strings.Contains(out, "pgbouncer-probe") || !strings.Contains(out, "commit") || !strings.Contains(out, "built") {
			t.Fatalf("%s output %q", arg, out)
		}
	}
}

func TestCheckProbeGuardCLI(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := Run([]string{"check", "--dsn", "postgres://admin@127.0.0.1:6432/pgbouncer", "--mode", "probe"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(stderr.String(), "i-understand-staging-only") {
		t.Fatalf("%s", stderr.String())
	}
}
