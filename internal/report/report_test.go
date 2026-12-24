package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/MohamedBenTaher/pgbouncer-probe/internal/rules"
)

func sample() Document {
	return Document{
		Tool:    "pgbouncer-probe",
		Command: "lint",
		Version: "1.26.1",
		Findings: []rules.Finding{
			{ID: "CVE-2026-145678", Title: "md5 sentinel", Status: rules.StatusExposed, Severity: rules.SeverityCritical, Explanation: "auth_user set", Remediation: "upgrade"},
			{ID: "CVE-2026-145684", Title: "kill uaf", Status: rules.StatusAdvisory, Severity: rules.SeverityHigh, Explanation: "old version", Remediation: "upgrade"},
			{ID: "CVE-2026-145679", Title: "hba", Status: rules.StatusSafe, Severity: rules.SeverityCritical, Explanation: "not hba", Remediation: "upgrade"},
		},
	}
}

func TestTableJSONSARIF(t *testing.T) {
	doc := sample()

	var table bytes.Buffer
	if err := Write(&table, FormatTable, doc); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(table.String(), "CVE-2026-145678") || !strings.Contains(table.String(), "EXPOSED") {
		t.Fatalf("table output: %s", table.String())
	}

	var js bytes.Buffer
	if err := Write(&js, FormatJSON, doc); err != nil {
		t.Fatal(err)
	}
	var decoded Document
	if err := json.Unmarshal(js.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Findings) != 3 {
		t.Fatalf("json findings=%d", len(decoded.Findings))
	}

	var sarif bytes.Buffer
	if err := Write(&sarif, FormatSARIF, doc); err != nil {
		t.Fatal(err)
	}
	var slog map[string]any
	if err := json.Unmarshal(sarif.Bytes(), &slog); err != nil {
		t.Fatal(err)
	}
	if slog["version"] != "2.1.0" {
		t.Fatalf("sarif version=%v", slog["version"])
	}
}

func TestCompareTable(t *testing.T) {
	doc := CompareDocument{
		Left:  Side{Target: "left", Version: "1.26.1"},
		Right: Side{Target: "right", Version: "1.26.2"},
		Rows: []CompareRow{
			{ID: "CVE-2026-145678", Title: "md5", Left: rules.StatusVulnerable, Right: rules.StatusSafe},
		},
	}
	var buf bytes.Buffer
	if err := WriteCompare(&buf, FormatTable, doc); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "10 CVEs, one table") || !strings.Contains(out, "VULNERABLE") || !strings.Contains(out, "SAFE") {
		t.Fatalf("%s", out)
	}
}
