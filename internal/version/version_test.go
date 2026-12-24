package version

import "testing"

func TestParseShowVersion(t *testing.T) {
	v, err := ParseShowVersion("PgBouncer 1.26.1")
	if err != nil {
		t.Fatal(err)
	}
	if !v.Known || v.Major != 1 || v.Minor != 26 || v.Patch != 1 {
		t.Fatalf("got %+v", v)
	}
	v, err = ParseShowVersion("PgBouncer 1.26.2 (Debian 1.26.2-1)")
	if err != nil {
		t.Fatal(err)
	}
	if v.Patch != 2 {
		t.Fatalf("got %+v", v)
	}
	if _, err := ParseShowVersion("PostgreSQL 17.0"); err == nil {
		t.Fatal("expected error")
	}
}

func TestParseCLI(t *testing.T) {
	v, err := ParseCLI("1.26.1")
	if err != nil {
		t.Fatal(err)
	}
	if !v.InRangeInclusive(Must(1, 23, 0), Must(1, 26, 1)) {
		t.Fatal("expected in range")
	}
	if !Must(1, 26, 2).AtLeast(1, 26, 2) {
		t.Fatal("1.26.2 should be patched")
	}
	if !Must(1, 21, 0).LessThan(1, 26, 2) {
		t.Fatal("1.21.0 < 1.26.2")
	}
	empty, err := ParseCLI("")
	if err != nil {
		t.Fatal(err)
	}
	if empty.Known {
		t.Fatal("empty version should be unknown")
	}
}
