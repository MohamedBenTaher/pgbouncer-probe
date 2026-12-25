package buildinfo

import (
	"strings"
	"testing"
)

func TestStringIncludesMetadata(t *testing.T) {
	got := String()
	for _, want := range []string{"pgbouncer-probe", Version, Commit, Date} {
		if !strings.Contains(got, want) {
			t.Fatalf("version string %q missing %q", got, want)
		}
	}
}
