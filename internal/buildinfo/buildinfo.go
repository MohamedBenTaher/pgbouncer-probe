package buildinfo

import "fmt"

// These values are overridden at link time with -ldflags:
//
//	-X github.com/MohamedBenTaher/pgbouncer-probe/internal/buildinfo.Version=v0.1.0
//	-X github.com/MohamedBenTaher/pgbouncer-probe/internal/buildinfo.Commit=<sha>
//	-X github.com/MohamedBenTaher/pgbouncer-probe/internal/buildinfo.Date=<rfc3339>
var (
	Version = "0.1.0"
	Commit  = "none"
	Date    = "unknown"
)

// String is the human-readable version line printed by --version.
func String() string {
	return fmt.Sprintf("pgbouncer-probe %s (commit %s, built %s)", Version, Commit, Date)
}
