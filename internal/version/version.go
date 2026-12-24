package version

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// DistroBackportCaveat is included whenever a version is parsed from SHOW VERSION
// or supplied on the CLI. Distribution packages may backport security fixes
// without changing the advertised upstream version string.
const DistroBackportCaveat = "Version strings can be misleading on distro-backported packages: a vendor may ship 1.26.2 fixes under an older advertised version, or leave an unpatched build labeled with a nearby version. Confirm the package changelog when the binary is not an upstream build."

var (
	showVersionRE = regexp.MustCompile(`^PgBouncer (\d+)\.(\d+)\.(\d+)`)
	plainRE       = regexp.MustCompile(`^v?(\d+)\.(\d+)\.(\d+)$`)
)

// Version is a parsed PgBouncer semantic version.
type Version struct {
	Major int
	Minor int
	Patch int
	Raw   string
	Known bool
}

func (v Version) String() string {
	if !v.Known {
		return "unknown"
	}
	if v.Raw != "" {
		return v.Raw
	}
	return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch)
}

func (v Version) Cmp(o Version) int {
	if v.Major != o.Major {
		return cmpInt(v.Major, o.Major)
	}
	if v.Minor != o.Minor {
		return cmpInt(v.Minor, o.Minor)
	}
	return cmpInt(v.Patch, o.Patch)
}

func (v Version) LessThan(major, minor, patch int) bool {
	return v.Known && v.Cmp(Version{Major: major, Minor: minor, Patch: patch, Known: true}) < 0
}

func (v Version) AtLeast(major, minor, patch int) bool {
	return v.Known && v.Cmp(Version{Major: major, Minor: minor, Patch: patch, Known: true}) >= 0
}

func (v Version) InRangeInclusive(min, max Version) bool {
	if !v.Known {
		return false
	}
	return v.Cmp(min) >= 0 && v.Cmp(max) <= 0
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

// ParseShowVersion extracts the version from a PgBouncer SHOW VERSION string.
func ParseShowVersion(s string) (Version, error) {
	s = strings.TrimSpace(s)
	m := showVersionRE.FindStringSubmatch(s)
	if m == nil {
		return Version{}, fmt.Errorf("unrecognized SHOW VERSION output %q (want prefix PgBouncer X.Y.Z)", s)
	}
	return fromMatch(m, s)
}

// ParseCLI parses a user-supplied version such as "1.26.1" or "v1.26.1".
func ParseCLI(s string) (Version, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Version{}, nil
	}
	if strings.HasPrefix(s, "PgBouncer ") {
		return ParseShowVersion(s)
	}
	m := plainRE.FindStringSubmatch(s)
	if m == nil {
		return Version{}, fmt.Errorf("invalid version %q (want X.Y.Z)", s)
	}
	return fromMatch(m, s)
}

func fromMatch(m []string, raw string) (Version, error) {
	maj, err := strconv.Atoi(m[1])
	if err != nil {
		return Version{}, err
	}
	min, err := strconv.Atoi(m[2])
	if err != nil {
		return Version{}, err
	}
	pat, err := strconv.Atoi(m[3])
	if err != nil {
		return Version{}, err
	}
	return Version{Major: maj, Minor: min, Patch: pat, Raw: raw, Known: true}, nil
}

// Must is a test helper for known versions.
func Must(major, minor, patch int) Version {
	return Version{Major: major, Minor: minor, Patch: patch, Raw: fmt.Sprintf("%d.%d.%d", major, minor, patch), Known: true}
}
