package rules

import "github.com/MohamedBenTaher/pgbouncer-probe/internal/config"

// Status is the evaluation outcome for one CVE.
type Status string

const (
	StatusVulnerable Status = "VULNERABLE"
	StatusExposed    Status = "EXPOSED"
	StatusAdvisory   Status = "ADVISORY"
	StatusPass       Status = "PASS"
	StatusSafe       Status = "SAFE"
)

func (s Status) Rank() int {
	switch s {
	case StatusVulnerable:
		return 5
	case StatusExposed:
		return 4
	case StatusAdvisory:
		return 3
	case StatusPass:
		return 2
	case StatusSafe:
		return 1
	default:
		return 0
	}
}

func (s Status) Bad() bool {
	return s == StatusVulnerable || s == StatusExposed
}

// Severity is a coarse impact rating.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// Finding is one CVE evaluation result.
type Finding struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	Status      Status            `json:"status"`
	Severity    Severity          `json:"severity"`
	Explanation string            `json:"explanation"`
	Remediation string            `json:"remediation"`
	Locations   []config.Location `json:"locations,omitempty"`
	Evidence    []string          `json:"evidence,omitempty"`
}

// CatalogEntry describes a CVE independently of a specific config.
type CatalogEntry struct {
	ID          string
	Title       string
	Severity    Severity
	Affected    string
	Remediation string
}

// Catalog is the ten CVEs fixed in PgBouncer 1.26.2.
var Catalog = []CatalogEntry{
	{
		ID:          "CVE-2026-145678",
		Title:       "auth_query NULL password accepted as \"md5\"",
		Severity:    SeverityCritical,
		Affected:    "1.6.0–1.26.1",
		Remediation: "Upgrade to PgBouncer 1.26.2. Until then, avoid auth_query for password authentication, or ensure every login role has a non-NULL password and is not expired.",
	},
	{
		ID:          "CVE-2026-145679",
		Title:       "HBA ldap rule mix-up on replication connections",
		Severity:    SeverityCritical,
		Affected:    "1.25.0–1.26.1",
		Remediation: "Upgrade to PgBouncer 1.26.2. Until then, do not combine auth_type=hba with non-replication ldap rules, or disable replication connections.",
	},
	{
		ID:          "CVE-2026-145680",
		Title:       "SCRAM accepts empty stored passwords",
		Severity:    SeverityCritical,
		Affected:    "< 1.26.2",
		Remediation: "Upgrade to PgBouncer 1.26.2. Until then, never list passwordless users in auth_file when auth_type=scram-sha-256, and do not rely on the built-in pgbouncer user.",
	},
	{
		ID:          "CVE-2026-145681",
		Title:       "Parse OOM double-free with prepared statements",
		Severity:    SeverityHigh,
		Affected:    "1.21.0–1.26.1",
		Remediation: "Upgrade to PgBouncer 1.26.2. As a temporary mitigation, set max_prepared_statements=0 (disables protocol-level prepared statement tracking).",
	},
	{
		ID:          "CVE-2026-145682",
		Title:       "auth_query login resumes before unlinking auth_user connection",
		Severity:    SeverityHigh,
		Affected:    "< 1.26.2",
		Remediation: "Upgrade to PgBouncer 1.26.2. Until then, do not combine auth_user with plain, trust, cert, or peer authentication.",
	},
	{
		ID:          "CVE-2026-145683",
		Title:       "transaction/statement pooling can leak mid-packet to another pool",
		Severity:    SeverityCritical,
		Affected:    "< 1.26.2",
		Remediation: "Upgrade to PgBouncer 1.26.2. Until then, use pool_mode=session globally and avoid per-database or per-user transaction/statement overrides.",
	},
	{
		ID:          "CVE-2026-145684",
		Title:       "KILL / removed database reload use-after-free",
		Severity:    SeverityHigh,
		Affected:    "< 1.26.2",
		Remediation: "Upgrade to PgBouncer 1.26.2. Avoid KILL and removing databases under load on unpatched versions.",
	},
	{
		ID:          "CVE-2026-145685",
		Title:       "Incomplete CVE-2026-6665 SCRAM nonce stack overflow",
		Severity:    SeverityHigh,
		Affected:    "< 1.26.2",
		Remediation: "Upgrade to PgBouncer 1.26.2. Treat untrusted backends as hostile on unpatched versions.",
	},
	{
		ID:          "CVE-2026-145686",
		Title:       "Over-long clear-text password DoS / crash",
		Severity:    SeverityHigh,
		Affected:    "< 1.26.2",
		Remediation: "Upgrade to PgBouncer 1.26.2. Prefer SCRAM over plain/password/ldap/pam, and leave max_packet_size at the default 2147483647.",
	},
	{
		ID:          "CVE-2026-145687",
		Title:       "log_connections + over-long startup username use-after-free",
		Severity:    SeverityHigh,
		Affected:    "1.23.0–1.26.1",
		Remediation: "Upgrade to PgBouncer 1.26.2. As a temporary mitigation, set log_connections=0.",
	},
}

func catalogByID(id string) CatalogEntry {
	for _, c := range Catalog {
		if c.ID == id {
			return c
		}
	}
	return CatalogEntry{ID: id}
}

func baseFinding(id string) Finding {
	c := catalogByID(id)
	return Finding{
		ID:          c.ID,
		Title:       c.Title,
		Severity:    c.Severity,
		Remediation: c.Remediation,
	}
}

// Worse returns the more severe of two statuses.
func Worse(a, b Status) Status {
	if a.Rank() >= b.Rank() {
		return a
	}
	return b
}
