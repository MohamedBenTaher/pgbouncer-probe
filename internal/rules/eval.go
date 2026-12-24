package rules

import (
	"fmt"
	"strings"

	"github.com/MohamedBenTaher/pgbouncer-probe/internal/config"
	"github.com/MohamedBenTaher/pgbouncer-probe/internal/version"
)

// Input is the combined static + runtime posture used by the rules.
type Input struct {
	Config  *config.File
	Version version.Version
}

// Evaluate runs all ten CVE checks.
func Evaluate(in Input) []Finding {
	cfg := in.Config
	if cfg == nil {
		cfg = config.NewFile()
	}
	out := make([]Finding, 0, len(Catalog))
	out = append(out, eval145678(cfg, in.Version))
	out = append(out, eval145679(cfg, in.Version))
	out = append(out, eval145680(cfg, in.Version))
	out = append(out, eval145681(cfg, in.Version))
	out = append(out, eval145682(cfg, in.Version))
	out = append(out, eval145683(cfg, in.Version))
	out = append(out, eval145684(cfg, in.Version))
	out = append(out, eval145685(cfg, in.Version))
	out = append(out, eval145686(cfg, in.Version))
	out = append(out, eval145687(cfg, in.Version))
	return out
}

func patched(v version.Version) bool {
	return v.AtLeast(1, 26, 2)
}

func unknownVersion(v version.Version) bool {
	return !v.Known
}

func versionNote(v version.Version) string {
	if unknownVersion(v) {
		return " PgBouncer version is unknown; this finding assumes the instance may be in the affected range."
	}
	return fmt.Sprintf(" Detected version %s.", v.String())
}

func safePatched(id string, v version.Version) Finding {
	f := baseFinding(id)
	f.Status = StatusSafe
	f.Explanation = fmt.Sprintf("PgBouncer %s includes the 1.26.2 fix for %s.", v.String(), id)
	return f
}

func safeOutOfRange(id string, v version.Version, affected string) Finding {
	f := baseFinding(id)
	f.Status = StatusSafe
	f.Explanation = fmt.Sprintf("Version %s is outside the affected range (%s) for %s.", v.String(), affected, id)
	return f
}

func eval145678(cfg *config.File, v version.Version) Finding {
	f := baseFinding("CVE-2026-145678")
	if patched(v) {
		return safePatched(f.ID, v)
	}
	if v.Known && v.LessThan(1, 6, 0) {
		return safeOutOfRange(f.ID, v, "1.6.0–1.26.1")
	}
	authUser, loc, ok := cfg.HasAuthUser()
	authType := cfg.EffectiveAuthType()
	methods := passwordAuthMethods(cfg)
	if !ok {
		f.Status = StatusSafe
		f.Explanation = "auth_user is not set globally or per-database, so auth_query NULL-password handling is not reachable." + versionNote(v)
		return f
	}
	if !methods.passwordAuth {
		f.Status = StatusSafe
		f.Explanation = fmt.Sprintf("auth_user=%s is set, but authentication is not plain/md5/scram-sha-256 (auth_type=%s). CVE-2026-145678 excludes pam and does not apply.", authUser, authType) + versionNote(v)
		f.Locations = []config.Location{loc}
		return f
	}
	f.Status = StatusExposed
	f.Locations = append(f.Locations, loc)
	f.Locations = append(f.Locations, methods.locs...)
	f.Explanation = fmt.Sprintf("auth_user=%s is set and authentication can use %s. On affected versions, auth_query returning a NULL password (expired VALID UNTIL or a passwordless role) is stored as the literal \"md5\" and accepted as a login password.", authUser, strings.Join(methods.names, "/")) + versionNote(v)
	f.Evidence = []string{
		"auth_user=" + authUser,
		"auth_type=" + authType,
	}
	return f
}

func eval145679(cfg *config.File, v version.Version) Finding {
	f := baseFinding("CVE-2026-145679")
	if patched(v) {
		return safePatched(f.ID, v)
	}
	if v.Known && !v.InRangeInclusive(version.Must(1, 25, 0), version.Must(1, 26, 1)) {
		return safeOutOfRange(f.ID, v, "1.25.0–1.26.1")
	}
	authType := cfg.EffectiveAuthType()
	if authType != "hba" {
		f.Status = StatusSafe
		f.Explanation = fmt.Sprintf("auth_type=%s; CVE-2026-145679 requires auth_type=hba.", authType) + versionNote(v)
		return f
	}
	ldap := cfg.NonReplicationLDAP()
	if len(ldap) == 0 {
		f.Status = StatusSafe
		f.Explanation = "auth_type=hba, but auth_hba_file has no non-replication ldap rule." + versionNote(v)
		f.Locations = []config.Location{cfg.Loc("auth_type")}
		return f
	}
	f.Status = StatusExposed
	f.Locations = []config.Location{cfg.Loc("auth_type"), cfg.Loc("auth_hba_file")}
	for _, r := range ldap {
		f.Locations = append(f.Locations, r.Loc)
		f.Evidence = append(f.Evidence, r.Raw)
	}
	f.Explanation = "auth_type=hba and the HBA file contains a non-replication ldap rule. On 1.25.0–1.26.1, replication connections can be matched against the wrong HBA rule, allowing unauthenticated login as any user missing from auth_file." + versionNote(v)
	return f
}

func eval145680(cfg *config.File, v version.Version) Finding {
	f := baseFinding("CVE-2026-145680")
	if patched(v) {
		return safePatched(f.ID, v)
	}
	scram := usesSCRAM(cfg)
	if !scram.yes {
		f.Status = StatusSafe
		f.Explanation = "SCRAM-SHA-256 authentication is not enabled (auth_type or HBA), so empty-password SCRAM login is not reachable." + versionNote(v)
		return f
	}
	empty := cfg.EmptyPasswordUsers()
	authUser, loc, hasAuthUser := cfg.HasAuthUser()
	if len(empty) == 0 && !hasAuthUser {
		f.Status = StatusSafe
		f.Explanation = "SCRAM is enabled, but auth_file has no empty-password entries and auth_user is unset." + versionNote(v)
		f.Locations = scram.locs
		return f
	}
	f.Status = StatusExposed
	f.Locations = append(f.Locations, scram.locs...)
	for _, u := range empty {
		f.Locations = append(f.Locations, u.Loc)
		f.Evidence = append(f.Evidence, fmt.Sprintf("auth_file user %q has an empty password", u.Name))
	}
	if hasAuthUser {
		f.Locations = append(f.Locations, loc)
		f.Evidence = append(f.Evidence, "auth_user="+authUser+" (built-in pgbouncer / missing auth_query row can yield an empty stored password)")
	}
	f.Explanation = "auth_type/HBA uses scram-sha-256 and the configuration has an empty-password auth_file entry and/or auth_user. Before 1.26.2, SCRAM accepted an empty client password for users whose stored password is empty." + versionNote(v)
	return f
}

func eval145681(cfg *config.File, v version.Version) Finding {
	f := baseFinding("CVE-2026-145681")
	if patched(v) {
		return safePatched(f.ID, v)
	}
	if v.Known && !v.InRangeInclusive(version.Must(1, 21, 0), version.Must(1, 26, 1)) {
		return safeOutOfRange(f.ID, v, "1.21.0–1.26.1")
	}
	n, set := cfg.EffectiveMaxPreparedStatements()
	loc := cfg.Loc("max_prepared_statements")
	if n <= 0 {
		f.Status = StatusSafe
		f.Explanation = "max_prepared_statements=0, so the Parse OOM double-free path is disabled." + versionNote(v)
		if set {
			f.Locations = []config.Location{loc}
		}
		return f
	}
	f.Status = StatusExposed
	if set {
		f.Locations = []config.Location{loc}
		f.Evidence = []string{fmt.Sprintf("max_prepared_statements=%d", n)}
	} else {
		f.Evidence = []string{"max_prepared_statements unset; upstream default is 200 (enabled)"}
		f.Locations = []config.Location{{File: cfg.Path, Key: "max_prepared_statements"}}
	}
	f.Explanation = fmt.Sprintf("max_prepared_statements=%d (enabled). On 1.21.0–1.26.1 an OOM while handling Parse can double-free prepared statement data and return a dirty server connection to the pool. This linter does not trigger the OOM.", n) + versionNote(v)
	return f
}

func eval145682(cfg *config.File, v version.Version) Finding {
	f := baseFinding("CVE-2026-145682")
	if patched(v) {
		return safePatched(f.ID, v)
	}
	authUser, loc, ok := cfg.HasAuthUser()
	if !ok {
		f.Status = StatusSafe
		f.Explanation = "auth_user is not set, so the auth_query login-resume race is not reachable." + versionNote(v)
		return f
	}
	risky := riskyAuthQueryMethods(cfg)
	if len(risky.names) == 0 {
		f.Status = StatusSafe
		f.Explanation = fmt.Sprintf("auth_user=%s is set, but authentication is not plain/trust/cert/peer (md5, scram-sha-256, and pam are unaffected).", authUser) + versionNote(v)
		f.Locations = []config.Location{loc}
		return f
	}
	f.Status = StatusExposed
	f.Locations = append([]config.Location{loc}, risky.locs...)
	f.Evidence = []string{"auth_user=" + authUser, "methods=" + strings.Join(risky.names, ",")}
	f.Explanation = fmt.Sprintf("auth_user=%s is combined with %s authentication. Before 1.26.2, login can resume before the client is unlinked from the auth_user server connection, so queries may run as auth_user. This linter does not trigger the race.", authUser, strings.Join(risky.names, "/")) + versionNote(v)
	return f
}

func eval145683(cfg *config.File, v version.Version) Finding {
	f := baseFinding("CVE-2026-145683")
	if patched(v) {
		return safePatched(f.ID, v)
	}
	global := cfg.EffectivePoolMode()
	var hits []string
	var locs []config.Location
	if global == "transaction" || global == "statement" {
		hits = append(hits, "global pool_mode="+global)
		locs = append(locs, cfg.Loc("pool_mode"))
	}
	for _, db := range cfg.Databases {
		mode := db.PoolMode
		if mode == "" {
			mode = global
		}
		if mode == "transaction" || mode == "statement" {
			if db.PoolMode != "" || global == "transaction" || global == "statement" {
				hits = append(hits, fmt.Sprintf("database %s pool_mode=%s", db.Name, mode))
				locs = append(locs, db.Loc)
			}
		}
	}
	for _, u := range cfg.Users {
		mode := u.PoolMode
		if mode == "" {
			continue
		}
		if mode == "transaction" || mode == "statement" {
			hits = append(hits, fmt.Sprintf("user %s pool_mode=%s", u.Name, mode))
			locs = append(locs, u.Loc)
		}
	}
	if len(hits) == 0 {
		f.Status = StatusSafe
		f.Explanation = "Effective pooling is session mode globally, per-database, and per-user. CVE-2026-145683 does not affect session pooling." + versionNote(v)
		return f
	}
	f.Status = StatusExposed
	f.Locations = uniqueLocs(locs)
	f.Evidence = hits
	f.Explanation = "transaction or statement pooling is in effect. Before 1.26.2, a server connection can be released mid-packet (for example a large CopyData), leaking the remainder to another pool or user. This linter does not inject packets." + versionNote(v)
	return f
}

func eval145684(cfg *config.File, v version.Version) Finding {
	f := baseFinding("CVE-2026-145684")
	if patched(v) {
		return safePatched(f.ID, v)
	}
	f.Status = StatusAdvisory
	f.Explanation = "Any PgBouncer before 1.26.2 can leave a waiting client pointing at a freed pool after KILL or after removing a database and reloading, leading to a use-after-free. This is a version advisory; the linter does not issue KILL or reload." + versionNote(v)
	if cfg.Path != "" {
		f.Locations = []config.Location{{File: cfg.Path}}
	}
	return f
}

func eval145685(cfg *config.File, v version.Version) Finding {
	f := baseFinding("CVE-2026-145685")
	if patched(v) {
		return safePatched(f.ID, v)
	}
	f.Status = StatusAdvisory
	f.Explanation = "The CVE-2026-6665 fix in 1.25.2 was incomplete: a malicious backend SCRAM server-first nonce can still overflow a stack buffer by up to 45 bytes before 1.26.2. This is a version advisory; the linter does not send oversized nonces." + versionNote(v)
	if cfg.Path != "" {
		f.Locations = []config.Location{{File: cfg.Path}}
	}
	return f
}

func eval145686(cfg *config.File, v version.Version) Finding {
	f := baseFinding("CVE-2026-145686")
	if patched(v) {
		return safePatched(f.ID, v)
	}
	clear := cleartextAuthMethods(cfg)
	pkt, pktSet := cfg.EffectiveMaxPacketSize()
	raised := pkt > config.DefaultMaxPacketSize
	scramUsers := cfg.SCRAMUsers()
	if len(clear.names) == 0 && !raised {
		f.Status = StatusSafe
		f.Explanation = "Clear-text password methods (plain / HBA password / ldap / pam) are not enabled, and max_packet_size is not raised above 2147483647." + versionNote(v)
		return f
	}
	f.Status = StatusExposed
	f.Locations = append(f.Locations, clear.locs...)
	if raised {
		f.Locations = append(f.Locations, cfg.Loc("max_packet_size"))
		f.Evidence = append(f.Evidence, fmt.Sprintf("max_packet_size=%d (above default 2147483647; crash condition)", pkt))
	} else if pktSet {
		f.Evidence = append(f.Evidence, fmt.Sprintf("max_packet_size=%d", pkt))
	}
	if len(clear.names) > 0 {
		f.Evidence = append(f.Evidence, "clear-text methods: "+strings.Join(clear.names, ","))
	}
	if len(scramUsers) > 0 && len(clear.names) > 0 {
		f.Evidence = append(f.Evidence, fmt.Sprintf("%d auth_file user(s) store SCRAM secrets", len(scramUsers)))
		for _, u := range scramUsers {
			f.Locations = append(f.Locations, u.Loc)
		}
	}
	f.Explanation = "Before 1.26.2, an over-long clear-text password can hang or crash PgBouncer when auth_type=plain or HBA password/ldap/pam is used, especially for SCRAM-stored users. A crash also requires max_packet_size above the default. This linter does not send oversized passwords." + versionNote(v)
	return f
}

func eval145687(cfg *config.File, v version.Version) Finding {
	f := baseFinding("CVE-2026-145687")
	if patched(v) {
		return safePatched(f.ID, v)
	}
	if v.Known && !v.InRangeInclusive(version.Must(1, 23, 0), version.Must(1, 26, 1)) {
		return safeOutOfRange(f.ID, v, "1.23.0–1.26.1")
	}
	n, set := cfg.EffectiveLogConnections()
	if n == 0 {
		f.Status = StatusSafe
		f.Explanation = "log_connections=0, so the over-long startup username logging path is disabled." + versionNote(v)
		if set {
			f.Locations = []config.Location{cfg.Loc("log_connections")}
		}
		return f
	}
	f.Status = StatusExposed
	if set {
		f.Locations = []config.Location{cfg.Loc("log_connections")}
		f.Evidence = []string{fmt.Sprintf("log_connections=%d", n)}
	} else {
		f.Evidence = []string{"log_connections unset; upstream default is 1 (enabled)"}
		f.Locations = []config.Location{{File: cfg.Path, Key: "log_connections"}}
	}
	f.Explanation = "log_connections is enabled (default 1). On 1.23.0–1.26.1 a large StartupMessage with an over-long user name can read freed memory and crash. This linter does not send oversized startup packets." + versionNote(v)
	return f
}

type methodSet struct {
	yes          bool
	passwordAuth bool
	names        []string
	locs         []config.Location
}

func passwordAuthMethods(cfg *config.File) methodSet {
	return collectMethods(cfg, []string{"plain", "md5", "scram-sha-256"})
}

func usesSCRAM(cfg *config.File) methodSet {
	return collectMethods(cfg, []string{"scram-sha-256"})
}

func riskyAuthQueryMethods(cfg *config.File) methodSet {
	return collectMethods(cfg, []string{"plain", "trust", "cert", "peer"})
}

func cleartextAuthMethods(cfg *config.File) methodSet {
	ms := collectMethods(cfg, []string{"plain", "ldap", "pam"})
	// HBA uses "password" for clear-text.
	if cfg.EffectiveAuthType() == "hba" {
		for _, r := range cfg.HBAMethods("password") {
			ms.names = appendUnique(ms.names, "password")
			ms.locs = append(ms.locs, r.Loc)
			ms.yes = true
		}
	}
	if cfg.EffectiveAuthType() == "ldap" || cfg.EffectiveAuthType() == "pam" || cfg.EffectiveAuthType() == "plain" {
		ms.yes = true
	}
	return ms
}

func collectMethods(cfg *config.File, want []string) methodSet {
	var ms methodSet
	authType := cfg.EffectiveAuthType()
	if authType == "hba" {
		ms.locs = append(ms.locs, cfg.Loc("auth_type"))
		for _, r := range cfg.HBARules {
			for _, w := range want {
				if r.MethodIs(w) {
					ms.yes = true
					ms.passwordAuth = true
					ms.names = appendUnique(ms.names, w)
					ms.locs = append(ms.locs, r.Loc)
				}
			}
		}
		return ms
	}
	for _, w := range want {
		if authType == w {
			ms.yes = true
			ms.passwordAuth = true
			ms.names = appendUnique(ms.names, w)
			ms.locs = append(ms.locs, cfg.Loc("auth_type"))
		}
	}
	return ms
}

func appendUnique(in []string, v string) []string {
	for _, x := range in {
		if x == v {
			return in
		}
	}
	return append(in, v)
}

func uniqueLocs(in []config.Location) []config.Location {
	seen := map[string]bool{}
	var out []config.Location
	for _, l := range in {
		k := fmt.Sprintf("%s:%d:%s", l.File, l.Line, l.Key)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, l)
	}
	return out
}

// MergeLive overlays live probe results onto static findings. A live VULNERABLE
// or PASS result replaces the matching CVE; other live statuses only upgrade severity.
func MergeLive(static, live []Finding) []Finding {
	byID := map[string]Finding{}
	order := make([]string, 0, len(static))
	for _, f := range static {
		byID[f.ID] = f
		order = append(order, f.ID)
	}
	for _, lf := range live {
		cur, ok := byID[lf.ID]
		if !ok {
			byID[lf.ID] = lf
			order = append(order, lf.ID)
			continue
		}
		if lf.Status == StatusVulnerable || lf.Status == StatusPass {
			cur.Status = lf.Status
			if lf.Explanation != "" {
				cur.Explanation = lf.Explanation
			}
			cur.Evidence = append(cur.Evidence, lf.Evidence...)
			byID[lf.ID] = cur
			continue
		}
		if lf.Status.Rank() > cur.Status.Rank() {
			cur.Status = lf.Status
			if lf.Explanation != "" {
				cur.Explanation = lf.Explanation
			}
		}
		cur.Evidence = append(cur.Evidence, lf.Evidence...)
		byID[lf.ID] = cur
	}
	out := make([]Finding, 0, len(order))
	for _, id := range order {
		out = append(out, byID[id])
	}
	return out
}

// CountBad returns how many findings are VULNERABLE or EXPOSED.
func CountBad(findings []Finding) int {
	n := 0
	for _, f := range findings {
		if f.Status.Bad() {
			n++
		}
	}
	return n
}
