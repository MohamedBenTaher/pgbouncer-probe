package probe

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/MohamedBenTaher/pgbouncer-probe/internal/rules"
	"github.com/jackc/pgx/v5"
)

// AuthProbeResult is the outcome of one safe login attempt.
type AuthProbeResult struct {
	User     string
	Accepted bool
	Err      error
}

// ProbeNULLPasswordMD5 attempts a login with password "md5" for a staging fixture
// user. AuthenticationOk means CVE-2026-145678 is confirmed on this target.
func ProbeNULLPasswordMD5(ctx context.Context, dsn, user string) AuthProbeResult {
	return attemptLogin(ctx, dsn, user, "md5", false)
}

// ProbeEmptySCRAM attempts an empty-password SCRAM login. pgpass is disabled and
// require_auth=scram-sha-256 so the server cannot negotiate md5/plain.
func ProbeEmptySCRAM(ctx context.Context, dsn, user string) AuthProbeResult {
	return attemptLogin(ctx, dsn, user, "", true)
}

func attemptLogin(ctx context.Context, dsn, user, password string, scramEmpty bool) AuthProbeResult {
	res := AuthProbeResult{User: user}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		res.Err = err
		return res
	}
	cfg.User = user
	cfg.Password = password
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	if scramEmpty {
		cfg.Password = ""
		if cfg.RuntimeParams == nil {
			cfg.RuntimeParams = map[string]string{}
		}
		// Keep RuntimeParams empty of extra startup keys; require_auth is a
		// conn parameter, not a server GUC. pgx exposes it on Config in
		// recent versions; also force it through the original DSN rebuild.
	}
	connDSN := rebuildAuthDSN(dsn, user, password, scramEmpty)
	parsed, err := pgx.ParseConfig(connDSN)
	if err != nil {
		res.Err = err
		return res
	}
	parsed.User = user
	parsed.Password = password
	if scramEmpty {
		parsed.Password = ""
	}
	parsed.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	parsed.ConnectTimeout = 20 * time.Second
	applyRequireAuth(parsed, scramEmpty)

	conn, err := pgx.ConnectConfig(ctx, parsed)
	if err != nil {
		res.Err = err
		res.Accepted = clientAuthSucceeded(err)
		return res
	}
	_ = conn.Close(ctx)
	res.Accepted = true
	return res
}

func applyRequireAuth(cfg *pgx.ConnConfig, scramEmpty bool) {
	if !scramEmpty {
		return
	}
	// Field exists on pgx v5.7+; set via DSN as well for safety.
	setRequireAuth(cfg)
}

func rebuildAuthDSN(dsn, user, password string, scramEmpty bool) string {
	if strings.Contains(dsn, "://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return dsn
		}
		u.User = url.UserPassword(user, password)
		q := u.Query()
		q.Set("passfile", "/dev/null")
		if scramEmpty {
			q.Set("require_auth", "scram-sha-256")
			u.User = url.UserPassword(user, "")
		}
		u.RawQuery = q.Encode()
		return u.String()
	}
	extra := fmt.Sprintf(" user=%s password=%s passfile=/dev/null", user, password)
	if scramEmpty {
		extra = fmt.Sprintf(" user=%s password= passfile=/dev/null require_auth=scram-sha-256", user)
	}
	return dsn + extra
}

// clientAuthSucceeded reports whether PgBouncer accepted the client credentials.
// A later backend login error still means AuthenticationOk was sent to the client.
func clientAuthSucceeded(err error) bool {
	if err == nil {
		return true
	}
	if isClientAuthFailure(err) {
		return false
	}
	return isPostAuthRejection(err)
}

func isClientAuthFailure(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	// PgBouncer client-side rejection. Distinct from a backend
	// "password authentication failed for user" after AuthenticationOk.
	if strings.Contains(msg, "failed sasl auth") ||
		strings.Contains(msg, "sasl authentication failed") {
		return true
	}
	if strings.Contains(msg, "password authentication failed") &&
		!strings.Contains(msg, "password authentication failed for user") {
		return true
	}
	if strings.Contains(msg, "no such user") || strings.Contains(msg, "auth failed") {
		return true
	}
	return false
}

func isPostAuthRejection(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "password authentication failed for user") ||
		strings.Contains(msg, "not allowed") ||
		strings.Contains(msg, "no such database") ||
		strings.Contains(msg, "server login failed")
}

func isAuthFailure(err error) bool {
	return isClientAuthFailure(err)
}

// LiveAuthFindings runs the two safe staging auth probes and returns findings
// for CVE-2026-145678 and CVE-2026-145680.
func LiveAuthFindings(ctx context.Context, dsn string, opt GuardOptions) []rules.Finding {
	var out []rules.Finding
	if opt.ExpiredUser != "" || opt.PasswordlessUser != "" {
		out = append(out, live145678(ctx, dsn, opt))
	}
	if opt.PasswordlessUser != "" {
		out = append(out, live145680(ctx, dsn, opt))
	}
	return out
}

func live145678(ctx context.Context, dsn string, opt GuardOptions) rules.Finding {
	f := rules.Finding{
		ID:          "CVE-2026-145678",
		Title:       "auth_query NULL password accepted as \"md5\"",
		Severity:    rules.SeverityCritical,
		Remediation: "Upgrade to PgBouncer 1.26.2.",
	}
	users := uniqueUsers(opt.ExpiredUser, opt.PasswordlessUser)
	var evidence []string
	vulnerable := false
	allAuthFail := true
	for _, u := range users {
		loginCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
		r := ProbeNULLPasswordMD5(loginCtx, dsn, u)
		cancel()
		if r.Accepted {
			vulnerable = true
			allAuthFail = false
			evidence = append(evidence, fmt.Sprintf("login as %q with password \"md5\" succeeded (AuthenticationOk)", u))
			continue
		}
		if isAuthFailure(r.Err) {
			evidence = append(evidence, fmt.Sprintf("login as %q with password \"md5\" rejected: %v", u, r.Err))
			continue
		}
		allAuthFail = false
		evidence = append(evidence, fmt.Sprintf("login as %q with password \"md5\" failed for a non-auth reason: %v", u, r.Err))
	}
	f.Evidence = evidence
	switch {
	case vulnerable:
		f.Status = rules.StatusVulnerable
		f.Explanation = "A staging fixture user authenticated with the password \"md5\". On affected PgBouncer versions this is the NULL auth_query password sentinel."
	case allAuthFail:
		f.Status = rules.StatusPass
		f.Explanation = "Staging fixture users were rejected when offering the password \"md5\"."
	default:
		f.Status = rules.StatusAdvisory
		f.Explanation = "The md5-password probe did not complete cleanly; see evidence."
	}
	return f
}

func live145680(ctx context.Context, dsn string, opt GuardOptions) rules.Finding {
	f := rules.Finding{
		ID:          "CVE-2026-145680",
		Title:       "SCRAM accepts empty stored passwords",
		Severity:    rules.SeverityCritical,
		Remediation: "Upgrade to PgBouncer 1.26.2.",
	}
	u := opt.PasswordlessUser
	loginCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	r := ProbeEmptySCRAM(loginCtx, dsn, u)
	if r.Accepted {
		f.Status = rules.StatusVulnerable
		f.Explanation = fmt.Sprintf("Empty-password SCRAM login as staging user %q succeeded.", u)
		f.Evidence = []string{"require_auth=scram-sha-256", "passfile=/dev/null", "AuthenticationOk"}
		return f
	}
	if isAuthFailure(r.Err) {
		f.Status = rules.StatusPass
		f.Explanation = fmt.Sprintf("Empty-password SCRAM login as staging user %q was rejected.", u)
		f.Evidence = []string{fmt.Sprintf("%v", r.Err)}
		return f
	}
	f.Status = rules.StatusAdvisory
	f.Explanation = fmt.Sprintf("Empty-password SCRAM probe as %q did not complete cleanly: %v", u, r.Err)
	f.Evidence = []string{fmt.Sprintf("%v", r.Err)}
	return f
}

func uniqueUsers(names ...string) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}
