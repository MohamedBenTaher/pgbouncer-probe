package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/MohamedBenTaher/pgbouncer-probe/internal/buildinfo"
	"github.com/MohamedBenTaher/pgbouncer-probe/internal/config"
	"github.com/MohamedBenTaher/pgbouncer-probe/internal/probe"
	"github.com/MohamedBenTaher/pgbouncer-probe/internal/report"
	"github.com/MohamedBenTaher/pgbouncer-probe/internal/rules"
	"github.com/MohamedBenTaher/pgbouncer-probe/internal/version"
)

const usage = `pgbouncer-probe — defensive PgBouncer 1.26.2 CVE posture checker

Usage:
  pgbouncer-probe lint    --config pgbouncer.ini [flags]
  pgbouncer-probe check   --dsn DSN [flags]
  pgbouncer-probe compare --left-dsn DSN --right-dsn DSN [flags]
  pgbouncer-probe version
  pgbouncer-probe help

Live auth probes never run unless --mode=probe and --i-understand-staging-only
are both set. This tool does not crash, overflow, or inject packets.
`

// Run is the process entrypoint.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "lint":
		return cmdLint(args[1:], stdout, stderr)
	case "check":
		return cmdCheck(args[1:], stdout, stderr)
	case "compare":
		return cmdCompare(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, buildinfo.String())
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func cmdLint(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("lint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to pgbouncer.ini")
	authFile := fs.String("auth-file", "", "override auth_file")
	hbaFile := fs.String("hba-file", "", "override auth_hba_file")
	verFlag := fs.String("version", "", "PgBouncer version to assume (e.g. 1.26.1)")
	formatFlag := fs.String("format", "table", "table|json|sarif")
	failOn := fs.String("fail-on", "vulnerable,exposed", "comma-separated statuses that cause a non-zero exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *configPath == "" {
		fmt.Fprintln(stderr, "lint requires --config")
		return 2
	}
	format, err := report.ParseFormat(*formatFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	ver, err := version.ParseCLI(*verFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	cfg, err := config.Load(config.LoadOptions{ConfigPath: *configPath, AuthFile: *authFile, HBAFile: *hbaFile})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	findings := rules.Evaluate(rules.Input{Config: cfg, Version: ver})
	doc := report.NewDocument("lint", findings)
	doc.Version = ver.String()
	doc.Target = cfg.Path
	doc.Warnings = cfg.Warnings
	if err := report.Write(stdout, format, doc); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	return exitFor(findings, *failOn)
}

func cmdCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dsn := fs.String("dsn", "", "admin console DSN (database pgbouncer)")
	configPath := fs.String("config", "", "optional pgbouncer.ini to merge with live SHOW output")
	authFile := fs.String("auth-file", "", "override auth_file")
	hbaFile := fs.String("hba-file", "", "override auth_hba_file")
	modeFlag := fs.String("mode", "inspect", "inspect|probe")
	understand := fs.Bool("i-understand-staging-only", false, "required for --mode=probe")
	allowRemote := fs.Bool("allow-remote", false, "allow probe against hosts outside the default allowlist")
	expired := fs.String("expired-user", "", "staging fixture username with expired VALID UNTIL")
	passwordless := fs.String("passwordless-user", "", "staging fixture username with empty/NULL password")
	probeDB := fs.String("probe-db", "postgres", "database name used for live auth probes")
	formatFlag := fs.String("format", "table", "table|json|sarif")
	failOn := fs.String("fail-on", "vulnerable,exposed", "comma-separated statuses that cause a non-zero exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *dsn == "" {
		fmt.Fprintln(stderr, "check requires --dsn")
		return 2
	}
	format, err := report.ParseFormat(*formatFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	mode, err := probe.ParseMode(*modeFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	opt := probe.GuardOptions{
		Mode:              mode,
		UnderstandStaging: *understand,
		AllowRemote:       *allowRemote,
		ExpiredUser:       *expired,
		PasswordlessUser:  *passwordless,
	}
	findings, ver, warnings, err := runCheck(*dsn, *configPath, *authFile, *hbaFile, *probeDB, opt)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	doc := report.NewDocument("check", findings)
	doc.Version = ver
	doc.Target = redactDSN(*dsn)
	doc.Warnings = warnings
	if err := report.Write(stdout, format, doc); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	return exitFor(findings, *failOn)
}

func cmdCompare(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	fs.SetOutput(stderr)
	left := fs.String("left-dsn", "", "left admin console DSN")
	right := fs.String("right-dsn", "", "right admin console DSN")
	configPath := fs.String("config", "", "optional pgbouncer.ini to merge")
	authFile := fs.String("auth-file", "", "override auth_file")
	hbaFile := fs.String("hba-file", "", "override auth_hba_file")
	modeFlag := fs.String("mode", "inspect", "inspect|probe")
	understand := fs.Bool("i-understand-staging-only", false, "required for --mode=probe")
	allowRemote := fs.Bool("allow-remote", false, "allow probe against hosts outside the default allowlist")
	expired := fs.String("expired-user", "", "staging fixture username with expired VALID UNTIL")
	passwordless := fs.String("passwordless-user", "", "staging fixture username with empty/NULL password")
	probeDB := fs.String("probe-db", "postgres", "database name used for live auth probes")
	formatFlag := fs.String("format", "table", "table|json|sarif")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *left == "" || *right == "" {
		fmt.Fprintln(stderr, "compare requires --left-dsn and --right-dsn")
		return 2
	}
	format, err := report.ParseFormat(*formatFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	mode, err := probe.ParseMode(*modeFlag)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	opt := probe.GuardOptions{
		Mode:              mode,
		UnderstandStaging: *understand,
		AllowRemote:       *allowRemote,
		ExpiredUser:       *expired,
		PasswordlessUser:  *passwordless,
	}
	lf, lv, _, err := runCheck(*left, *configPath, *authFile, *hbaFile, *probeDB, opt)
	if err != nil {
		fmt.Fprintf(stderr, "left: %v\n", err)
		return 2
	}
	rf, rv, _, err := runCheck(*right, *configPath, *authFile, *hbaFile, *probeDB, opt)
	if err != nil {
		fmt.Fprintf(stderr, "right: %v\n", err)
		return 2
	}
	doc := report.CompareDocument{
		Tool:    "pgbouncer-probe",
		Command: "compare",
		Caveat:  version.DistroBackportCaveat,
		Left:    report.Side{Target: redactDSN(*left), Version: lv},
		Right:   report.Side{Target: redactDSN(*right), Version: rv},
		Rows:    report.BuildCompareRows(lf, rf),
	}
	if err := report.WriteCompare(stdout, format, doc); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	return 0
}

func runCheck(dsn, configPath, authFile, hbaFile, probeDB string, opt probe.GuardOptions) ([]rules.Finding, string, []string, error) {
	if err := probe.CheckGuards(dsn, opt); err != nil {
		return nil, "", nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	adminDSN := rewriteDatabase(dsn, "pgbouncer")
	snap, err := probe.Inspect(ctx, adminDSN)
	if err != nil {
		return nil, "", nil, err
	}
	cfg := probe.ConfigFileFromSnapshot(snap)
	var warnings []string
	if configPath != "" {
		fileCfg, err := config.Load(config.LoadOptions{ConfigPath: configPath, AuthFile: authFile, HBAFile: hbaFile})
		if err != nil {
			return nil, "", nil, err
		}
		warnings = append(warnings, fileCfg.Warnings...)
		dbModes := map[string]*string{}
		for _, db := range snap.Databases {
			if strings.EqualFold(db.Name, "pgbouncer") {
				continue
			}
			dbModes[db.Name] = db.PoolMode
		}
		cfg = config.ApplyRuntime(fileCfg, snap.Config, dbModes)
	}
	findings := rules.Evaluate(rules.Input{Config: cfg, Version: snap.Version})
	if opt.Mode == probe.ModeProbe {
		probeDSN := rewriteDatabase(dsn, probeDB)
		if err := probe.CheckGuards(probeDSN, opt); err != nil {
			return nil, "", nil, err
		}
		live := probe.LiveAuthFindings(ctx, probeDSN, opt)
		findings = rules.MergeLive(findings, live)
	}
	return findings, snap.Version.String(), warnings, nil
}

func rewriteDatabase(dsn, db string) string {
	if db == "" {
		return dsn
	}
	if strings.Contains(dsn, "://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return dsn
		}
		u.Path = "/" + db
		return u.String()
	}
	if strings.Contains(dsn, "dbname=") {
		fields := strings.Fields(dsn)
		for i, f := range fields {
			if strings.HasPrefix(f, "dbname=") {
				fields[i] = "dbname=" + db
			}
		}
		return strings.Join(fields, " ")
	}
	return dsn + " dbname=" + db
}

func redactDSN(dsn string) string {
	if strings.Contains(dsn, "://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return dsn
		}
		if u.User != nil {
			u.User = url.User(u.User.Username())
		}
		return u.String()
	}
	return dsn
}

func exitFor(findings []rules.Finding, failOn string) int {
	want := map[rules.Status]bool{}
	for _, p := range strings.Split(failOn, ",") {
		p = strings.ToUpper(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		want[rules.Status(p)] = true
	}
	for _, f := range findings {
		if want[f.Status] {
			return 1
		}
	}
	return 0
}

// Main wraps Run with process stdio.
func Main() {
	os.Exit(Run(os.Args[1:], os.Stdout, os.Stderr))
}
