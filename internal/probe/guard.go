package probe

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Mode selects inspect (read-only SHOW) versus live auth probes.
type Mode string

const (
	ModeInspect Mode = "inspect"
	ModeProbe   Mode = "probe"
)

// GuardOptions are the anti-production controls for live probes.
type GuardOptions struct {
	Mode              Mode
	UnderstandStaging bool
	AllowRemote       bool
	ExpiredUser       string
	PasswordlessUser  string
}

// ParseMode normalizes --mode.
func ParseMode(s string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "inspect":
		return ModeInspect, nil
	case "probe":
		return ModeProbe, nil
	default:
		return "", fmt.Errorf("invalid --mode %q (want inspect or probe)", s)
	}
}

// CheckGuards enforces staging-only live probes.
func CheckGuards(dsn string, opt GuardOptions) error {
	if opt.Mode != ModeProbe {
		return nil
	}
	if !opt.UnderstandStaging {
		return fmt.Errorf("--mode=probe refuses to run unless --i-understand-staging-only is passed")
	}
	if strings.TrimSpace(opt.ExpiredUser) == "" && strings.TrimSpace(opt.PasswordlessUser) == "" {
		return fmt.Errorf("--mode=probe requires at least one staging fixture username via --expired-user or --passwordless-user")
	}
	host, err := HostFromDSN(dsn)
	if err != nil {
		return err
	}
	return CheckHost(host, opt.AllowRemote)
}

// HostFromDSN extracts the hostname from a postgres URL or keyword DSN.
func HostFromDSN(dsn string) (string, error) {
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		return "", fmt.Errorf("empty DSN")
	}
	if strings.Contains(dsn, "://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return "", fmt.Errorf("parse DSN: %w", err)
		}
		host := u.Hostname()
		if host == "" {
			return "localhost", nil
		}
		return host, nil
	}
	// keyword/value DSN
	fields := strings.Fields(dsn)
	for _, f := range fields {
		k, v, ok := strings.Cut(f, "=")
		if ok && strings.EqualFold(k, "host") {
			return v, nil
		}
	}
	return "localhost", nil
}

// CheckHost applies the default allowlist unless allowRemote is set.
func CheckHost(host string, allowRemote bool) error {
	host = strings.TrimSpace(host)
	host = strings.Trim(host, "[]")
	if host == "" {
		host = "localhost"
	}
	lower := strings.ToLower(host)
	if !allowRemote {
		for _, needle := range []string{"prod", "prd", "live", "primary"} {
			if strings.Contains(lower, needle) {
				return fmt.Errorf("refusing --mode=probe against host %q because the name contains %q; pass --allow-remote only for an explicitly approved non-production target", host, needle)
			}
		}
	}
	if allowRemote {
		return nil
	}
	if isAllowedHost(lower) {
		return nil
	}
	// Resolve hostnames and require every address to be private/loopback.
	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("refusing --mode=probe against host %q: not in the default allowlist and could not be resolved (%v); pass --allow-remote to override", host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("refusing --mode=probe against host %q: resolved to no addresses", host)
	}
	for _, ip := range ips {
		if !isPrivateOrLoopback(ip) {
			return fmt.Errorf("refusing --mode=probe against host %q address %s: default allowlist is localhost, loopback, RFC1918, and Docker private addresses; pass --allow-remote to override", host, ip)
		}
	}
	return nil
}

func isAllowedHost(host string) bool {
	switch host {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return isPrivateOrLoopback(ip)
}

func isPrivateOrLoopback(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		return true
	}
	// Docker / unique-local IPv6 (fc00::/7) is covered by IsPrivate in modern Go.
	return false
}
