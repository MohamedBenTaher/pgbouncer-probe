package config

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// ParseHBAFile loads a PostgreSQL-style HBA file used by PgBouncer.
func ParseHBAFile(path string) ([]HBARule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseHBAContents(path, string(data))
}

// ParseHBAContents parses local/host/hostssl/hostnossl records.
func ParseHBAContents(path, contents string) ([]HBARule, error) {
	var rules []HBARule
	sc := bufio.NewScanner(strings.NewReader(contents))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	var pending string
	pendingLine := 0
	for sc.Scan() {
		lineNo++
		raw := strings.TrimRight(sc.Text(), "\r")
		trim := strings.TrimSpace(raw)
		if pending == "" && (trim == "" || strings.HasPrefix(trim, "#")) {
			continue
		}
		if strings.HasSuffix(trim, "\\") {
			part := strings.TrimSpace(strings.TrimSuffix(trim, "\\"))
			if pending == "" {
				pendingLine = lineNo
			}
			pending += part + " "
			continue
		}
		if pending != "" {
			trim = strings.TrimSpace(pending + trim)
			lineNoUsed := pendingLine
			pending = ""
			rule, err := parseHBALine(path, lineNoUsed, trim)
			if err != nil {
				return nil, err
			}
			rules = append(rules, rule)
			continue
		}
		rule, err := parseHBALine(path, lineNo, trim)
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	if pending != "" {
		return nil, fmt.Errorf("%s:%d: unterminated HBA continuation", path, pendingLine)
	}
	return rules, sc.Err()
}

func parseHBALine(path string, lineNo int, trim string) (HBARule, error) {
	fields := splitHBAFields(trim)
	if len(fields) < 3 {
		return HBARule{}, fmt.Errorf("%s:%d: incomplete HBA record", path, lineNo)
	}
	rule := HBARule{
		Type: strings.ToLower(fields[0]),
		Raw:  trim,
		Loc:  Location{File: path, Line: lineNo, Key: fields[0]},
	}
	switch rule.Type {
	case "local":
		if len(fields) < 4 {
			return HBARule{}, fmt.Errorf("%s:%d: local HBA record needs type, database, user, method", path, lineNo)
		}
		rule.Database = splitCSV(fields[1])
		rule.User = splitCSV(fields[2])
		rule.Method = strings.ToLower(fields[3])
		if len(fields) > 4 {
			rule.Options = fields[4:]
		}
	case "host", "hostssl", "hostnossl":
		// type database user address method [options]
		// address may be CIDR in one field, or IP + mask in two fields.
		if len(fields) < 5 {
			return HBARule{}, fmt.Errorf("%s:%d: host HBA record is incomplete", path, lineNo)
		}
		rule.Database = splitCSV(fields[1])
		rule.User = splitCSV(fields[2])
		idx := 3
		rule.Address = fields[idx]
		idx++
		if idx < len(fields) && looksLikeMask(fields[idx]) && !looksLikeMethod(fields[idx]) {
			rule.Address = rule.Address + " " + fields[idx]
			idx++
		}
		if idx >= len(fields) {
			return HBARule{}, fmt.Errorf("%s:%d: host HBA record missing auth method", path, lineNo)
		}
		rule.Method = strings.ToLower(fields[idx])
		if idx+1 < len(fields) {
			rule.Options = fields[idx+1:]
		}
	default:
		return HBARule{}, fmt.Errorf("%s:%d: unsupported HBA record type %q", path, lineNo, fields[0])
	}
	return rule, nil
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func splitHBAFields(line string) []string {
	var fields []string
	var b strings.Builder
	inQuote := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if !inQuote && (c == ' ' || c == '\t') {
			if b.Len() > 0 {
				fields = append(fields, b.String())
				b.Reset()
			}
			continue
		}
		b.WriteByte(c)
	}
	if b.Len() > 0 {
		fields = append(fields, b.String())
	}
	return fields
}

func looksLikeMask(s string) bool {
	if strings.Contains(s, ".") || strings.Contains(s, ":") {
		return true
	}
	return false
}

func looksLikeMethod(s string) bool {
	switch strings.ToLower(s) {
	case "trust", "reject", "plain", "password", "md5", "scram-sha-256", "cert", "peer", "ldap", "pam", "gss", "sspi", "ident", "radius":
		return true
	default:
		return false
	}
}
