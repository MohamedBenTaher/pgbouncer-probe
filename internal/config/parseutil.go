package config

import (
	"fmt"
	"strconv"
	"strings"
)

func parseInt(s string) (int, error) {
	s = strings.TrimSpace(s)
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("invalid integer %q", s)
	}
	return n, nil
}

func parseUint(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid unsigned integer %q", s)
	}
	return n, nil
}

func stripCommentKeepQuoted(line string) string {
	// PgBouncer treats ';' and '#' as comments only at the start of a line.
	return strings.TrimRight(line, "\r")
}

func isCommentOrBlank(line string) bool {
	t := strings.TrimSpace(line)
	return t == "" || strings.HasPrefix(t, ";") || strings.HasPrefix(t, "#")
}

// ParseKVPairs parses PgBouncer connection-string / user-override pairs.
// Values may be quoted with single quotes.
func ParseKVPairs(s string) map[string]string {
	out := make(map[string]string)
	s = strings.TrimSpace(s)
	for s != "" {
		s = strings.TrimLeft(s, " \t")
		if s == "" {
			break
		}
		eq := strings.IndexByte(s, '=')
		if eq <= 0 {
			break
		}
		key := strings.ToLower(strings.TrimSpace(s[:eq]))
		s = s[eq+1:]
		var val string
		if strings.HasPrefix(s, "'") {
			s = s[1:]
			var b strings.Builder
			for i := 0; i < len(s); i++ {
				if s[i] == '\'' {
					if i+1 < len(s) && s[i+1] == '\'' {
						b.WriteByte('\'')
						i++
						continue
					}
					s = s[i+1:]
					val = b.String()
					goto stored
				}
				b.WriteByte(s[i])
			}
			val = b.String()
			s = ""
		} else {
			i := 0
			for i < len(s) && s[i] != ' ' && s[i] != '\t' {
				i++
			}
			val = s[:i]
			s = s[i:]
		}
	stored:
		if key != "" {
			out[key] = val
		}
	}
	return out
}
