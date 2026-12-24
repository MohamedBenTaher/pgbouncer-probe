package config

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const maxIncludeDepth = 32

// ParseINIFile loads a pgbouncer.ini, following %include directives with cycle protection.
func ParseINIFile(path string) (*File, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	f := NewFile()
	f.Path = abs
	visiting := map[string]bool{}
	if err := parseINIInto(f, abs, visiting, 0); err != nil {
		return nil, err
	}
	return f, nil
}

// ParseINI parses pgbouncer.ini contents. Includes are not followed.
func ParseINI(path, contents string) (*File, error) {
	f := NewFile()
	f.Path = path
	if err := parseINIText(f, path, contents, nil, 0); err != nil {
		return nil, err
	}
	return f, nil
}

func parseINIInto(f *File, path string, visiting map[string]bool, depth int) error {
	if depth > maxIncludeDepth {
		return fmt.Errorf("%s: %%include nesting exceeds %d", path, maxIncludeDepth)
	}
	real := path
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		real = resolved
	}
	if visiting[real] {
		return fmt.Errorf("%s: cyclic %%include detected", path)
	}
	visiting[real] = true
	defer delete(visiting, real)

	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return parseINIText(f, path, string(data), visiting, depth)
}

func parseINIText(f *File, path, contents string, visiting map[string]bool, depth int) error {
	sc := bufio.NewScanner(strings.NewReader(contents))
	// Connection strings can be long.
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	section := ""
	lineNo := 0
	dir := filepath.Dir(path)

	for sc.Scan() {
		lineNo++
		raw := stripCommentKeepQuoted(sc.Text())
		if isCommentOrBlank(raw) {
			continue
		}
		trim := strings.TrimSpace(raw)

		if strings.HasPrefix(strings.ToLower(trim), "%include") {
			rest := strings.TrimSpace(trim[len("%include"):])
			if rest == "" {
				return fmt.Errorf("%s:%d: %%include missing filename", path, lineNo)
			}
			inc := rest
			if !filepath.IsAbs(inc) {
				// Prefer the including file's directory, then the process cwd
				// (PgBouncer documents cwd-relative includes).
				cand := filepath.Join(dir, inc)
				if _, err := os.Stat(cand); err != nil {
					if _, err2 := os.Stat(inc); err2 == nil {
						cand = inc
					}
				}
				inc = cand
			}
			abs, err := filepath.Abs(inc)
			if err != nil {
				return fmt.Errorf("%s:%d: %w", path, lineNo, err)
			}
			f.Includes = append(f.Includes, abs)
			if visiting == nil {
				f.Warnings = append(f.Warnings, fmt.Sprintf("%s:%d: %%include %s not followed (in-memory parse)", path, lineNo, rest))
				continue
			}
			if err := parseINIInto(f, abs, visiting, depth+1); err != nil {
				return err
			}
			continue
		}

		if strings.HasPrefix(trim, "[") && strings.HasSuffix(trim, "]") {
			section = strings.ToLower(strings.TrimSpace(trim[1 : len(trim)-1]))
			continue
		}

		key, val, ok := splitKV(trim)
		if !ok {
			f.Warnings = append(f.Warnings, fmt.Sprintf("%s:%d: ignored unrecognized line", path, lineNo))
			continue
		}
		loc := Location{File: path, Line: lineNo, Key: key}

		switch section {
		case "databases":
			params := ParseKVPairs(val)
			db := Database{
				Name:     key,
				Conn:     val,
				Params:   params,
				Loc:      loc,
				PoolMode: strings.ToLower(params["pool_mode"]),
				AuthUser: params["auth_user"],
			}
			f.Databases = append(f.Databases, db)
		case "users":
			params := ParseKVPairs(val)
			f.Users = append(f.Users, UserOverride{
				Name:     key,
				Params:   params,
				Loc:      loc,
				PoolMode: strings.ToLower(params["pool_mode"]),
			})
		default:
			lk := strings.ToLower(key)
			f.Settings[lk] = Setting{Key: lk, Value: val, Loc: loc}
		}
	}
	return sc.Err()
}

func splitKV(line string) (string, string, bool) {
	eq := strings.IndexByte(line, '=')
	if eq <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(line[:eq])
	val := strings.TrimSpace(line[eq+1:])
	if key == "" {
		return "", "", false
	}
	return key, val, true
}
