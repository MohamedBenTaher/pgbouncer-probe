package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// LoadOptions controls which companion files are read.
type LoadOptions struct {
	ConfigPath string
	AuthFile   string
	HBAFile    string
}

// Load reads pgbouncer.ini and, when available, auth_file and auth_hba_file.
func Load(opts LoadOptions) (*File, error) {
	if opts.ConfigPath == "" {
		return nil, fmt.Errorf("config path is required")
	}
	f, err := ParseINIFile(opts.ConfigPath)
	if err != nil {
		return nil, err
	}

	authPath := opts.AuthFile
	if authPath == "" {
		authPath = f.Value("auth_file")
	}
	if authPath != "" {
		resolved := resolveBeside(f.Path, authPath)
		users, err := ParseAuthFile(resolved)
		if err != nil {
			if opts.AuthFile != "" || !os.IsNotExist(err) {
				return nil, fmt.Errorf("auth_file: %w", err)
			}
			f.Warnings = append(f.Warnings, fmt.Sprintf("auth_file %s not readable: %v", resolved, err))
		} else {
			f.AuthUsers = users
			f.AuthFile = resolved
		}
	}

	hbaPath := opts.HBAFile
	if hbaPath == "" {
		hbaPath = f.Value("auth_hba_file")
	}
	if hbaPath != "" {
		resolved := resolveBeside(f.Path, hbaPath)
		rules, err := ParseHBAFile(resolved)
		if err != nil {
			if opts.HBAFile != "" || !os.IsNotExist(err) {
				return nil, fmt.Errorf("auth_hba_file: %w", err)
			}
			f.Warnings = append(f.Warnings, fmt.Sprintf("auth_hba_file %s not readable: %v", resolved, err))
		} else {
			f.HBARules = rules
			f.HBAFile = resolved
		}
	}
	return f, nil
}

func resolveBeside(configPath, p string) string {
	if p == "" {
		return p
	}
	if filepath.IsAbs(p) {
		return p
	}
	if _, err := os.Stat(p); err == nil {
		abs, err := filepath.Abs(p)
		if err == nil {
			return abs
		}
		return p
	}
	beside := filepath.Join(filepath.Dir(configPath), p)
	if abs, err := filepath.Abs(beside); err == nil {
		return abs
	}
	return beside
}

// ApplyRuntime overlays SHOW CONFIG / SHOW DATABASES values onto a snapshot.
// File/line references from a previously loaded --config are preserved when keys match.
func ApplyRuntime(base *File, settings map[string]string, dbPoolModes map[string]*string) *File {
	if base == nil {
		base = NewFile()
		base.Path = "(runtime)"
	}
	for k, v := range settings {
		lk := strings.ToLower(k)
		prev, ok := base.Settings[lk]
		loc := Location{File: "(runtime SHOW CONFIG)", Key: lk}
		if ok {
			loc = prev.Loc
		}
		base.Settings[lk] = Setting{Key: lk, Value: v, Loc: loc}
	}
	if len(dbPoolModes) > 0 {
		seen := map[string]bool{}
		for i := range base.Databases {
			name := base.Databases[i].Name
			if pm, ok := dbPoolModes[name]; ok {
				seen[name] = true
				if pm != nil {
					base.Databases[i].PoolMode = strings.ToLower(*pm)
				}
			}
		}
		for name, pm := range dbPoolModes {
			if seen[name] {
				continue
			}
			db := Database{
				Name: name,
				Loc:  Location{File: "(runtime SHOW DATABASES)", Key: name},
			}
			if pm != nil {
				db.PoolMode = strings.ToLower(*pm)
			}
			base.Databases = append(base.Databases, db)
		}
	}
	return base
}
