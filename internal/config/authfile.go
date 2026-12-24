package config

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"unicode"
)

// ParseAuthFile loads a PgBouncer userlist / auth_file.
func ParseAuthFile(path string) ([]AuthUser, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseAuthFileContents(path, string(data))
}

// ParseAuthFileContents parses quoted and unquoted PgBouncer userlist lines.
func ParseAuthFileContents(path, contents string) ([]AuthUser, error) {
	var users []AuthUser
	sc := bufio.NewScanner(strings.NewReader(contents))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		raw := strings.TrimRight(sc.Text(), "\r")
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, ";") || strings.HasPrefix(trim, "#") {
			continue
		}
		fields, err := splitAuthFields(trim)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, lineNo, err)
		}
		if len(fields) < 1 {
			continue
		}
		u := AuthUser{
			Name: fields[0],
			Loc:  Location{File: path, Line: lineNo, Key: fields[0]},
		}
		if len(fields) >= 2 {
			u.Password = fields[1]
		}
		users = append(users, u)
	}
	return users, sc.Err()
}

func splitAuthFields(line string) ([]string, error) {
	if strings.Contains(line, `"`) {
		return splitQuotedAuth(line)
	}
	return splitUnquotedAuth(line), nil
}

func splitUnquotedAuth(line string) []string {
	var fields []string
	var b strings.Builder
	inField := false
	for _, r := range line {
		if unicode.IsSpace(r) {
			if inField {
				fields = append(fields, b.String())
				b.Reset()
				inField = false
			}
			continue
		}
		inField = true
		b.WriteRune(r)
	}
	if inField {
		fields = append(fields, b.String())
	}
	return fields
}

func splitQuotedAuth(line string) ([]string, error) {
	var fields []string
	i := 0
	for i < len(line) {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= len(line) {
			break
		}
		if line[i] != '"' {
			// Mixed unquoted token after quoted ones.
			j := i
			for j < len(line) && line[j] != ' ' && line[j] != '\t' {
				j++
			}
			fields = append(fields, line[i:j])
			i = j
			continue
		}
		i++ // opening quote
		var b strings.Builder
		closed := false
		for i < len(line) {
			if line[i] == '"' {
				if i+1 < len(line) && line[i+1] == '"' {
					b.WriteByte('"')
					i += 2
					continue
				}
				i++
				closed = true
				break
			}
			b.WriteByte(line[i])
			i++
		}
		if !closed {
			return nil, fmt.Errorf("unterminated quoted field")
		}
		fields = append(fields, b.String())
	}
	return fields, nil
}
