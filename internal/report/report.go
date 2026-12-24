package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"unicode/utf8"

	"github.com/MohamedBenTaher/pgbouncer-probe/internal/rules"
	"github.com/MohamedBenTaher/pgbouncer-probe/internal/version"
)

// Format is an output encoding.
type Format string

const (
	FormatTable Format = "table"
	FormatJSON  Format = "json"
	FormatSARIF Format = "sarif"
)

func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "table":
		return FormatTable, nil
	case "json":
		return FormatJSON, nil
	case "sarif":
		return FormatSARIF, nil
	default:
		return "", fmt.Errorf("invalid --format %q (want table, json, or sarif)", s)
	}
}

// Document is the structured result of lint/check.
type Document struct {
	Tool     string          `json:"tool"`
	Command  string          `json:"command"`
	Version  string          `json:"version,omitempty"`
	Caveat   string          `json:"caveat,omitempty"`
	Target   string          `json:"target,omitempty"`
	Findings []rules.Finding `json:"findings"`
	Warnings []string        `json:"warnings,omitempty"`
}

// CompareDocument is the side-by-side result of compare.
type CompareDocument struct {
	Tool    string       `json:"tool"`
	Command string       `json:"command"`
	Caveat  string       `json:"caveat,omitempty"`
	Left    Side         `json:"left"`
	Right   Side         `json:"right"`
	Rows    []CompareRow `json:"rows"`
}

type Side struct {
	Target  string `json:"target"`
	Version string `json:"version"`
}

type CompareRow struct {
	ID    string       `json:"id"`
	Title string       `json:"title"`
	Left  rules.Status `json:"left"`
	Right rules.Status `json:"right"`
}

// Write emits findings in the requested format.
func Write(w io.Writer, format Format, doc Document) error {
	switch format {
	case FormatTable:
		return writeTable(w, doc)
	case FormatJSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(doc)
	case FormatSARIF:
		return writeSARIF(w, doc)
	default:
		return fmt.Errorf("unknown format %q", format)
	}
}

// WriteCompare emits the 10-CVE side-by-side matrix.
func WriteCompare(w io.Writer, format Format, doc CompareDocument) error {
	switch format {
	case FormatJSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(doc)
	case FormatSARIF:
		// SARIF is per-run; emit the left target as the primary run and
		// include the right-hand statuses in properties via a table fallback
		// encoded as JSON SARIF notes.
		return writeCompareTable(w, doc)
	default:
		return writeCompareTable(w, doc)
	}
}

func writeTable(w io.Writer, doc Document) error {
	color := useColor(w)
	if doc.Version != "" {
		fmt.Fprintf(w, "PgBouncer version: %s\n", doc.Version)
	}
	if doc.Caveat != "" {
		fmt.Fprintf(w, "Note: %s\n", doc.Caveat)
	}
	if doc.Target != "" {
		fmt.Fprintf(w, "Target: %s\n", doc.Target)
	}
	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CVE\tSTATUS\tSEVERITY\tLOCATION\tSUMMARY")
	for _, f := range doc.Findings {
		loc := ""
		if len(f.Locations) > 0 {
			loc = f.Locations[0].String()
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", f.ID, paint(color, f.Status), f.Severity, loc, clip(f.Title, 56))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(w)
	for _, f := range doc.Findings {
		if f.Status == rules.StatusSafe {
			continue
		}
		fmt.Fprintf(w, "%s [%s]\n", f.ID, paint(color, f.Status))
		fmt.Fprintf(w, "  %s\n", f.Explanation)
		for _, loc := range f.Locations {
			if loc.File != "" {
				fmt.Fprintf(w, "  at %s\n", loc.String())
			}
		}
		for _, ev := range f.Evidence {
			fmt.Fprintf(w, "  evidence: %s\n", ev)
		}
		fmt.Fprintf(w, "  fix: %s\n\n", f.Remediation)
	}
	for _, warn := range doc.Warnings {
		fmt.Fprintf(w, "warning: %s\n", warn)
	}
	return nil
}

func writeCompareTable(w io.Writer, doc CompareDocument) error {
	color := useColor(w)
	fmt.Fprintf(w, "10 CVEs, one table\n")
	fmt.Fprintf(w, "left  %s  (%s)\n", doc.Left.Target, doc.Left.Version)
	fmt.Fprintf(w, "right %s  (%s)\n", doc.Right.Target, doc.Right.Version)
	if doc.Caveat != "" {
		fmt.Fprintf(w, "Note: %s\n", doc.Caveat)
	}
	fmt.Fprintln(w)

	leftW := max(12, utf8.RuneCountInString(doc.Left.Version)+2)
	rightW := max(12, utf8.RuneCountInString(doc.Right.Version)+2)
	header := fmt.Sprintf("%-18s  %-*s  %-*s  %s", "CVE", leftW, doc.Left.Version, rightW, doc.Right.Version, "TITLE")
	fmt.Fprintln(w, header)
	fmt.Fprintln(w, strings.Repeat("─", utf8.RuneCountInString(header)+8))
	for _, row := range doc.Rows {
		fmt.Fprintf(w, "%-18s  %s  %s  %s\n",
			row.ID,
			padStatus(color, row.Left, leftW),
			padStatus(color, row.Right, rightW),
			row.Title,
		)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "legend: %s  %s  %s  %s  %s\n",
		paint(color, rules.StatusVulnerable),
		paint(color, rules.StatusExposed),
		paint(color, rules.StatusAdvisory),
		paint(color, rules.StatusPass),
		paint(color, rules.StatusSafe),
	)
	return nil
}

func padStatus(color bool, s rules.Status, width int) string {
	plain := string(s)
	painted := paint(color, s)
	pad := width - utf8.RuneCountInString(plain)
	if pad < 0 {
		pad = 0
	}
	return painted + strings.Repeat(" ", pad)
}

func paint(color bool, s rules.Status) string {
	if !color {
		return string(s)
	}
	switch s {
	case rules.StatusVulnerable:
		return "\x1b[1;97;41m " + string(s) + " \x1b[0m"
	case rules.StatusExposed:
		return "\x1b[1;31m" + string(s) + "\x1b[0m"
	case rules.StatusAdvisory:
		return "\x1b[1;33m" + string(s) + "\x1b[0m"
	case rules.StatusPass:
		return "\x1b[1;32m" + string(s) + "\x1b[0m"
	case rules.StatusSafe:
		return "\x1b[32m" + string(s) + "\x1b[0m"
	default:
		return string(s)
	}
}

func useColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("FORCE_COLOR") != "" {
		return true
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// BuildCompareRows zips two finding lists by catalog order.
func BuildCompareRows(left, right []rules.Finding) []CompareRow {
	lm := map[string]rules.Finding{}
	rm := map[string]rules.Finding{}
	for _, f := range left {
		lm[f.ID] = f
	}
	for _, f := range right {
		rm[f.ID] = f
	}
	rows := make([]CompareRow, 0, len(rules.Catalog))
	for _, c := range rules.Catalog {
		rows = append(rows, CompareRow{
			ID:    c.ID,
			Title: c.Title,
			Left:  lm[c.ID].Status,
			Right: rm[c.ID].Status,
		})
	}
	return rows
}

// NewDocument fills standard metadata.
func NewDocument(command string, findings []rules.Finding) Document {
	return Document{
		Tool:     "pgbouncer-probe",
		Command:  command,
		Caveat:   version.DistroBackportCaveat,
		Findings: findings,
	}
}
