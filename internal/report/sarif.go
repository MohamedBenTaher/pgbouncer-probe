package report

import (
	"encoding/json"
	"io"

	"github.com/MohamedBenTaher/pgbouncer-probe/internal/rules"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	ShortDescription sarifMessage      `json:"shortDescription"`
	Help             sarifMessage      `json:"help"`
	Properties       map[string]string `json:"properties,omitempty"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func writeSARIF(w io.Writer, doc Document) error {
	driver := sarifDriver{
		Name:           "pgbouncer-probe",
		InformationURI: "https://www.pgbouncer.org/changelog.html",
		Version:        "0.1.0",
	}
	for _, c := range rules.Catalog {
		driver.Rules = append(driver.Rules, sarifRule{
			ID:               c.ID,
			Name:             c.Title,
			ShortDescription: sarifMessage{Text: c.Title},
			Help:             sarifMessage{Text: c.Remediation},
			Properties:       map[string]string{"severity": string(c.Severity), "affected": c.Affected},
		})
	}
	run := sarifRun{Tool: sarifTool{Driver: driver}}
	for _, f := range doc.Findings {
		res := sarifResult{
			RuleID:  f.ID,
			Level:   sarifLevel(f),
			Message: sarifMessage{Text: string(f.Status) + ": " + f.Explanation},
		}
		for _, loc := range f.Locations {
			if loc.File == "" {
				continue
			}
			sl := sarifLocation{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: loc.File}}}
			if loc.Line > 0 {
				sl.PhysicalLocation.Region = &sarifRegion{StartLine: loc.Line}
			}
			res.Locations = append(res.Locations, sl)
		}
		run.Results = append(run.Results, res)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	})
}

func sarifLevel(f rules.Finding) string {
	switch f.Status {
	case rules.StatusVulnerable, rules.StatusExposed:
		if f.Severity == rules.SeverityCritical || f.Severity == rules.SeverityHigh {
			return "error"
		}
		return "warning"
	case rules.StatusAdvisory:
		return "warning"
	case rules.StatusPass, rules.StatusSafe:
		return "note"
	default:
		return "none"
	}
}
