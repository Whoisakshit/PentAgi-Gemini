package evidence

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// DiscoveredAsset represents a structured host/port/service parsed from recon output.
type DiscoveredAsset struct {
	Host     string `json:"host"`
	Port     int    `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Service  string `json:"service,omitempty"`
	State    string `json:"state,omitempty"`
}

// ContextNote stores persistent pivot, credential-reference, or endpoint context across tasks.
type ContextNote struct {
	Category string `json:"category"`
	Key      string `json:"key"`
	Value    string `json:"value"`
}

// FlowAssessment holds persistent findings and discovered assets for a single flow.
type FlowAssessment struct {
	FlowID    int64             `json:"flow_id"`
	Assets    []DiscoveredAsset `json:"assets"`
	Endpoints []string          `json:"endpoints,omitempty"`
	Notes     []ContextNote     `json:"notes,omitempty"`
	Findings  []Finding         `json:"findings"`
}

// ValidationSummary summarizes QA checks across a slice of findings.
type ValidationSummary struct {
	Total         int      `json:"total"`
	Confirmed     int      `json:"confirmed"`
	NeedsReview   int      `json:"needs_review"`
	FalsePositive int      `json:"false_positive"`
	Unverified    int      `json:"unverified"`
	Errors        []string `json:"errors,omitempty"`
}

// ValidateFindings runs the QA gate across all findings.
func ValidateFindings(findings []Finding) ValidationSummary {
	summary := ValidationSummary{Total: len(findings)}
	for i := range findings {
		if err := findings[i].Validate(); err != nil {
			summary.Errors = append(summary.Errors, fmt.Sprintf("finding[%d] (%s): %v", i, findings[i].ID, err))
			continue
		}
		switch findings[i].Status {
		case StatusConfirmed:
			summary.Confirmed++
		case StatusNeedsReview:
			summary.NeedsReview++
		case StatusFalsePositive:
			summary.FalsePositive++
		case StatusUnverified:
			summary.Unverified++
		}
	}
	return summary
}

// Store persists FlowAssessment records as JSON files under baseDir.
type Store struct {
	mu      sync.Mutex
	baseDir string
}

func NewStore(baseDir string) *Store {
	return &Store{baseDir: baseDir}
}

func (s *Store) pathForFlow(flowID int64) string {
	return filepath.Join(s.baseDir, fmt.Sprintf("flow-%d.json", flowID))
}

func (s *Store) Load(flowID int64) (*FlowAssessment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	p := s.pathForFlow(flowID)
	data, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		return &FlowAssessment{FlowID: flowID}, nil
	}
	if err != nil {
		return nil, err
	}

	var fa FlowAssessment
	if err := json.Unmarshal(data, &fa); err != nil {
		return nil, err
	}
	return &fa, nil
}

func (s *Store) Save(fa *FlowAssessment) error {
	if fa == nil {
		return fmt.Errorf("assessment is nil")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := os.MkdirAll(s.baseDir, 0o750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(fa, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.pathForFlow(fa.FlowID), data, 0o600)
}

var nmapPortToken = regexp.MustCompile(`^(\d+)/([^/]+)/([^/]+)/[^/]*/([^/]*)/`)

// ParseNmapGrepable extracts open ports and services from `nmap -oG -` lines.
func ParseNmapGrepable(output string) []DiscoveredAsset {
	var assets []DiscoveredAsset
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "Host:") || !strings.Contains(line, "Ports:") {
			continue
		}
		hostPart := strings.TrimSpace(strings.TrimPrefix(strings.SplitN(line, "Ports:", 2)[0], "Host:"))
		host := strings.Fields(hostPart)[0]
		portsSection := strings.SplitN(line, "Ports:", 2)[1]
		if idx := strings.Index(portsSection, "Ignored State:"); idx >= 0 {
			portsSection = portsSection[:idx]
		}
		for _, entry := range strings.Split(portsSection, ",") {
			m := nmapPortToken.FindStringSubmatch(strings.TrimSpace(entry))
			if len(m) != 5 {
				continue
			}
			portNum, err := strconv.Atoi(m[1])
			if err != nil {
				continue
			}
			assets = append(assets, DiscoveredAsset{
				Host:     host,
				Port:     portNum,
				State:    m[2],
				Protocol: m[3],
				Service:  m[4],
			})
		}
	}
	return assets
}
