package evidence

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"pentagi/pkg/redact"
)

var (
	flowLocksMu sync.Mutex
	flowLocks   = map[string]*sync.Mutex{}

	defaultDBMu sync.RWMutex
	defaultDB   *sql.DB
)

// SetDatabase wires an optional PostgreSQL *sql.DB handle so Store.Load,
// Store.Save, and Store.Update persist assessments transactionally into the
// flow_assessments table (R13) while mirroring to JSON files.
func SetDatabase(db *sql.DB) {
	defaultDBMu.Lock()
	defer defaultDBMu.Unlock()
	defaultDB = db
}

func getDatabase() *sql.DB {
	defaultDBMu.RLock()
	defer defaultDBMu.RUnlock()
	return defaultDB
}

func lockForPath(p string) *sync.Mutex {
	flowLocksMu.Lock()
	defer flowLocksMu.Unlock()
	m, ok := flowLocks[p]
	if !ok {
		m = &sync.Mutex{}
		flowLocks[p] = m
	}
	return m
}

func withFileLock(p string, fn func() error) error {
	mu := lockForPath(p)
	mu.Lock()
	defer mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	lockFile, err := os.OpenFile(p+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fn()
	}
	defer lockFile.Close()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		return fn()
	}
	defer func() { _ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN) }()
	return fn()
}

// DiscoveredAsset represents a structured host/port/service parsed from recon output.
type DiscoveredAsset struct {
	Host     string `json:"host"`
	Port     int    `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Service  string `json:"service,omitempty"`
	State    string `json:"state,omitempty"`
}

// Observation records informational discovery items (banners, headers, historical
// URLs, technology fingerprints) separately from security findings.
type Observation struct {
	Kind      string    `json:"kind"`
	Target    string    `json:"target"`
	Summary   string    `json:"summary"`
	Source    string    `json:"source"`
	Timestamp time.Time `json:"timestamp"`
}

// ScanRun records execution status, exit code, timing, and stderr summary for a
// single tool or pipeline stage so failed/skipped/timed-out checks are never hidden.
type ScanRun struct {
	Tool          string    `json:"tool"`
	Stage         string    `json:"stage,omitempty"`
	Command       string    `json:"command"`
	Status        string    `json:"status"` // "completed", "failed", "timed_out", "skipped"
	ExitCode      int       `json:"exit_code"`
	DurationMs    int64     `json:"duration_ms,omitempty"`
	StderrSnippet string    `json:"stderr_snippet,omitempty"`
	ArtifactDir   string    `json:"artifact_dir,omitempty"`
	ToolVersion   string    `json:"tool_version,omitempty"`
	Timestamp     time.Time `json:"timestamp"`
}

// CoverageTracker tracks assessment coverage independently from the LLM so the
// backend can identify untested endpoints, identities, or vulnerability classes.
type CoverageTracker struct {
	TargetOrigin        string    `json:"target_origin,omitempty"`
	DiscoveredEndpoints []string  `json:"discovered_endpoints,omitempty"`
	TestedEndpoints     []string  `json:"tested_endpoints,omitempty"`
	Identities          []string  `json:"identities,omitempty"`
	TestedVulnClasses   []string  `json:"tested_vuln_classes,omitempty"`
	SkippedChecks       []string  `json:"skipped_checks,omitempty"`
	FailedChecks        []string  `json:"failed_checks,omitempty"`
	UpdatedAt           time.Time `json:"updated_at,omitempty"`
}

// Checkpoint captures durable assessment state for resuming interrupted jobs.
type Checkpoint struct {
	Phase     string    `json:"phase"`
	Summary   string    `json:"summary"`
	NextSteps []string  `json:"next_steps,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// AssessmentProvenance records scope and version metadata for reproducibility.
type AssessmentProvenance struct {
	AllowedScope string            `json:"allowed_scope,omitempty"`
	BlockedScope string            `json:"blocked_scope,omitempty"`
	ToolVersions map[string]string `json:"tool_versions,omitempty"`
	CreatedAt    time.Time         `json:"created_at,omitempty"`
}

// ContextNote stores persistent pivot, endpoint, or non-secret context across tasks.
type ContextNote struct {
	Category string `json:"category"`
	Key      string `json:"key"`
	Value    string `json:"value"`
}

// FlowAssessment holds persistent, flow-isolated assets, observations, scan run
// telemetry, coverage tracking, checkpoints, and validated findings.
type FlowAssessment struct {
	FlowID       int64                `json:"flow_id"`
	Assets       []DiscoveredAsset    `json:"assets"`
	Endpoints    []string             `json:"endpoints,omitempty"`
	Observations []Observation        `json:"observations,omitempty"`
	Notes        []ContextNote        `json:"notes,omitempty"`
	Findings     []Finding            `json:"findings"`
	ScanRuns     []ScanRun            `json:"scan_runs,omitempty"`
	Coverage     CoverageTracker      `json:"coverage,omitempty"`
	Checkpoints  []Checkpoint         `json:"checkpoints,omitempty"`
	Provenance   AssessmentProvenance `json:"provenance,omitempty"`
}

// ValidationSummary summarizes QA checks across a slice of findings.
type ValidationSummary struct {
	Total          int      `json:"total"`
	Confirmed      int      `json:"confirmed"`
	ImpactVerified int      `json:"impact_verified"`
	Reproduced     int      `json:"reproduced"`
	HumanReviewed  int      `json:"human_reviewed"`
	Detected       int      `json:"detected"`
	NeedsReview    int      `json:"needs_review"`
	FalsePositive  int      `json:"false_positive"`
	Unverified     int      `json:"unverified"`
	Errors         []string `json:"errors,omitempty"`
}

// RecommendedVulnClasses lists core web/API assessment categories for coverage checks.
var RecommendedVulnClasses = []string{
	"recon", "tls", "headers", "xss", "sqli", "ssrf", "ssti", "csrf",
	"idor", "auth", "jwt", "oauth", "api", "graphql", "cors", "race",
	"redirect", "traversal", "xxe", "secret", "logic",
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
		case StatusImpactVerified:
			summary.ImpactVerified++
		case StatusReproduced:
			summary.Reproduced++
		case StatusHumanReviewed:
			summary.HumanReviewed++
		case StatusDetected:
			summary.Detected++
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

// MissingVulnClasses returns core categories not yet marked tested in Coverage.
func (c *CoverageTracker) MissingVulnClasses() []string {
	if c == nil {
		return append([]string(nil), RecommendedVulnClasses...)
	}
	tested := make(map[string]struct{}, len(c.TestedVulnClasses))
	for _, cls := range c.TestedVulnClasses {
		tested[strings.ToLower(strings.TrimSpace(cls))] = struct{}{}
	}
	var missing []string
	for _, req := range RecommendedVulnClasses {
		if _, ok := tested[req]; !ok {
			missing = append(missing, req)
		}
	}
	return missing
}

// Store persists FlowAssessment records as JSON files under baseDir with both
// in-process per-path mutexes and cross-process flock advisory locks (R13).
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

func (s *Store) Update(flowID int64, fn func(fa *FlowAssessment) (bool, error)) error {
	p := s.pathForFlow(flowID)
	db := getDatabase()
	if db == nil {
		return withFileLock(p, func() error {
			fa, err := loadUnlocked(p, flowID)
			if err != nil {
				return err
			}
			changed, err := fn(fa)
			if err != nil || !changed {
				return err
			}
			return saveUnlocked(p, fa)
		})
	}

	return withFileLock(p, func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin flow_assessments tx: %w", err)
		}
		defer func() { _ = tx.Rollback() }()

		var raw []byte
		var fa *FlowAssessment
		err = tx.QueryRowContext(ctx, `SELECT payload FROM flow_assessments WHERE flow_id = $1 FOR UPDATE`, flowID).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			fa, err = loadUnlocked(p, flowID)
			if err != nil {
				return err
			}
		} else if err != nil {
			return fmt.Errorf("select flow_assessments for update: %w", err)
		} else {
			var parsed FlowAssessment
			if err := json.Unmarshal(raw, &parsed); err != nil {
				return fmt.Errorf("unmarshal flow_assessments payload: %w", err)
			}
			parsed.FlowID = flowID
			fa = &parsed
		}

		changed, err := fn(fa)
		if err != nil || !changed {
			return err
		}

		data, err := json.Marshal(fa)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO flow_assessments (flow_id, user_id, payload, updated_at)
			SELECT $1, f.user_id, $2::jsonb, NOW()
			FROM flows f
			WHERE f.id = $1
			ON CONFLICT (flow_id) DO UPDATE
			SET payload = EXCLUDED.payload, updated_at = NOW()
		`, flowID, string(data)); err != nil {
			return fmt.Errorf("upsert flow_assessments: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit flow_assessments tx: %w", err)
		}
		// Keep a JSON backup copy on disk for compatibility/inspection.
		_ = saveUnlocked(p, fa)
		return nil
	})
}

func ensureProvenance(fa *FlowAssessment) {
	if fa == nil {
		return
	}
	if fa.Provenance.CreatedAt.IsZero() {
		fa.Provenance.CreatedAt = time.Now().UTC()
	}
	if fa.Provenance.AllowedScope == "" {
		fa.Provenance.AllowedScope = redact.Text(strings.TrimSpace(os.Getenv("SCOPE_ALLOWED_TARGETS")))
	}
	if fa.Provenance.BlockedScope == "" {
		fa.Provenance.BlockedScope = redact.Text(strings.TrimSpace(os.Getenv("SCOPE_BLOCKED_TARGETS")))
	}
}

func loadUnlocked(p string, flowID int64) (*FlowAssessment, error) {
	data, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		fa := &FlowAssessment{FlowID: flowID}
		ensureProvenance(fa)
		return fa, nil
	}
	if err != nil {
		return nil, err
	}
	var fa FlowAssessment
	if err := json.Unmarshal(data, &fa); err != nil {
		return nil, err
	}
	ensureProvenance(&fa)
	return &fa, nil
}

func saveUnlocked(p string, fa *FlowAssessment) error {
	data, err := json.MarshalIndent(fa, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func (s *Store) Load(flowID int64) (*FlowAssessment, error) {
	p := s.pathForFlow(flowID)
	if db := getDatabase(); db != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()

		var raw []byte
		err := db.QueryRowContext(ctx, `SELECT payload FROM flow_assessments WHERE flow_id = $1`, flowID).Scan(&raw)
		if err == nil {
			var fa FlowAssessment
			if uErr := json.Unmarshal(raw, &fa); uErr != nil {
				return nil, uErr
			}
			fa.FlowID = flowID
			return &fa, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("load flow_assessments: %w", err)
		}
	}

	var fa *FlowAssessment
	err := withFileLock(p, func() error {
		var loadErr error
		fa, loadErr = loadUnlocked(p, flowID)
		return loadErr
	})
	return fa, err
}

func (s *Store) Save(fa *FlowAssessment) error {
	if fa == nil {
		return fmt.Errorf("assessment is nil")
	}
	p := s.pathForFlow(fa.FlowID)
	if db := getDatabase(); db != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()

		data, err := json.Marshal(fa)
		if err != nil {
			return err
		}
		if _, err := db.ExecContext(ctx, `
			INSERT INTO flow_assessments (flow_id, user_id, payload, updated_at)
			SELECT $1, f.user_id, $2::jsonb, NOW()
			FROM flows f
			WHERE f.id = $1
			ON CONFLICT (flow_id) DO UPDATE
			SET payload = EXCLUDED.payload, updated_at = NOW()
		`, fa.FlowID, string(data)); err != nil {
			return fmt.Errorf("save flow_assessments: %w", err)
		}
	}
	return withFileLock(p, func() error {
		return saveUnlocked(p, fa)
	})
}

// RecordScanRun appends a redacted scan/command execution record and updates
// coverage failure/skip lists.
func RecordScanRun(flowID int64, run ScanRun, store *Store) error {
	if flowID <= 0 || store == nil {
		return nil
	}
	if run.Timestamp.IsZero() {
		run.Timestamp = time.Now().UTC()
	}
	run.Command = redact.Text(run.Command)
	run.StderrSnippet = redact.Text(run.StderrSnippet)
	if len(run.Command) > 240 {
		run.Command = run.Command[:240] + "..."
	}
	if len(run.StderrSnippet) > 500 {
		run.StderrSnippet = run.StderrSnippet[:500] + "..."
	}

	return store.Update(flowID, func(fa *FlowAssessment) (bool, error) {
		fa.ScanRuns = append(fa.ScanRuns, run)
		if len(fa.ScanRuns) > 200 {
			fa.ScanRuns = fa.ScanRuns[len(fa.ScanRuns)-200:]
		}
		label := strings.TrimSpace(run.Tool)
		if run.Stage != "" {
			label = fmt.Sprintf("%s:%s", label, run.Stage)
		}
		if run.Status == "failed" || run.Status == "timed_out" {
			fa.Coverage.FailedChecks = appendUnique(fa.Coverage.FailedChecks, fmt.Sprintf("%s (%s, exit %d)", label, run.Status, run.ExitCode))
		} else if run.Status == "skipped" {
			fa.Coverage.SkippedChecks = appendUnique(fa.Coverage.SkippedChecks, label)
		}
		fa.Coverage.UpdatedAt = run.Timestamp
		return true, nil
	})
}

// UpdateCoverage merges newly covered endpoints, identities, and vuln classes.
func UpdateCoverage(flowID int64, targetOrigin string, testedEndpoints, identities, vulnClasses []string, store *Store) error {
	if flowID <= 0 || store == nil {
		return fmt.Errorf("invalid flowID or store")
	}
	return store.Update(flowID, func(fa *FlowAssessment) (bool, error) {
		if targetOrigin != "" && fa.Coverage.TargetOrigin == "" {
			fa.Coverage.TargetOrigin = targetOrigin
		}
		for _, ep := range testedEndpoints {
			fa.Coverage.TestedEndpoints = appendUnique(fa.Coverage.TestedEndpoints, strings.TrimSpace(ep))
		}
		for _, id := range identities {
			fa.Coverage.Identities = appendUnique(fa.Coverage.Identities, strings.TrimSpace(id))
		}
		for _, vc := range vulnClasses {
			fa.Coverage.TestedVulnClasses = appendUnique(fa.Coverage.TestedVulnClasses, strings.ToLower(strings.TrimSpace(vc)))
		}
		sort.Strings(fa.Coverage.TestedVulnClasses)
		fa.Coverage.UpdatedAt = time.Now().UTC()
		return true, nil
	})
}

// SaveCheckpoint persists a durable phase checkpoint for resumable assessments.
func SaveCheckpoint(flowID int64, phase, summary string, nextSteps []string, store *Store) error {
	if flowID <= 0 || store == nil {
		return fmt.Errorf("invalid flowID or store")
	}
	return store.Update(flowID, func(fa *FlowAssessment) (bool, error) {
		fa.Checkpoints = append(fa.Checkpoints, Checkpoint{
			Phase:     strings.TrimSpace(phase),
			Summary:   redact.Text(strings.TrimSpace(summary)),
			NextSteps: nextSteps,
			UpdatedAt: time.Now().UTC(),
		})
		if len(fa.Checkpoints) > 50 {
			fa.Checkpoints = fa.Checkpoints[len(fa.Checkpoints)-50:]
		}
		return true, nil
	})
}

// RecordRetest appends a retest outcome to an existing finding by ID.
func RecordRetest(flowID int64, findingID, verdict, summary, ev string, store *Store) error {
	if flowID <= 0 || store == nil || strings.TrimSpace(findingID) == "" {
		return fmt.Errorf("invalid flowID, store, or findingID")
	}
	switch verdict {
	case "fixed", "still_vulnerable", "inconclusive":
	default:
		return fmt.Errorf("invalid retest verdict %q (want fixed, still_vulnerable, or inconclusive)", verdict)
	}
	return store.Update(flowID, func(fa *FlowAssessment) (bool, error) {
		for i := range fa.Findings {
			if fa.Findings[i].ID == findingID {
				now := time.Now().UTC()
				fa.Findings[i].RetestHistory = append(fa.Findings[i].RetestHistory, RetestRecord{
					TestedAt: now,
					Verdict:  verdict,
					Summary:  redact.Text(summary),
					Evidence: redact.Text(ev),
				})
				fa.Findings[i].History = append(fa.Findings[i].History, FindingHistoryEntry{
					Timestamp:     now,
					Source:        "retest",
					PreviousState: fa.Findings[i].Status,
					NewState:      fa.Findings[i].Status,
					Note:          fmt.Sprintf("retest verdict=%s: %s", verdict, redact.Text(summary)),
				})
				fa.Findings[i].UpdatedAt = now
				return true, nil
			}
		}
		return false, fmt.Errorf("finding %q not found in flow %d", findingID, flowID)
	})
}

func appendUnique(slice []string, val string) []string {
	if val == "" {
		return slice
	}
	for _, existing := range slice {
		if existing == val {
			return slice
		}
	}
	return append(slice, val)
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
		fields := strings.Fields(hostPart)
		if len(fields) == 0 {
			continue
		}
		host := fields[0]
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
