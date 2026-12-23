package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound        = errors.New("not found")
	ErrAlreadyReviewed = errors.New("already reviewed")
)

const schema = `
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  dedupe_key TEXT NOT NULL UNIQUE,
  cve TEXT NOT NULL,
  source TEXT NOT NULL,
  target TEXT NOT NULL,
  description TEXT NOT NULL,
  cvss_vector TEXT,
  cvss_score REAL,
  cwes TEXT NOT NULL,
  action TEXT NOT NULL CHECK (action IN ('escalate','dismiss')),
  reason TEXT NOT NULL,
  score REAL,
  percentile REAL,
  model_version TEXT NOT NULL DEFAULT '',
  stratum INTEGER NOT NULL DEFAULT 0,
  inclusion_prob REAL NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_action ON findings(action, stratum);
CREATE TABLE IF NOT EXISTS audit_queue (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id INTEGER NOT NULL UNIQUE REFERENCES findings(id),
  stratum INTEGER NOT NULL,
  inclusion_prob REAL NOT NULL,
  queued_at TEXT NOT NULL,
  verdict TEXT CHECK (verdict IN ('escalate','ok','unclear')),
  reviewer TEXT,
  note TEXT,
  reviewed_at TEXT
);
CREATE TABLE IF NOT EXISTS escalations (
  finding_id INTEGER PRIMARY KEY REFERENCES findings(id),
  reason TEXT NOT NULL,
  created_at TEXT NOT NULL
);
`

// Store keeps findings and the audit queue in SQLite. It uses a single connection,
// so never run a query while another query's rows are still open.
type Store struct{ db *sql.DB }

func OpenStore(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	for _, p := range []string{"PRAGMA busy_timeout = 5000", "PRAGMA foreign_keys = ON"} {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("%s: %w", p, err)
		}
	}
	var mode string
	if err := db.QueryRow("PRAGMA journal_mode = WAL").Scan(&mode); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("journal_mode: %w", err)
	}
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("schema: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// dedupeKey identifies a finding: the same CVE reported for the same source and target.
func dedupeKey(f Finding) string {
	sum := sha256.Sum256([]byte(f.CVE + "|" + f.Source + "|" + f.Target))
	return hex.EncodeToString(sum[:])
}

// FindingRecord is what the submitter gets back. It carries no stratum, so audit status stays hidden.
type FindingRecord struct {
	ID           int64
	CVE          string
	Action       string
	Reason       string
	Score        *float64
	Percentile   *float64
	ModelVersion string
}

func (s *Store) GetByKey(ctx context.Context, key string) (FindingRecord, error) {
	var r FindingRecord
	var score, pct sql.NullFloat64
	err := s.db.QueryRowContext(ctx,
		`SELECT f.id, f.cve, CASE WHEN e.finding_id IS NULL THEN f.action ELSE 'escalate' END,
		COALESCE(e.reason, f.reason), f.score, f.percentile, f.model_version
		FROM findings f LEFT JOIN escalations e ON e.finding_id = f.id WHERE f.dedupe_key = ?`, key).
		Scan(&r.ID, &r.CVE, &r.Action, &r.Reason, &score, &pct, &r.ModelVersion)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, err
	}
	if score.Valid {
		v := score.Float64
		r.Score = &v
	}
	if pct.Valid {
		v := pct.Float64
		r.Percentile = &v
	}
	return r, nil
}

// InsertFinding stores a finding and, if the decision sampled it, its audit queue entry, in one transaction.
// If the finding already exists, the stored record is returned and created is false.
func (s *Store) InsertFinding(ctx context.Context, f Finding, key string, d Decision) (FindingRecord, bool, error) {
	cwes := f.CWEs
	if cwes == nil {
		cwes = []string{}
	}
	cw, err := json.Marshal(cwes)
	if err != nil {
		return FindingRecord{}, false, err
	}
	var score, pct *float64
	if d.Result.ModelVersion != "" {
		sc, pc := d.Result.Score, d.Result.Percentile
		score, pct = &sc, &pc
	}
	now := time.Now().UTC().Format(time.RFC3339)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return FindingRecord{}, false, err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit

	res, err := tx.ExecContext(ctx, `INSERT INTO findings
		(dedupe_key, cve, source, target, description, cvss_vector, cvss_score, cwes,
		 action, reason, score, percentile, model_version, stratum, inclusion_prob, created_at)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(dedupe_key) DO NOTHING`,
		key, f.CVE, f.Source, f.Target, f.Description, f.CVSSVector, f.CVSSScore, string(cw),
		d.Action, d.Reason, score, pct, d.Result.ModelVersion, d.Stratum, d.InclusionProb, now)
	if err != nil {
		return FindingRecord{}, false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return FindingRecord{}, false, err
	}
	if n == 0 { // lost a race with a concurrent identical submission
		_ = tx.Rollback() // release the single connection before querying again
		rec, err := s.GetByKey(ctx, key)
		return rec, false, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return FindingRecord{}, false, err
	}
	if d.Audit {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO audit_queue (finding_id, stratum, inclusion_prob, queued_at) VALUES (?,?,?,?)`,
			id, d.Stratum, d.InclusionProb, now); err != nil {
			return FindingRecord{}, false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return FindingRecord{}, false, err
	}
	return FindingRecord{ID: id, CVE: f.CVE, Action: d.Action, Reason: d.Reason,
		Score: score, Percentile: pct, ModelVersion: d.Result.ModelVersion}, true, nil
}

func (s *Store) queryRows(ctx context.Context, q string, args []any, fn func(*sql.Rows) error) error {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// AuditItem is what a reviewer sees. It deliberately has no score, percentile, stratum or decision.
type AuditItem struct {
	ID          int64    `json:"id"`
	CVE         string   `json:"cve"`
	Description string   `json:"description"`
	CVSSVector  *string  `json:"cvss_vector"`
	CVSSScore   *float64 `json:"cvss_score"`
	CWEs        []string `json:"cwes"`
}

func (s *Store) PendingAudits(ctx context.Context, limit int) ([]AuditItem, error) {
	items := make([]AuditItem, 0)
	err := s.queryRows(ctx, `SELECT q.id, f.cve, f.description, f.cvss_vector, f.cvss_score, f.cwes
		FROM audit_queue q JOIN findings f ON f.id = q.finding_id
		WHERE q.verdict IS NULL ORDER BY q.id LIMIT ?`, []any{limit}, func(r *sql.Rows) error {
		var it AuditItem
		var vec sql.NullString
		var sc sql.NullFloat64
		var cw string
		if err := r.Scan(&it.ID, &it.CVE, &it.Description, &vec, &sc, &cw); err != nil {
			return err
		}
		if vec.Valid {
			v := vec.String
			it.CVSSVector = &v
		}
		if sc.Valid {
			v := sc.Float64
			it.CVSSScore = &v
		}
		if err := json.Unmarshal([]byte(cw), &it.CWEs); err != nil {
			return err
		}
		items = append(items, it)
		return nil
	})
	return items, err
}

// SetVerdict records a review once. verdict is "escalate" (the dismissal was wrong), "ok" or "unclear".
func (s *Store) SetVerdict(ctx context.Context, id int64, verdict, reviewer, note string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx,
		`UPDATE audit_queue SET verdict = ?, reviewer = ?, note = ?, reviewed_at = ? WHERE id = ? AND verdict IS NULL`,
		verdict, reviewer, note, now, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 1 {
		return nil
	}
	var one int
	err = s.db.QueryRowContext(ctx, `SELECT 1 FROM audit_queue WHERE id = ?`, id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	return ErrAlreadyReviewed
}

type StratumSummary struct {
	Stratum   int `json:"stratum"`
	Dismissed int `json:"dismissed"`
	Queued    int `json:"queued"`
	Reviewed  int `json:"reviewed"`
	Misses    int `json:"misses"`
	Unclear   int `json:"unclear"`
}

// Estimate is the stratified estimate of the dismissal miss rate, as a range:
// Lower counts "unclear" verdicts as no miss, Upper counts them as misses.
type Estimate struct {
	RateLower float64 `json:"rate_lower"`
	RateUpper float64 `json:"rate_upper"`
}

type Summary struct {
	Strata         []StratumSummary `json:"strata"`
	TotalDismissed int              `json:"total_dismissed"`
	Estimate       *Estimate        `json:"estimate"`
	Note           string           `json:"note"`
}

// estimate computes sum_h (N_h / N) * (misses_h / reviewed_h). It returns nil until every
// stratum that has dismissed findings has at least one reviewed item.
func estimate(strata []StratumSummary) *Estimate {
	total := 0
	for _, s := range strata {
		total += s.Dismissed
	}
	if total == 0 {
		return nil
	}
	var lo, hi float64
	for _, s := range strata {
		if s.Dismissed == 0 {
			continue
		}
		if s.Reviewed == 0 {
			return nil
		}
		w := float64(s.Dismissed) / float64(total)
		lo += w * float64(s.Misses) / float64(s.Reviewed)
		hi += w * float64(s.Misses+s.Unclear) / float64(s.Reviewed)
	}
	return &Estimate{RateLower: lo, RateUpper: hi}
}

func (s *Store) Summary(ctx context.Context) (Summary, error) {
	strata := make([]StratumSummary, 4)
	for i := range strata {
		strata[i].Stratum = i + 1
	}
	err := s.queryRows(ctx, `SELECT stratum, COUNT(*) FROM findings
		WHERE action = 'dismiss' AND stratum BETWEEN 1 AND 4 GROUP BY stratum`, nil, func(r *sql.Rows) error {
		var st, n int
		if err := r.Scan(&st, &n); err != nil {
			return err
		}
		strata[st-1].Dismissed = n
		return nil
	})
	if err != nil {
		return Summary{}, err
	}
	err = s.queryRows(ctx, `SELECT stratum, COUNT(*),
		COALESCE(SUM(verdict IS NOT NULL), 0), COALESCE(SUM(verdict = 'escalate'), 0),
		COALESCE(SUM(verdict = 'unclear'), 0) FROM audit_queue
		WHERE stratum BETWEEN 1 AND 4 GROUP BY stratum`, nil, func(r *sql.Rows) error {
		var st, q, rev, miss, unc int
		if err := r.Scan(&st, &q, &rev, &miss, &unc); err != nil {
			return err
		}
		strata[st-1].Queued, strata[st-1].Reviewed = q, rev
		strata[st-1].Misses, strata[st-1].Unclear = miss, unc
		return nil
	})
	if err != nil {
		return Summary{}, err
	}
	total := 0
	for _, st := range strata {
		total += st.Dismissed
	}
	return Summary{
		Strata: strata, TotalDismissed: total, Estimate: estimate(strata),
		Note: "The estimate is omitted until every stratum with dismissed findings has a reviewed item. " +
			"With few reviews it is very imprecise; always read it next to the counts (docs/audit_design.md).",
	}, nil
}
