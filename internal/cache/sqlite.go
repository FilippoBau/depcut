package cache

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	_ "modernc.org/sqlite"
)

// ExtractionSource identifies which layer of the extraction pipeline produced
// the cached symbols. All extraction sources are cached indefinitely.
type ExtractionSource string

const (
	SourceGHSAAPI ExtractionSource = "ghsa_api"
	SourceLLM     ExtractionSource = "llm"
)

// CachedSymbols holds the cached extraction result for a single advisory.
type CachedSymbols struct {
	GHSAID       string
	Package      string
	Symbols      []string
	Source       ExtractionSource
	ModelVersion string
	ExtractedAt  time.Time
	ExpiresAt    *time.Time // nil means never expires
}

// ExtractionLog records a single extraction attempt for auditing and cost tracking.
type ExtractionLog struct {
	ID         int64
	GHSAID     string
	Source     ExtractionSource
	Success    bool
	Error      string
	DurationMs int64
	TokensUsed int64
	Timestamp  time.Time
}

// CacheStats provides aggregate metrics about the symbol cache.
type CacheStats struct {
	TotalEntries  int
	ExpiredCount  int
	HitCount      int64
	MissCount     int64
	Extractions   int64
	LLMTokensUsed int64
}

// Store is the SQLite-backed symbol cache. It is safe for concurrent use
// because SQLite serializes writes internally with WAL mode enabled.
type Store struct {
	db        *sql.DB
	hitCount  int64
	missCount int64
}

// Open creates or opens a SQLite database at the given path and initializes
// the schema. Pass ":memory:" for an in-memory database (useful in tests).
func Open(ctx context.Context, dbPath string) (*Store, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("opening cache db %s: %w", dbPath, err)
	}

	// WAL mode for better concurrent read performance during parallel repo processing.
	if _, err := db.ExecContext(ctx, "PRAGMA journal_mode=WAL"); err != nil {
		db.Close()
		return nil, fmt.Errorf("setting WAL mode: %w", err)
	}

	if err := createTables(ctx, db); err != nil {
		db.Close()
		return nil, fmt.Errorf("creating cache tables: %w", err)
	}

	return &Store{db: db}, nil
}

// Close closes the underlying database connection.
func (s *Store) Close() error {
	return s.db.Close()
}

func createTables(ctx context.Context, db *sql.DB) error {
	const advisorySymbolsSQL = `
		CREATE TABLE IF NOT EXISTS advisory_symbols (
			ghsa_id       TEXT PRIMARY KEY,
			package       TEXT NOT NULL,
			symbols       TEXT NOT NULL,
			source        TEXT NOT NULL,
			model_version TEXT NOT NULL DEFAULT '',
			extracted_at  TEXT NOT NULL,
			expires_at    TEXT
		)`

	const extractionLogSQL = `
		CREATE TABLE IF NOT EXISTS extraction_log (
			id          INTEGER PRIMARY KEY AUTOINCREMENT,
			ghsa_id     TEXT NOT NULL,
			source      TEXT NOT NULL,
			success     INTEGER NOT NULL,
			error       TEXT NOT NULL DEFAULT '',
			duration_ms INTEGER NOT NULL DEFAULT 0,
			tokens_used INTEGER NOT NULL DEFAULT 0,
			timestamp   TEXT NOT NULL
		)`

	const extractionLogIndexSQL = `
		CREATE INDEX IF NOT EXISTS idx_extraction_log_ghsa
		ON extraction_log(ghsa_id)`

	for _, ddl := range []string{advisorySymbolsSQL, extractionLogSQL, extractionLogIndexSQL} {
		if _, err := db.ExecContext(ctx, ddl); err != nil {
			return err
		}
	}
	return nil
}

// Get retrieves cached symbols for an advisory. Returns nil, nil if the entry
// does not exist or has expired. Expired entries are deleted on read.
func (s *Store) Get(ctx context.Context, ghsaID string) (*CachedSymbols, error) {
	const query = `
		SELECT ghsa_id, package, symbols, source, model_version, extracted_at, expires_at
		FROM advisory_symbols
		WHERE ghsa_id = ?`

	row := s.db.QueryRowContext(ctx, query, ghsaID)

	var (
		cs             CachedSymbols
		symbolsJSON    string
		extractedAtStr string
		expiresAtStr   sql.NullString
	)

	err := row.Scan(
		&cs.GHSAID,
		&cs.Package,
		&symbolsJSON,
		&cs.Source,
		&cs.ModelVersion,
		&extractedAtStr,
		&expiresAtStr,
	)
	if err == sql.ErrNoRows {
		s.missCount++
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("querying cache for %s: %w", ghsaID, err)
	}

	cs.ExtractedAt, err = time.Parse(time.RFC3339, extractedAtStr)
	if err != nil {
		return nil, fmt.Errorf("parsing extracted_at for %s: %w", ghsaID, err)
	}

	if expiresAtStr.Valid {
		t, err := time.Parse(time.RFC3339, expiresAtStr.String)
		if err != nil {
			return nil, fmt.Errorf("parsing expires_at for %s: %w", ghsaID, err)
		}
		cs.ExpiresAt = &t

		if time.Now().After(t) {
			slog.Debug("cache entry expired", "ghsa_id", ghsaID, "expired_at", t)
			if err := s.delete(ctx, ghsaID); err != nil {
				slog.Warn("failed to delete expired entry", "ghsa_id", ghsaID, "error", err)
			}
			s.missCount++
			return nil, nil
		}
	}

	if err := json.Unmarshal([]byte(symbolsJSON), &cs.Symbols); err != nil {
		return nil, fmt.Errorf("decoding symbols JSON for %s: %w", ghsaID, err)
	}

	s.hitCount++
	return &cs, nil
}

// Put upserts a cache entry for the given advisory. All extraction sources
// are cached indefinitely (expires_at is always NULL).
func (s *Store) Put(ctx context.Context, ghsaID string, pkg string, symbols []string, source ExtractionSource, modelVersion string) error {
	symbolsJSON, err := json.Marshal(symbols)
	if err != nil {
		return fmt.Errorf("encoding symbols for %s: %w", ghsaID, err)
	}

	now := time.Now().UTC()
	var expiresAt *string

	const upsert = `
		INSERT INTO advisory_symbols (ghsa_id, package, symbols, source, model_version, extracted_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(ghsa_id) DO UPDATE SET
			package       = excluded.package,
			symbols       = excluded.symbols,
			source        = excluded.source,
			model_version = excluded.model_version,
			extracted_at  = excluded.extracted_at,
			expires_at    = excluded.expires_at`

	_, err = s.db.ExecContext(ctx, upsert,
		ghsaID,
		pkg,
		string(symbolsJSON),
		string(source),
		modelVersion,
		now.Format(time.RFC3339),
		expiresAt,
	)
	if err != nil {
		return fmt.Errorf("upserting cache entry for %s: %w", ghsaID, err)
	}
	return nil
}

// LogExtraction records an extraction attempt for auditing and cost tracking.
func (s *Store) LogExtraction(ctx context.Context, ghsaID string, source ExtractionSource, success bool, extractionErr string, durationMs int64, tokensUsed int64) error {
	const insert = `
		INSERT INTO extraction_log (ghsa_id, source, success, error, duration_ms, tokens_used, timestamp)
		VALUES (?, ?, ?, ?, ?, ?, ?)`

	successInt := 0
	if success {
		successInt = 1
	}

	_, err := s.db.ExecContext(ctx, insert,
		ghsaID,
		string(source),
		successInt,
		extractionErr,
		durationMs,
		tokensUsed,
		time.Now().UTC().Format(time.RFC3339),
	)
	if err != nil {
		return fmt.Errorf("logging extraction for %s: %w", ghsaID, err)
	}
	return nil
}

// Stats returns aggregate cache metrics. Hit/miss counts are tracked in-memory
// for the lifetime of this Store instance; entry counts come from the database.
func (s *Store) Stats(ctx context.Context) (CacheStats, error) {
	var stats CacheStats
	stats.HitCount = s.hitCount
	stats.MissCount = s.missCount

	const totalSQL = `SELECT COUNT(*) FROM advisory_symbols`
	if err := s.db.QueryRowContext(ctx, totalSQL).Scan(&stats.TotalEntries); err != nil {
		return stats, fmt.Errorf("counting cache entries: %w", err)
	}

	const expiredSQL = `SELECT COUNT(*) FROM advisory_symbols WHERE expires_at IS NOT NULL AND expires_at < ?`
	now := time.Now().UTC().Format(time.RFC3339)
	if err := s.db.QueryRowContext(ctx, expiredSQL, now).Scan(&stats.ExpiredCount); err != nil {
		return stats, fmt.Errorf("counting expired entries: %w", err)
	}

	const extractionsSQL = `SELECT COUNT(*) FROM extraction_log`
	if err := s.db.QueryRowContext(ctx, extractionsSQL).Scan(&stats.Extractions); err != nil {
		return stats, fmt.Errorf("counting extractions: %w", err)
	}

	const tokensSQL = `SELECT COALESCE(SUM(tokens_used), 0) FROM extraction_log`
	if err := s.db.QueryRowContext(ctx, tokensSQL).Scan(&stats.LLMTokensUsed); err != nil {
		return stats, fmt.Errorf("summing tokens: %w", err)
	}

	return stats, nil
}

func (s *Store) delete(ctx context.Context, ghsaID string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM advisory_symbols WHERE ghsa_id = ?", ghsaID)
	return err
}
