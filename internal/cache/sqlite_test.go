package cache

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	store, err := Open(context.Background(), ":memory:")
	if err != nil {
		t.Fatalf("opening test store: %v", err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func TestOpenAndClose(t *testing.T) {
	store := openTestStore(t)
	if store.db == nil {
		t.Fatal("expected non-nil db")
	}
}

func TestOpenTempFile(t *testing.T) {
	// Use a temp dir inside the project tree to avoid sandbox restrictions
	// on /var/folders (the default t.TempDir() location).
	dir := filepath.Join(projectRoot(), "testdata", "tmp_cache_test")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("creating temp dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	dbPath := filepath.Join(dir, "test_cache.db")
	ctx := context.Background()

	store, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("opening file-based store: %v", err)
	}

	// Write something, close, reopen, verify persistence.
	err = store.Put(ctx, "GHSA-0001", "tough-cookie", []string{"Cookie.parse"}, SourceGHSAAPI, "")
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	store.Close()

	store2, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("reopening store: %v", err)
	}
	defer store2.Close()

	got, err := store2.Get(ctx, "GHSA-0001", "tough-cookie")
	if err != nil {
		t.Fatalf("get after reopen: %v", err)
	}
	if got == nil {
		t.Fatal("expected cached entry after reopen, got nil")
	}
	if got.Symbols[0] != "Cookie.parse" {
		t.Errorf("expected Cookie.parse, got %s", got.Symbols[0])
	}
}

func projectRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..")
}

func TestPutAndGet(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	symbols := []string{"Cookie.parse", "Cookie.serialize"}
	err := store.Put(ctx, "GHSA-1234", "tough-cookie", symbols, SourceGHSAAPI, "")
	if err != nil {
		t.Fatalf("put: %v", err)
	}

	got, err := store.Get(ctx, "GHSA-1234", "tough-cookie")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got == nil {
		t.Fatal("expected non-nil result")
	}

	if got.GHSAID != "GHSA-1234" {
		t.Errorf("ghsa_id: got %s, want GHSA-1234", got.GHSAID)
	}
	if got.Package != "tough-cookie" {
		t.Errorf("package: got %s, want tough-cookie", got.Package)
	}
	if len(got.Symbols) != 2 {
		t.Fatalf("symbols count: got %d, want 2", len(got.Symbols))
	}
	if got.Symbols[0] != "Cookie.parse" || got.Symbols[1] != "Cookie.serialize" {
		t.Errorf("symbols: got %v", got.Symbols)
	}
	if got.Source != SourceGHSAAPI {
		t.Errorf("source: got %s, want %s", got.Source, SourceGHSAAPI)
	}
	if got.ExpiresAt != nil {
		t.Error("deterministic source should not expire")
	}
}

func TestSameGHSASeparatePackages(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	ghsa := "GHSA-multi-package"

	if err := store.Put(ctx, ghsa, "pkg-a", []string{"alpha"}, SourceGHSAAPI, ""); err != nil {
		t.Fatalf("put pkg-a: %v", err)
	}
	if err := store.Put(ctx, ghsa, "pkg-b", []string{"beta"}, SourceGHSAAPI, ""); err != nil {
		t.Fatalf("put pkg-b: %v", err)
	}

	a, err := store.Get(ctx, ghsa, "pkg-a")
	if err != nil {
		t.Fatalf("get pkg-a: %v", err)
	}
	b, err := store.Get(ctx, ghsa, "pkg-b")
	if err != nil {
		t.Fatalf("get pkg-b: %v", err)
	}

	if a == nil || len(a.Symbols) != 1 || a.Symbols[0] != "alpha" {
		t.Fatalf("pkg-a symbols = %+v, want [alpha]", a)
	}
	if b == nil || len(b.Symbols) != 1 || b.Symbols[0] != "beta" {
		t.Fatalf("pkg-b symbols = %+v, want [beta]", b)
	}
}

func TestGetMiss(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	got, err := store.Get(ctx, "GHSA-nonexistent", "pkg")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil for missing entry, got %+v", got)
	}
}

func TestLegacyCacheMigrationPreservesRows(t *testing.T) {
	dir := filepath.Join(projectRoot(), "testdata", "tmp_cache_migration_test")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("creating temp dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	dbPath := filepath.Join(dir, "legacy.db")
	ctx := context.Background()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("opening legacy db: %v", err)
	}
	_, err = db.ExecContext(ctx, `
		CREATE TABLE advisory_symbols (
			ghsa_id       TEXT PRIMARY KEY,
			package       TEXT NOT NULL,
			symbols       TEXT NOT NULL,
			source        TEXT NOT NULL,
			model_version TEXT NOT NULL DEFAULT '',
			extracted_at  TEXT NOT NULL,
			expires_at    TEXT
		)`)
	if err != nil {
		t.Fatalf("creating legacy table: %v", err)
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO advisory_symbols (ghsa_id, package, symbols, source, model_version, extracted_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"GHSA-legacy", "legacy-pkg", `["legacySymbol"]`, "ghsa_api", "", time.Now().UTC().Format(time.RFC3339), nil,
	)
	if err != nil {
		t.Fatalf("inserting legacy row: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("closing legacy db: %v", err)
	}

	store, err := Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("opening migrated store: %v", err)
	}
	defer store.Close()

	got, err := store.Get(ctx, "GHSA-legacy", "legacy-pkg")
	if err != nil {
		t.Fatalf("get migrated row: %v", err)
	}
	if got == nil || len(got.Symbols) != 1 || got.Symbols[0] != "legacySymbol" {
		t.Fatalf("migrated symbols = %+v, want [legacySymbol]", got)
	}

	if err := store.Put(ctx, "GHSA-legacy", "other-pkg", []string{"otherSymbol"}, SourceGHSAAPI, ""); err != nil {
		t.Fatalf("put same GHSA different package after migration: %v", err)
	}
	other, err := store.Get(ctx, "GHSA-legacy", "other-pkg")
	if err != nil {
		t.Fatalf("get second package: %v", err)
	}
	if other == nil || len(other.Symbols) != 1 || other.Symbols[0] != "otherSymbol" {
		t.Fatalf("second package symbols = %+v, want [otherSymbol]", other)
	}
}

func TestPutEmptySymbols(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	err := store.Put(ctx, "GHSA-empty", "some-pkg", []string{}, SourceGHSAAPI, "")
	if err != nil {
		t.Fatalf("put: %v", err)
	}

	got, err := store.Get(ctx, "GHSA-empty", "some-pkg")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got == nil {
		t.Fatal("expected non-nil result")
	}
	if len(got.Symbols) != 0 {
		t.Errorf("expected empty symbols, got %v", got.Symbols)
	}
}

func TestUpsert(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	// Initial insert from GHSA API.
	err := store.Put(ctx, "GHSA-up", "pkg", []string{"foo"}, SourceGHSAAPI, "")
	if err != nil {
		t.Fatalf("first put: %v", err)
	}

	// Overwrite with LLM result (more specific symbols).
	err = store.Put(ctx, "GHSA-up", "pkg", []string{"foo", "bar"}, SourceLLM, "")
	if err != nil {
		t.Fatalf("second put: %v", err)
	}

	got, err := store.Get(ctx, "GHSA-up", "pkg")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got == nil {
		t.Fatal("expected result after upsert")
	}
	if got.Source != SourceLLM {
		t.Errorf("source: got %s, want %s", got.Source, SourceLLM)
	}
	if len(got.Symbols) != 2 {
		t.Errorf("expected 2 symbols after upsert, got %d", len(got.Symbols))
	}
}

func TestLLMNeverExpires(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	err := store.Put(ctx, "GHSA-llm", "pkg", []string{"vuln"}, SourceLLM, "claude-sonnet-4-6")
	if err != nil {
		t.Fatalf("put: %v", err)
	}

	got, err := store.Get(ctx, "GHSA-llm", "pkg")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got == nil {
		t.Fatal("expected non-nil result")
	}
	if got.ExpiresAt != nil {
		t.Fatalf("LLM source should not have expiry (never-expire), got %v", got.ExpiresAt)
	}
	if got.ModelVersion != "claude-sonnet-4-6" {
		t.Errorf("model_version: got %s, want claude-sonnet-4-6", got.ModelVersion)
	}
}

func TestAllSourcesNeverExpire(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	for _, src := range []ExtractionSource{SourceGHSAAPI, SourceLLM} {
		ghsa := "GHSA-" + string(src)
		err := store.Put(ctx, ghsa, "pkg", []string{"sym"}, src, "")
		if err != nil {
			t.Fatalf("put %s: %v", src, err)
		}

		got, err := store.Get(ctx, ghsa, "pkg")
		if err != nil {
			t.Fatalf("get %s: %v", src, err)
		}
		if got == nil {
			t.Fatalf("%s: expected non-nil", src)
		}
		if got.ExpiresAt != nil {
			t.Errorf("%s: should not have expiry, got %v", src, got.ExpiresAt)
		}
	}
}

func TestExpiredEntryReturnsNil(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	// Directly insert an already-expired entry to test expiry on read.
	expired := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	_, err := store.db.ExecContext(ctx,
		`INSERT INTO advisory_symbols (ghsa_id, package, symbols, source, model_version, extracted_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"GHSA-expired", "pkg", `["vuln"]`, "llm", "v1", time.Now().UTC().Format(time.RFC3339), expired,
	)
	if err != nil {
		t.Fatalf("manual insert: %v", err)
	}

	got, err := store.Get(ctx, "GHSA-expired", "pkg")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got != nil {
		t.Errorf("expected nil for expired entry, got %+v", got)
	}

	// Verify the expired entry was deleted from the database.
	var count int
	err = store.db.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM advisory_symbols WHERE ghsa_id = ?", "GHSA-expired",
	).Scan(&count)
	if err != nil {
		t.Fatalf("count query: %v", err)
	}
	if count != 0 {
		t.Error("expired entry should have been deleted on read")
	}
}

func TestLogExtraction(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	err := store.LogExtraction(ctx, "GHSA-log1", SourceLLM, true, "", 1500, 2000)
	if err != nil {
		t.Fatalf("log success: %v", err)
	}

	err = store.LogExtraction(ctx, "GHSA-log1", SourceLLM, false, "no fix commit found", 50, 0)
	if err != nil {
		t.Fatalf("log failure: %v", err)
	}

	// Verify via Stats.
	stats, err := store.Stats(ctx)
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if stats.Extractions != 2 {
		t.Errorf("extractions: got %d, want 2", stats.Extractions)
	}
	if stats.LLMTokensUsed != 2000 {
		t.Errorf("tokens: got %d, want 2000", stats.LLMTokensUsed)
	}
}

func TestStats(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	// Empty stats.
	stats, err := store.Stats(ctx)
	if err != nil {
		t.Fatalf("empty stats: %v", err)
	}
	if stats.TotalEntries != 0 || stats.ExpiredCount != 0 || stats.HitCount != 0 || stats.MissCount != 0 {
		t.Errorf("expected all zeros, got %+v", stats)
	}

	// Add entries and generate hits/misses.
	store.Put(ctx, "GHSA-s1", "p1", []string{"a"}, SourceGHSAAPI, "")
	store.Put(ctx, "GHSA-s2", "p2", []string{"b"}, SourceLLM, "v1")

	store.Get(ctx, "GHSA-s1", "p1")          // hit
	store.Get(ctx, "GHSA-s2", "p2")          // hit
	store.Get(ctx, "GHSA-nonexistent", "p3") // miss

	store.LogExtraction(ctx, "GHSA-s1", SourceGHSAAPI, true, "", 10, 0)
	store.LogExtraction(ctx, "GHSA-s2", SourceLLM, true, "", 3000, 1500)

	stats, err = store.Stats(ctx)
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if stats.TotalEntries != 2 {
		t.Errorf("total: got %d, want 2", stats.TotalEntries)
	}
	if stats.HitCount != 2 {
		t.Errorf("hits: got %d, want 2", stats.HitCount)
	}
	if stats.MissCount != 1 {
		t.Errorf("misses: got %d, want 1", stats.MissCount)
	}
	if stats.Extractions != 2 {
		t.Errorf("extractions: got %d, want 2", stats.Extractions)
	}
	if stats.LLMTokensUsed != 1500 {
		t.Errorf("tokens: got %d, want 1500", stats.LLMTokensUsed)
	}
	if stats.ExpiredCount != 0 {
		t.Errorf("expired: got %d, want 0 (LLM entry is fresh)", stats.ExpiredCount)
	}
}

func TestStatsExpiredCount(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	// Insert an already-expired entry.
	expired := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	_, err := store.db.ExecContext(ctx,
		`INSERT INTO advisory_symbols (ghsa_id, package, symbols, source, model_version, extracted_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"GHSA-exp", "pkg", `["x"]`, "llm", "v1", time.Now().UTC().Format(time.RFC3339), expired,
	)
	if err != nil {
		t.Fatalf("insert: %v", err)
	}

	stats, err := store.Stats(ctx)
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if stats.TotalEntries != 1 {
		t.Errorf("total: got %d, want 1", stats.TotalEntries)
	}
	if stats.ExpiredCount != 1 {
		t.Errorf("expired: got %d, want 1", stats.ExpiredCount)
	}
}

func TestContextCancellation(t *testing.T) {
	store := openTestStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately.

	_, err := store.Get(ctx, "GHSA-cancelled", "pkg")
	if err == nil {
		t.Error("expected error on cancelled context")
	}

	err = store.Put(ctx, "GHSA-cancelled", "pkg", []string{"s"}, SourceGHSAAPI, "")
	if err == nil {
		t.Error("expected error on cancelled context")
	}

	err = store.LogExtraction(ctx, "GHSA-cancelled", SourceGHSAAPI, true, "", 0, 0)
	if err == nil {
		t.Error("expected error on cancelled context")
	}

	_, err = store.Stats(ctx)
	if err == nil {
		t.Error("expected error on cancelled context")
	}
}

func TestHitMissCountAccuracy(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	store.Put(ctx, "GHSA-hm", "pkg", []string{"s"}, SourceGHSAAPI, "")

	// 3 hits.
	for range 3 {
		store.Get(ctx, "GHSA-hm", "pkg")
	}
	// 2 misses.
	for range 2 {
		store.Get(ctx, "GHSA-nope", "pkg")
	}

	stats, err := store.Stats(ctx)
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if stats.HitCount != 3 {
		t.Errorf("hits: got %d, want 3", stats.HitCount)
	}
	if stats.MissCount != 2 {
		t.Errorf("misses: got %d, want 2", stats.MissCount)
	}
}

func TestMultipleExtractionLogs(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	// Simulate the 4-layer pipeline for one advisory.
	store.LogExtraction(ctx, "GHSA-multi", SourceGHSAAPI, false, "not in static map", 1, 0)
	store.LogExtraction(ctx, "GHSA-multi", SourceGHSAAPI, false, "no vulnerable_functions field", 150, 0)
	store.LogExtraction(ctx, "GHSA-multi", SourceLLM, false, "no fix commit", 200, 0)
	store.LogExtraction(ctx, "GHSA-multi", SourceLLM, true, "", 3500, 4200)

	stats, err := store.Stats(ctx)
	if err != nil {
		t.Fatalf("stats: %v", err)
	}
	if stats.Extractions != 4 {
		t.Errorf("extractions: got %d, want 4", stats.Extractions)
	}
	if stats.LLMTokensUsed != 4200 {
		t.Errorf("tokens: got %d, want 4200", stats.LLMTokensUsed)
	}
}
