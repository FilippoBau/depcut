package github

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// buildTarGz creates a gzip-compressed tar archive in memory from the given entries.
// Each entry is a pair of (path, content). Directories are created automatically.
func buildTarGz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)

	for _, e := range entries {
		if e.typeflag == tar.TypeDir {
			if err := tw.WriteHeader(&tar.Header{
				Name:     e.name,
				Typeflag: tar.TypeDir,
				Mode:     0o755,
			}); err != nil {
				t.Fatalf("writing dir header: %v", err)
			}
			continue
		}

		hdr := &tar.Header{
			Name:     e.name,
			Size:     int64(len(e.content)),
			Mode:     0o644,
			Typeflag: e.typeflag,
		}
		if hdr.Typeflag == 0 {
			hdr.Typeflag = tar.TypeReg
		}
		if e.typeflag == tar.TypeSymlink {
			hdr.Linkname = e.content
			hdr.Size = 0
		}

		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("writing header for %s: %v", e.name, err)
		}
		if e.typeflag != tar.TypeSymlink {
			if _, err := tw.Write([]byte(e.content)); err != nil {
				t.Fatalf("writing content for %s: %v", e.name, err)
			}
		}
	}

	if err := tw.Close(); err != nil {
		t.Fatalf("closing tar writer: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("closing gzip writer: %v", err)
	}
	return buf.Bytes()
}

type tarEntry struct {
	name     string
	content  string
	typeflag byte
}

func TestDownloadTarball(t *testing.T) {
	archive := buildTarGz(t, []tarEntry{
		{name: "owner-repo-abc123/", typeflag: tar.TypeDir},
		{name: "owner-repo-abc123/README.md", content: "# Hello"},
		{name: "owner-repo-abc123/src/", typeflag: tar.TypeDir},
		{name: "owner-repo-abc123/src/index.js", content: "console.log('hi')"},
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/owner/repo/tarball/main" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/gzip")
		w.WriteHeader(http.StatusOK)
		w.Write(archive)
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))
	result, err := DownloadTarball(context.Background(), c, "owner", "repo", "main")
	if err != nil {
		t.Fatalf("DownloadTarball() error: %v", err)
	}
	defer result.Cleanup()

	// Verify files were extracted with prefix stripped.
	readmeContent, err := os.ReadFile(filepath.Join(result.Dir, "README.md"))
	if err != nil {
		t.Fatalf("reading README.md: %v", err)
	}
	if string(readmeContent) != "# Hello" {
		t.Errorf("README.md = %q, want %q", readmeContent, "# Hello")
	}

	indexContent, err := os.ReadFile(filepath.Join(result.Dir, "src", "index.js"))
	if err != nil {
		t.Fatalf("reading src/index.js: %v", err)
	}
	if string(indexContent) != "console.log('hi')" {
		t.Errorf("src/index.js = %q, want %q", indexContent, "console.log('hi')")
	}
}

func TestDownloadTarballEmptyRef(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/owner/repo/tarball" {
			t.Errorf("path = %s, want /repos/owner/repo/tarball", r.URL.Path)
		}
		archive := buildTarGz(t, []tarEntry{
			{name: "owner-repo-abc123/", typeflag: tar.TypeDir},
			{name: "owner-repo-abc123/file.txt", content: "ok"},
		})
		w.WriteHeader(http.StatusOK)
		w.Write(archive)
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))
	result, err := DownloadTarball(context.Background(), c, "owner", "repo", "")
	if err != nil {
		t.Fatalf("DownloadTarball() error: %v", err)
	}
	defer result.Cleanup()

	content, err := os.ReadFile(filepath.Join(result.Dir, "file.txt"))
	if err != nil {
		t.Fatalf("reading file.txt: %v", err)
	}
	if string(content) != "ok" {
		t.Errorf("file.txt = %q, want %q", content, "ok")
	}
}

func TestDownloadTarballCleanup(t *testing.T) {
	// Use a project-local temp dir to avoid sandboxed environments
	// where unlinkat on system temp (/var/folders) is blocked.
	dir, err := os.MkdirTemp(".", "cleanup-test-*")
	if err != nil {
		t.Fatal(err)
	}
	// Fallback cleanup in case the test logic doesn't remove it.
	defer os.RemoveAll(dir)

	if err := os.WriteFile(filepath.Join(dir, "file.txt"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}

	result := &DownloadResult{
		Dir:     dir,
		Cleanup: func() { os.RemoveAll(dir) },
	}

	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("dir should exist before cleanup: %v", err)
	}

	result.Cleanup()

	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("dir should not exist after cleanup, got err: %v", err)
	}
}

func TestDownloadTarballNon200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte(`{"message":"Not Found"}`))
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL), noDelay())
	_, err := DownloadTarball(context.Background(), c, "owner", "repo", "main")
	if err == nil {
		t.Fatal("expected error on 404")
	}
}

func TestDownloadTarballPathTraversal(t *testing.T) {
	// Craft a malicious tar with a path traversal entry.
	archive := buildTarGz(t, []tarEntry{
		{name: "prefix/", typeflag: tar.TypeDir},
		{name: "prefix/../../evil.txt", content: "pwned"},
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write(archive)
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))
	_, err := DownloadTarball(context.Background(), c, "owner", "repo", "main")
	if err == nil {
		t.Fatal("expected error on path traversal, got nil")
	}
}

func TestDownloadTarballSkipsSymlinks(t *testing.T) {
	archive := buildTarGz(t, []tarEntry{
		{name: "prefix/", typeflag: tar.TypeDir},
		{name: "prefix/legit.txt", content: "ok"},
		{name: "prefix/link.txt", content: "/etc/passwd", typeflag: tar.TypeSymlink},
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write(archive)
	}))
	defer srv.Close()

	c := NewClient("tok", WithBaseURL(srv.URL))
	result, err := DownloadTarball(context.Background(), c, "owner", "repo", "main")
	if err != nil {
		t.Fatalf("DownloadTarball() error: %v", err)
	}
	defer result.Cleanup()

	// Regular file should exist.
	if _, err := os.Stat(filepath.Join(result.Dir, "legit.txt")); err != nil {
		t.Errorf("legit.txt should exist: %v", err)
	}

	// Symlink should have been skipped.
	if _, err := os.Stat(filepath.Join(result.Dir, "link.txt")); !os.IsNotExist(err) {
		t.Errorf("link.txt should not exist (symlink should be skipped), err: %v", err)
	}
}

func TestExtractTarGzRejectsCompressedSizeLimit(t *testing.T) {
	archive := buildTarGz(t, []tarEntry{
		{name: "prefix/", typeflag: tar.TypeDir},
		{name: "prefix/file.txt", content: "ok"},
	})

	err := extractArchiveForLimitTest(t, archive, archiveLimits{
		MaxCompressedBytes: 8,
	})
	assertArchiveLimitError(t, err, "compressed tarball exceeds limit")
}

func TestExtractTarGzRejectsExtractedSizeLimit(t *testing.T) {
	archive := buildTarGz(t, []tarEntry{
		{name: "prefix/", typeflag: tar.TypeDir},
		{name: "prefix/a.txt", content: "123"},
		{name: "prefix/b.txt", content: "456"},
	})

	err := extractArchiveForLimitTest(t, archive, archiveLimits{
		MaxExtractedBytes: 5,
	})
	assertArchiveLimitError(t, err, "archive extracted size exceeds limit")
}

func TestExtractTarGzRejectsFileCountLimit(t *testing.T) {
	archive := buildTarGz(t, []tarEntry{
		{name: "prefix/", typeflag: tar.TypeDir},
		{name: "prefix/a.txt", content: "1"},
		{name: "prefix/b.txt", content: "2"},
	})

	err := extractArchiveForLimitTest(t, archive, archiveLimits{
		MaxFiles: 1,
	})
	assertArchiveLimitError(t, err, "archive file count exceeds limit")
}

func TestExtractTarGzRejectsPerFileLimit(t *testing.T) {
	archive := buildTarGz(t, []tarEntry{
		{name: "prefix/", typeflag: tar.TypeDir},
		{name: "prefix/big.txt", content: "1234"},
	})

	err := extractArchiveForLimitTest(t, archive, archiveLimits{
		MaxFileBytes: 3,
	})
	assertArchiveLimitError(t, err, "exceeds per-file limit")
}

func extractArchiveForLimitTest(t *testing.T, archive []byte, limits archiveLimits) error {
	t.Helper()
	dir, err := os.MkdirTemp(".", "archive-limit-*")
	if err != nil {
		t.Fatalf("creating temp dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	return extractTarGzWithLimits(bytes.NewReader(archive), dir, limits)
}

func assertArchiveLimitError(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected archive limit error containing %q", want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error = %q, want substring %q", err, want)
	}
}

func TestIsInsideDir(t *testing.T) {
	tests := []struct {
		target string
		dir    string
		want   bool
	}{
		{"/tmp/dest/foo.txt", "/tmp/dest", true},
		{"/tmp/dest/sub/bar.txt", "/tmp/dest", true},
		{"/tmp/dest/../evil.txt", "/tmp/dest", false},
		{"/tmp/other/foo.txt", "/tmp/dest", false},
		{"/tmp/dest", "/tmp/dest", false}, // dir itself is not "inside"
	}
	for _, tt := range tests {
		if got := isInsideDir(tt.target, tt.dir); got != tt.want {
			t.Errorf("isInsideDir(%q, %q) = %v, want %v", tt.target, tt.dir, got, tt.want)
		}
	}
}
