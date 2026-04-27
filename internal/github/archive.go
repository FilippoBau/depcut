package github

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const (
	maxCompressedTarballBytes = 512 * 1024 * 1024
	maxExtractedBytes         = 2 * 1024 * 1024 * 1024
	maxExtractedFiles         = 200000
	maxExtractedFileBytes     = 100 * 1024 * 1024
)

type archiveLimits struct {
	MaxCompressedBytes int64
	MaxExtractedBytes  int64
	MaxFiles           int
	MaxFileBytes       int64
}

var defaultArchiveLimits = archiveLimits{
	MaxCompressedBytes: maxCompressedTarballBytes,
	MaxExtractedBytes:  maxExtractedBytes,
	MaxFiles:           maxExtractedFiles,
	MaxFileBytes:       maxExtractedFileBytes,
}

type maxBytesReader struct {
	r     io.Reader
	label string
	limit int64
	read  int64
}

func newMaxBytesReader(r io.Reader, limit int64, label string) *maxBytesReader {
	return &maxBytesReader{r: r, label: label, limit: limit}
}

func (r *maxBytesReader) Read(p []byte) (int, error) {
	if r.limit >= 0 {
		remaining := r.limit + 1 - r.read
		if remaining <= 0 {
			return 0, fmt.Errorf("%s exceeds limit of %d bytes", r.label, r.limit)
		}
		if int64(len(p)) > remaining {
			p = p[:remaining]
		}
	}

	n, err := r.r.Read(p)
	r.read += int64(n)
	if r.limit >= 0 && r.read > r.limit {
		return n, fmt.Errorf("%s exceeds limit of %d bytes", r.label, r.limit)
	}
	return n, err
}

// DownloadResult holds the path to the extracted repo and a cleanup function
// that removes the temporary directory. Callers MUST call Cleanup when done.
type DownloadResult struct {
	Dir     string // extracted repo root
	Cleanup func() // removes temp dir
}

// Downloadn fetches the tarball for a repository at the given ref,
// extracts it to a temp directory (stripping the top-level prefix), and
// returns a DownloadResult. If ref is empty, the default branch is used.
func DownloadTarball(ctx context.Context, c *Client, owner, repo, ref string) (*DownloadResult, error) {
	path := fmt.Sprintf("/repos/%s/%s/tarball", owner, repo)
	if ref != "" {
		path += "/" + ref
	}

	resp, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, fmt.Errorf("downloading tarball for %s/%s: %w", owner, repo, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("tarball %s/%s: status %d: %s", owner, repo, resp.StatusCode, body)
	}

	destDir, err := os.MkdirTemp("", "depcut-*")
	if err != nil {
		return nil, fmt.Errorf("creating temp dir: %w", err)
	}

	if err := extractTarGzWithLimits(resp.Body, destDir, defaultArchiveLimits); err != nil {
		os.RemoveAll(destDir)
		return nil, fmt.Errorf("extracting tarball for %s/%s: %w", owner, repo, err)
	}

	return &DownloadResult{
		Dir:     destDir,
		Cleanup: func() { os.RemoveAll(destDir) },
	}, nil
}

// extractTarGz reads a gzip-compressed tar stream and extracts regular files
// and directories into destDir. The top-level directory prefix that GitHub
// includes (e.g., "owner-repo-sha/") is stripped from all paths.
func extractTarGz(r io.Reader, destDir string) error {
	return extractTarGzWithLimits(r, destDir, defaultArchiveLimits)
}

func extractTarGzWithLimits(r io.Reader, destDir string, limits archiveLimits) error {
	if limits.MaxCompressedBytes > 0 {
		r = newMaxBytesReader(r, limits.MaxCompressedBytes, "compressed tarball")
	}

	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("creating gzip reader: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	prefix := "" // detected from first entry
	filesExtracted := 0
	bytesExtracted := int64(0)

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("reading tar entry: %w", err)
		}

		// Detect and strip the top-level prefix from the first entry.
		if prefix == "" {
			if idx := strings.IndexByte(hdr.Name, '/'); idx >= 0 {
				prefix = hdr.Name[:idx+1]
			}
		}

		relPath := strings.TrimPrefix(hdr.Name, prefix)
		if relPath == "" {
			continue
		}

		// Path traversal protection: ensure the cleaned path stays inside destDir.
		target := filepath.Join(destDir, relPath)
		if !isInsideDir(target, destDir) {
			return fmt.Errorf("tar entry escapes destination: %q", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return fmt.Errorf("creating directory %s: %w", relPath, err)
			}

		case tar.TypeReg:
			filesExtracted++
			if limits.MaxFiles > 0 && filesExtracted > limits.MaxFiles {
				return fmt.Errorf("archive file count exceeds limit of %d files", limits.MaxFiles)
			}
			if err := checkFileLimits(hdr, limits, bytesExtracted); err != nil {
				return err
			}
			if err := extractFile(tr, target, hdr.Mode); err != nil {
				return fmt.Errorf("extracting %s: %w", relPath, err)
			}
			bytesExtracted += hdr.Size

		default:
			// Skip symlinks, hard links, and other non-regular entries
			// to prevent symlink-based directory escape attacks.
			continue
		}
	}

	return nil
}

func checkFileLimits(hdr *tar.Header, limits archiveLimits, bytesExtracted int64) error {
	if hdr.Size < 0 {
		return fmt.Errorf("tar entry %q has negative size %d", hdr.Name, hdr.Size)
	}
	if limits.MaxFileBytes > 0 && hdr.Size > limits.MaxFileBytes {
		return fmt.Errorf("tar entry %q exceeds per-file limit of %d bytes", hdr.Name, limits.MaxFileBytes)
	}
	if limits.MaxExtractedBytes > 0 && hdr.Size > limits.MaxExtractedBytes-bytesExtracted {
		return fmt.Errorf("archive extracted size exceeds limit of %d bytes", limits.MaxExtractedBytes)
	}
	return nil
}

// extractFile writes a single tar entry to disk.
func extractFile(tr *tar.Reader, target string, mode int64) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}

	perm := os.FileMode(mode) & 0o755
	if perm == 0 {
		perm = 0o644
	}

	f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	defer f.Close()

	if _, err := io.Copy(f, tr); err != nil {
		return err
	}
	return nil
}

// isInsideDir checks that target is a child of dir after path cleaning.
// Prevents path traversal via entries like "../../etc/passwd".
func isInsideDir(target, dir string) bool {
	cleanTarget := filepath.Clean(target)
	cleanDir := filepath.Clean(dir) + string(filepath.Separator)
	return strings.HasPrefix(cleanTarget, cleanDir)
}
