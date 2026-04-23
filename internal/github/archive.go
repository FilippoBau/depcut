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

	if err := extractTarGz(resp.Body, destDir); err != nil {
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
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("creating gzip reader: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	prefix := "" // detected from first entry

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
			if err := extractFile(tr, target, hdr.Mode); err != nil {
				return fmt.Errorf("extracting %s: %w", relPath, err)
			}

		default:
			// Skip symlinks, hard links, and other non-regular entries
			// to prevent symlink-based directory escape attacks.
			continue
		}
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
