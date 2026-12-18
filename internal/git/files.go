package git

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
)

// Tag is a served tag (refs/tags/*) that points at a commit, directly or
// through an annotated tag object.
type Tag struct {
	Name    string // short name: v1.2.3
	Commit  string
	Created int64 // creatordate, unix seconds
}

// ListTags lists the served tags that point at commits. The staging
// namespace (refs/tulli/) is not included: a staged tag is not served yet.
func ListTags(ctx context.Context, repoPath string) ([]Tag, error) {
	out, err := runGit(ctx, repoPath, "for-each-ref",
		"--format=%(refname:strip=2)%09%(objecttype)%09%(objectname)%09%(*objecttype)%09%(*objectname)%09%(creatordate:unix)",
		"refs/tags/")
	if err != nil {
		return nil, err
	}
	var tags []Tag
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, "\t")
		if len(f) != 6 {
			continue
		}
		commit := ""
		switch {
		case f[1] == "commit":
			commit = f[2]
		case f[1] == "tag" && f[3] == "commit":
			commit = f[4]
		default: // a tag of a tree or blob, or a tag of a tag
			continue
		}
		created, _ := strconv.ParseInt(f[5], 10, 64)
		tags = append(tags, Tag{Name: f[0], Commit: commit, Created: created})
	}
	return tags, nil
}

// ReadFiles reads files at a commit (paths relative to the root) in one git
// process. A path that does not exist, is not a file, or is larger than
// maxSize is left out of the result.
func ReadFiles(ctx context.Context, repoPath, commit string, paths []string, maxSize int64) (map[string][]byte, error) {
	cmd := exec.CommandContext(ctx, "git", "--git-dir", repoPath, "cat-file", "--batch")
	var in bytes.Buffer
	for _, p := range paths {
		fmt.Fprintf(&in, "%s:%s\n", commit, p)
	}
	cmd.Stdin = &in
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	r := bufio.NewReader(stdout)
	var readErr error
	for _, p := range paths {
		header, err := r.ReadString('\n')
		if err != nil {
			readErr = fmt.Errorf("git cat-file: %w", err)
			break
		}
		// "<oid> <type> <size>" or "<name> missing" (or "ambiguous").
		f := strings.Fields(header)
		if len(f) != 3 {
			continue
		}
		size, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil {
			readErr = fmt.Errorf("git cat-file: bad header %q", header)
			break
		}
		body := make([]byte, size+1) // content and its trailing newline
		if _, err := io.ReadFull(r, body); err != nil {
			readErr = fmt.Errorf("git cat-file: %w", err)
			break
		}
		if f[1] == "blob" && size <= maxSize {
			out[p] = body[:size]
		}
	}
	_, _ = io.Copy(io.Discard, r)
	if err := cmd.Wait(); err != nil && readErr == nil {
		readErr = fmt.Errorf("git cat-file: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if readErr != nil {
		return nil, readErr
	}
	return out, nil
}
