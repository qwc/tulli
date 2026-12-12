package scan

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Masked snippets (spec §6.6): a reviewer decides faster with the lines around
// a secret finding in front of them: a doc string, a placeholder or a test
// fixture is obvious at a glance. The snippet is built at scan time from the
// mirror, with every occurrence of the secret replaced, so the database and
// the UI never hold the secret itself.

// BlobReader returns the content of file at commit in the bare repo.
type BlobReader func(ctx context.Context, repoPath, commit, file string) ([]byte, error)

const (
	snippetContext  = 2       // lines before and after the finding
	snippetMaxLines = 12      // a long multi-line secret is cut here
	snippetMaxLine  = 160     // characters per line
	snippetMaxBlob  = 1 << 20 // larger files get no snippet
)

// gitBlob reads a blob with git cat-file, refusing large files.
func gitBlob(ctx context.Context, repoPath, commit, file string) ([]byte, error) {
	obj := commit + ":" + file
	size, err := exec.CommandContext(ctx, "git", "-C", repoPath, "cat-file", "-s", obj).Output()
	if err != nil {
		return nil, fmt.Errorf("cat-file -s: %w", err)
	}
	if n, err := strconv.Atoi(strings.TrimSpace(string(size))); err != nil || n > snippetMaxBlob {
		return nil, fmt.Errorf("blob too large for a snippet (%s bytes)", strings.TrimSpace(string(size)))
	}
	return exec.CommandContext(ctx, "git", "-C", repoPath, "cat-file", "blob", obj).Output()
}

// maskSecret shows only a short prefix, enough to recognise a token type
// (ghp_, AKIA, xoxb-): at most 4 characters, and never more than a quarter of
// the secret.
func maskSecret(secret string) string {
	keep := min(4, utf8.RuneCountInString(secret)/4)
	return string([]rune(secret)[:keep]) + "•••••••• (masked)"
}

// buildSnippet returns the masked lines around r, or "" when there is nothing
// safe to show: no secret to mask, an unreadable or binary file, or a line
// range outside the file.
func buildSnippet(ctx context.Context, read BlobReader, repoPath string, r gitleaksReport) string {
	if r.Secret == "" || r.StartLine < 1 || r.Commit == "" || r.File == "" {
		return ""
	}
	blob, err := read(ctx, repoPath, r.Commit, r.File)
	if err != nil || bytes.IndexByte(blob, 0) >= 0 || !utf8.Valid(blob) {
		return ""
	}
	// Mask before splitting, so a secret spanning lines (a private key) is
	// replaced as a whole.
	text := strings.ReplaceAll(string(blob), r.Secret, maskSecret(r.Secret))
	if strings.Contains(text, r.Secret) { // cannot happen; belt and braces
		return ""
	}
	lines := strings.Split(text, "\n")
	end := max(r.EndLine, r.StartLine)
	// Masking a multi-line secret removes lines; shrink the window with it.
	end -= strings.Count(r.Secret, "\n")
	from, to := r.StartLine-snippetContext, end+snippetContext
	from, to = max(from, 1), min(to, len(lines))
	if from > len(lines) || from > to {
		return ""
	}
	if to-from+1 > snippetMaxLines {
		to = from + snippetMaxLines - 1
	}
	var b strings.Builder
	width := len(strconv.Itoa(to))
	for n := from; n <= to; n++ {
		line := strings.TrimRight(lines[n-1], "\r")
		if utf8.RuneCountInString(line) > snippetMaxLine {
			line = string([]rune(line)[:snippetMaxLine]) + "…"
		}
		marker := " "
		if n >= r.StartLine && n <= end {
			marker = ">"
		}
		fmt.Fprintf(&b, "%s%*d  %s\n", marker, width, n, line)
	}
	return strings.TrimRight(b.String(), "\n")
}
