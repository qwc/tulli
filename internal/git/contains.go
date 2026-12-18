package git

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// RefsContaining returns the branch and tag refs in the bare mirror that reach
// commit (spec §8.1: `git for-each-ref --contains`). This is how a
// commit-attributed finding (gitleaks) is mapped to the ref(s) it quarantines —
// and attributing a secret to every ref that contains its commit is exactly
// right, because the blob is cloneable from all of them (§6.7 reachability).
//
// Staging refs (IncomingPrefix, §8.9) are included: a secret in a staged update's
// new commits is attributed to its staging ref, which holds the update back from
// promotion until the finding is waived.
func RefsContaining(ctx context.Context, repoPath, commit string) ([]string, error) {
	cmd := exec.CommandContext(ctx, "git", "--git-dir", repoPath,
		"for-each-ref", "--contains", commit, "--format=%(refname)",
		"refs/heads/", "refs/tags/", IncomingPrefix)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("for-each-ref --contains %s: %w: %s", commit, err, strings.TrimSpace(stderr.String()))
	}
	var refs []string
	for _, line := range strings.Split(strings.TrimSpace(stdout.String()), "\n") {
		if line != "" {
			refs = append(refs, line)
		}
	}
	return refs, nil
}

// IsAncestor reports whether commit a is reachable from b (b contains a;
// a == b counts). An object the mirror does not have is not an error: the
// answer is no.
func IsAncestor(ctx context.Context, repoPath, a, b string) (bool, error) {
	cmd := exec.CommandContext(ctx, "git", "--git-dir", repoPath, "merge-base", "--is-ancestor", a, b)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return true, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		switch {
		case ee.ExitCode() == 1:
			return false, nil
		case strings.Contains(stderr.String(), "Not a valid"): // unknown object
			return false, nil
		}
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	return false, fmt.Errorf("merge-base --is-ancestor %s %s: %w: %s", a, b, err, strings.TrimSpace(stderr.String()))
}
