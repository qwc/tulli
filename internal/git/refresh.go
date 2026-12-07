package git

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
)

// Staged refresh (spec §8.9): tulli fetches upstream into a hidden namespace and
// only later moves the served refs. These are the git primitives for it; the
// scheduling, cooldown and promotion rules live in internal/mirror.
const (
	// StagingNamespace is always in uploadpack.hideRefs (SetHiddenRefs), so
	// nothing under it is advertised, and git refuses wants for its objects.
	StagingNamespace = "refs/tulli/"
	// IncomingPrefix holds the latest upstream state: refs/heads/x is staged as
	// refs/tulli/incoming/heads/x, refs/tags/v1 as refs/tulli/incoming/tags/v1.
	IncomingPrefix = StagingNamespace + "incoming/"
)

// RefChangeKind classifies how upstream moved a ref, relative to what tulli serves.
type RefChangeKind string

const (
	ChangeCreate      RefChangeKind = "CREATE"
	ChangeFastForward RefChangeKind = "FAST_FORWARD"
	ChangeForce       RefChangeKind = "FORCE"
	ChangeTagMove     RefChangeKind = "TAG_MOVE"
	ChangeDelete      RefChangeKind = "DELETE"
)

// RefChange is one difference between a served ref and its staged upstream
// counterpart. Ref is the served name (refs/heads/… or refs/tags/…). OldSHA is
// empty for a CREATE, NewSHA is empty for a DELETE.
type RefChange struct {
	Ref    string
	OldSHA string
	NewSHA string
	Kind   RefChangeKind
}

// IncomingRef maps a served ref name to its staging name.
func IncomingRef(served string) string {
	return IncomingPrefix + strings.TrimPrefix(served, "refs/")
}

// ServedRef maps a staging ref name back to its served name ("" if ref is not
// under IncomingPrefix).
func ServedRef(incoming string) string {
	rest, ok := strings.CutPrefix(incoming, IncomingPrefix)
	if !ok {
		return ""
	}
	return "refs/" + rest
}

// FetchIncoming refreshes the mirror's staging namespace from upstream. Only
// refs/heads/* and refs/tags/* are fetched (the same set a --bare clone serves,
// see gitCloneMirror), each into IncomingPrefix, and --prune drops staging refs
// that upstream deleted. Served refs are never touched.
//
// Before fetching it makes sure the staging namespace is hidden, so a mirror
// that has never been reconciled can't leak staged refs for a moment.
func FetchIncoming(ctx context.Context, repoPath, upstream string) error {
	if !isBareRepo(repoPath) {
		return fmt.Errorf("fetch incoming: %s is not a bare mirror", repoPath)
	}
	if err := ensureStagingHidden(ctx, repoPath); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "git", "--git-dir", repoPath, "fetch",
		"--quiet", "--prune", "--no-tags", "--no-write-fetch-head", upstream,
		"+refs/heads/*:"+IncomingPrefix+"heads/*",
		"+refs/tags/*:"+IncomingPrefix+"tags/*")
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("fetch %s: %w: %s", upstream, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// ensureStagingHidden adds StagingNamespace to uploadpack.hideRefs if it is
// missing, leaving any quarantine entries alone.
func ensureStagingHidden(ctx context.Context, repoPath string) error {
	out, err := exec.CommandContext(ctx, "git", "config", "--file", repoPath+"/config",
		"--get-all", "uploadpack.hideRefs").Output()
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 1 { // 1 = key absent
			return fmt.Errorf("read hideRefs: %w", err)
		}
	}
	for _, l := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(l) == StagingNamespace {
			return nil
		}
	}
	return gitConfig(ctx, repoPath, "--add", "uploadpack.hideRefs", StagingNamespace)
}

// DiffIncoming compares the served refs with the staged upstream state and
// returns every difference, sorted by ref. Call it after a successful
// FetchIncoming: before the first fetch the staging namespace is empty and every
// served ref would look deleted.
//
// Classification: a ref only in staging is a CREATE, a ref only served is a
// DELETE. A tag that points elsewhere is a TAG_MOVE (held for triage, §8.9 rule
// 3). A branch is a FAST_FORWARD when the served tip is an ancestor of the new
// one, otherwise a FORCE.
func DiffIncoming(ctx context.Context, repoPath string) ([]RefChange, error) {
	out, err := runGit(ctx, repoPath, "for-each-ref", "--format=%(objectname) %(refname)",
		"refs/heads/", "refs/tags/", IncomingPrefix)
	if err != nil {
		return nil, err
	}
	served := map[string]string{}
	incoming := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		sha, ref, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		if s := ServedRef(ref); s != "" {
			incoming[s] = sha
		} else if strings.HasPrefix(ref, "refs/heads/") || strings.HasPrefix(ref, "refs/tags/") {
			served[ref] = sha
		}
	}

	var changes []RefChange
	for ref, newSHA := range incoming {
		oldSHA, ok := served[ref]
		switch {
		case !ok:
			changes = append(changes, RefChange{Ref: ref, NewSHA: newSHA, Kind: ChangeCreate})
		case oldSHA == newSHA:
			// unchanged
		case strings.HasPrefix(ref, "refs/tags/"):
			changes = append(changes, RefChange{Ref: ref, OldSHA: oldSHA, NewSHA: newSHA, Kind: ChangeTagMove})
		default:
			ff, err := isAncestor(ctx, repoPath, oldSHA, newSHA)
			if err != nil {
				return nil, err
			}
			kind := ChangeForce
			if ff {
				kind = ChangeFastForward
			}
			changes = append(changes, RefChange{Ref: ref, OldSHA: oldSHA, NewSHA: newSHA, Kind: kind})
		}
	}
	for ref, oldSHA := range served {
		if _, ok := incoming[ref]; !ok {
			changes = append(changes, RefChange{Ref: ref, OldSHA: oldSHA, Kind: ChangeDelete})
		}
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Ref < changes[j].Ref })
	return changes, nil
}

// isAncestor reports whether a is an ancestor of b (merge-base --is-ancestor:
// exit 0 = yes, 1 = no, anything else is an error).
func isAncestor(ctx context.Context, repoPath, a, b string) (bool, error) {
	cmd := exec.CommandContext(ctx, "git", "--git-dir", repoPath, "merge-base", "--is-ancestor", a, b)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err == nil {
		return true, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 1 {
		return false, nil
	}
	return false, fmt.Errorf("merge-base --is-ancestor %s %s: %w: %s", a, b, err, strings.TrimSpace(stderr.String()))
}

// ErrRefMoved means the served ref no longer has the value a promotion expected
// (compare-and-swap failed), e.g. a concurrent promotion or a manual change.
var ErrRefMoved = errors.New("served ref moved since the update was staged")

// PromoteRef applies one staged change to the served refs, atomically and only
// if the served ref still has the expected old value: create it (OldSHA empty →
// must not exist), move it, or delete it (NewSHA empty). Objects are already in
// the mirror (FetchIncoming), so this only moves a pointer. A failed
// compare-and-swap returns ErrRefMoved.
func PromoteRef(ctx context.Context, repoPath string, c RefChange) error {
	if !strings.HasPrefix(c.Ref, "refs/heads/") && !strings.HasPrefix(c.Ref, "refs/tags/") {
		return fmt.Errorf("promote: refusing non-served ref %q", c.Ref)
	}
	var args []string
	switch {
	case c.NewSHA == "" && c.OldSHA == "":
		return fmt.Errorf("promote %s: neither old nor new value", c.Ref)
	case c.NewSHA == "":
		args = []string{"update-ref", "-d", c.Ref, c.OldSHA}
	default:
		args = []string{"update-ref", c.Ref, c.NewSHA, c.OldSHA} // "" old = must not exist
	}
	cmd := exec.CommandContext(ctx, "git", append([]string{"--git-dir", repoPath}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if strings.Contains(msg, "cannot lock ref") || strings.Contains(msg, "but expected") ||
			strings.Contains(msg, "reference already exists") || strings.Contains(msg, "unable to resolve reference") {
			return fmt.Errorf("%w: %s: %s", ErrRefMoved, c.Ref, msg)
		}
		return fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, msg)
	}
	return nil
}
