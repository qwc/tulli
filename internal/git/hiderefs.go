package git

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// SetHiddenRefs makes the bare mirror at repoPath hide exactly refs from
// upload-pack (spec §6.4). A hidden ref is not advertised, and git refuses a
// `want` for its unadvertised objects, so the ref-level quarantine holds even
// against a client that knows the SHA — airtight when the bad commit stands
// alone (the reachable-from-clean case is Strategy B, deferred §6.5).
//
// tulli owns every bare mirror it creates, so it also owns the whole
// uploadpack.hideRefs multivar: the reconcile is a clear-then-add that makes the
// on-disk set match the argument exactly. It is idempotent and an empty refs
// slice clears the block (self-heal on un-quarantine).
//
// The staging namespace (StagingNamespace, spec §8.9) is always written first
// and is not part of the quarantine set: staged upstream updates must stay
// invisible whatever the verdicts say, so no reconcile can ever un-hide them.
func SetHiddenRefs(ctx context.Context, repoPath string, refs []string) error {
	if !isBareRepo(repoPath) {
		return fmt.Errorf("hideRefs: %s is not a bare mirror", repoPath)
	}
	want := []string{StagingNamespace}
	for _, ref := range refs {
		if strings.HasPrefix(ref, StagingNamespace) || slices.Contains(want, ref) {
			continue // already covered by the namespace entry, or listed
		}
		want = append(want, ref)
	}
	mu := configLock(repoPath)
	mu.Lock()
	defer mu.Unlock()
	cur, err := hiddenRefs(ctx, repoPath)
	if err != nil {
		return err
	}
	if slices.Equal(cur, want) {
		return nil // the common case: every sweep, nothing changed
	}
	// One atomic swap, never "clear, then add": between those two steps a
	// fetch would see no hideRefs at all and get every quarantined and staged
	// ref advertised.
	return rewriteConfig(ctx, repoPath, func(file string) error {
		if err := gitConfigFile(ctx, file, "--unset-all", "uploadpack.hideRefs"); err != nil {
			if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 5 { // 5 = key absent
				return err
			}
		}
		for _, ref := range want {
			if err := gitConfigFile(ctx, file, "--add", "uploadpack.hideRefs", ref); err != nil {
				return err
			}
		}
		return nil
	})
}

// configLocks serialises tulli's own writes to one mirror's config.
var configLocks sync.Map // repoPath → *sync.Mutex

func configLock(repoPath string) *sync.Mutex {
	mu, _ := configLocks.LoadOrStore(repoPath, &sync.Mutex{})
	return mu.(*sync.Mutex)
}

// hiddenRefs reads uploadpack.hideRefs in file order.
func hiddenRefs(ctx context.Context, repoPath string) ([]string, error) {
	out, err := exec.CommandContext(ctx, "git", "config", "--file", repoPath+"/config",
		"--get-all", "uploadpack.hideRefs").Output()
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 1 { // 1 = key absent
			return nil, fmt.Errorf("read hideRefs: %w", err)
		}
	}
	var refs []string
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			refs = append(refs, l)
		}
	}
	return refs, nil
}

const (
	lockWait  = 5 * time.Second
	lockStale = 2 * time.Minute
)

// rewriteConfig edits a copy of the mirror's config and swaps it in with one
// rename, under git's own lock file (config.lock), so git's writers and ours
// never interleave and a reader sees the old file or the new one.
func rewriteConfig(ctx context.Context, repoPath string, edit func(file string) error) error {
	cfg := filepath.Join(repoPath, "config")
	lock := cfg + ".lock"
	var lf *os.File
	deadline := time.Now().Add(lockWait)
	for {
		f, err := os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err == nil {
			lf = f
			break
		}
		if !errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("lock %s: %w", lock, err)
		}
		// A lock left by a crashed writer would block every reconcile, and
		// with it any new quarantine; git's writers hold it for milliseconds.
		if st, serr := os.Stat(lock); serr == nil && time.Since(st.ModTime()) > lockStale {
			_ = os.Remove(lock)
			continue
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("lock %s: still held after %s", lock, lockWait)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	locked := true
	defer func() {
		if locked {
			_ = os.Remove(lock)
		}
	}()

	orig, err := os.ReadFile(cfg)
	if err != nil {
		lf.Close()
		return err
	}
	tmp, err := os.CreateTemp(repoPath, "config.tulli-*")
	if err != nil {
		lf.Close()
		return err
	}
	defer os.Remove(tmp.Name())
	_, werr := tmp.Write(orig)
	if cerr := tmp.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		lf.Close()
		return werr
	}
	if err := edit(tmp.Name()); err != nil {
		lf.Close()
		return err
	}
	next, err := os.ReadFile(tmp.Name())
	if err != nil {
		lf.Close()
		return err
	}
	_, werr = lf.Write(next)
	if serr := lf.Sync(); werr == nil {
		werr = serr
	}
	if cerr := lf.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		return werr
	}
	if err := os.Rename(lock, cfg); err != nil {
		return err
	}
	locked = false
	return nil
}

func gitConfig(ctx context.Context, repoPath string, args ...string) error {
	return gitConfigFile(ctx, repoPath+"/config", args...)
}

func gitConfigFile(ctx context.Context, file string, args ...string) error {
	full := append([]string{"config", "--file", file}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	if err := cmd.Run(); err != nil {
		if _, ok := err.(*exec.ExitError); ok {
			return err // preserve exit code (callers inspect it, e.g. 5 = key absent)
		}
		return fmt.Errorf("git config %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return nil
}
