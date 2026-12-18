package mirror

import (
	"testing"
	"time"
)

// A promoted tag changes which releases the own-CVE check looks at (§8.10),
// so it asks for one; a branch-only promotion goes through the deep lane.
func TestRefresher_PromotedTagTriggersOwnCheck(t *testing.T) {
	e := newRefreshEnv(t)
	own := &countEnqueuer{}
	e.r.WithOwnCheck(own)

	e.commit("two")
	e.refresh()
	e.now = e.now.Add(73 * time.Hour)
	e.r.Sweep(e.ctx)
	if own.n != 0 || e.deep.n != 1 {
		t.Fatalf("after a branch promotion: own checks %d, deep scans %d; want 0 and 1", own.n, e.deep.n)
	}

	e.git("tag", "v2")
	e.refresh()
	e.now = e.now.Add(73 * time.Hour)
	e.r.Sweep(e.ctx)
	if own.n != 1 || e.deep.n != 1 {
		t.Fatalf("after a tag promotion: own checks %d, deep scans %d; want 1 and 1", own.n, e.deep.n)
	}
}
