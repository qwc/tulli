package core

import "time"

// Staged refresh (spec §8.9): domain types shared by the store, the refresher
// in internal/mirror and the web API.

// RefUpdate kinds (how upstream moved a ref relative to what tulli serves).
const (
	RefCreate      = "CREATE"
	RefFastForward = "FAST_FORWARD"
	RefForce       = "FORCE"
	RefTagMove     = "TAG_MOVE"
	RefDelete      = "DELETE"
)

// RefUpdate states. STAGED and HELD are open (at most one per ref); the rest are
// final.
const (
	UpdateStaged     = "STAGED"     // waiting for scans + cooldown
	UpdateHeld       = "HELD"       // needs a human (moved tag, §8.9 rule 3)
	UpdatePromoted   = "PROMOTED"   // served
	UpdateSuperseded = "SUPERSEDED" // replaced by a newer upstream change
	UpdateRejected   = "REJECTED"   // a human said no
)

// RefUpdate scan states.
const (
	ScanPending  = "PENDING"
	ScanClean    = "CLEAN"
	ScanFindings = "FINDINGS"
)

// RefUpdate is one upstream ref movement tulli has seen (a ref_updates row).
// Ref is the served name. OldSHA is empty for a new ref, NewSHA is empty for a
// deletion. DecidedBy is 0 for automatic decisions.
type RefUpdate struct {
	ID          int64
	RepoID      int64
	Ref         string
	OldSHA      string
	NewSHA      string
	Kind        string
	FirstSeenAt time.Time
	ScanState   string
	State       string
	PromoteNow  bool
	DecidedBy   int64
	DecidedAt   time.Time // zero = undecided
	Reason      string
}

// Open reports whether the update still waits for promotion or a human.
func (u RefUpdate) Open() bool { return u.State == UpdateStaged || u.State == UpdateHeld }

// InitialRefUpdateState is the §8.9 entry state of a new update: a moved tag is
// held for triage (rule 3), and a deletion has nothing to scan.
func InitialRefUpdateState(kind, newSHA string) (state, scan string) {
	state, scan = UpdateStaged, ScanPending
	if kind == RefTagMove {
		state = UpdateHeld
	}
	if newSHA == "" {
		scan = ScanClean
	}
	return state, scan
}

// RefreshCandidate is a live repo with what the refresher needs to decide
// whether it is due. Zero times mean "never".
type RefreshCandidate struct {
	RepoInfo
	FirstSeen        time.Time
	LastRefreshed    time.Time
	LastPulled       time.Time
	RefreshRequested time.Time
	// Cooldown overrides the global cooldown for this repo (nil = default).
	Cooldown *time.Duration
}
