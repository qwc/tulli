package access

import (
	"context"
	"log/slog"

	"codeberg.org/qwc/tulli/internal/logging"
)

// ApplySync replaces userID's memberships from source with teamIDs and
// audits a change (team-membership-sync). Callers treat an error as a
// failed sign-in or sync: a membership that should have gone must not
// survive silently.
func ApplySync(ctx context.Context, st SyncStore, log *slog.Logger, userID int64, source string, teamIDs []int64) error {
	added, removed, err := st.SetSyncedTeams(ctx, userID, source, teamIDs)
	if err != nil {
		return err
	}
	if len(added)+len(removed) > 0 {
		logging.Audit(ctx, log, "team-membership-sync", logging.Success,
			"user.name", source, "target.user.id", userID, "tulli.team.source", source,
			"tulli.team.added", added, "tulli.team.removed", removed)
	}
	return nil
}
