-- +goose Up
-- The retention sweep deletes access events by age (spec §5.9).
CREATE INDEX idx_access_ts ON access_events(ts);

-- +goose Down
DROP INDEX IF EXISTS idx_access_ts;
