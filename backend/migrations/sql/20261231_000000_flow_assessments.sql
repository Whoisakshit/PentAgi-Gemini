-- +goose Up
-- Optional PostgreSQL persistence schema for structured Vulnix flow assessments (R13).
-- Replaces/mirrors per-flow JSON files ($DATA_DIR/evidence/flow-<id>.json) for
-- multi-replica deployments and strict transactional updates.

CREATE TABLE IF NOT EXISTS flow_assessments (
    flow_id BIGINT PRIMARY KEY REFERENCES flows(id) ON DELETE CASCADE,
    user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_flow_assessments_user_id ON flow_assessments(user_id);

-- +goose Down
DROP TABLE IF EXISTS flow_assessments;
