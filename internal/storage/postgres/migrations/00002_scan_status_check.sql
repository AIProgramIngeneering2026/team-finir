-- +goose Up
ALTER TABLE scans ADD CONSTRAINT scans_status_valid CHECK (
    status IN ('created', 'parsing', 'querying', 'enriching', 'done', 'partial', 'failed', 'cancelled')
);

-- +goose Down
ALTER TABLE scans DROP CONSTRAINT scans_status_valid;
