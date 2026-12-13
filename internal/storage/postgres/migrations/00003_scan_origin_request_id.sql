-- +goose Up
ALTER TABLE scans ADD COLUMN origin_request_id TEXT NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE scans DROP COLUMN origin_request_id;
