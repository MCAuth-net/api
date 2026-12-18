-- +goose up
ALTER TABLE oauth ADD COLUMN privacy_policy varchar;

-- +goose down
ALTER TABLE oauth DROP COLUMN IF EXISTS privacy_policy;
