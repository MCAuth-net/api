-- +goose up
ALTER TABLE oauth_authorizations
ADD COLUMN scopes varchar[] NOT NULL DEFAULT '{}';

UPDATE oauth_authorizations a
SET scopes = COALESCE(
    (
        SELECT ARRAY_AGG(DISTINCT s2.scope ORDER BY s2.scope)
        FROM oauth_sessions s
        JOIN oauth_session_scopes s2 ON s2.session_id = s.id
        WHERE s.oauth_id = a.oauth_id
          AND s.account_id = a.account_id
    ),
    '{}'::varchar[]
);

-- +goose down
ALTER TABLE oauth_authorizations DROP COLUMN IF EXISTS scopes;
