-- name: CreateOAuth :one
INSERT INTO oauth (name, description, secret, owner, privacy_policy)
VALUES (
    $1,
    $2,
    $3,
    $4,
    $5
)
RETURNING id;

-- name: CreateOAuthSession :one
INSERT INTO oauth_sessions (oauth_id, account_id, token)
VALUES (
    $1,
    $2,
    $3
)
RETURNING id;

-- name: CreateOAuthAuthorization :execrows
INSERT INTO oauth_authorizations (oauth_id, account_id)
VALUES ($1, $2)
ON CONFLICT (oauth_id, account_id)
DO UPDATE SET created = NOW();

-- name: AddOAuthSessionScopes :copyfrom
INSERT INTO oauth_session_scopes (session_id, scope)
VALUES ($1, $2);

-- name: GetOAuth :one
SELECT * FROM oauth WHERE id = $1;

-- name: GetOAuthFromSecret :one
SELECT * FROM oauth WHERE secret = $1;

-- name: GetOAuthWithOwner :one
SELECT * FROM oauth WHERE id = $1 AND owner = $2;

-- name: GetOAuths :many
SELECT * FROM oauth WHERE owner = $1;

-- name: GetAuthorizedOAuths :many
SELECT
    o.id,
    o.name,
    o.description,
    a.created AS authorized_at,
    (
        SELECT COUNT(*)
        FROM oauth_authorizations a2
        WHERE a2.oauth_id = o.id
          AND a2.account_id != $1
    ) AS used_by,
    o.privacy_policy,
    ARRAY(
        SELECT DISTINCT s2.scope
        FROM oauth_sessions s
        JOIN oauth_session_scopes s2 ON s2.session_id = s.id
        WHERE s.oauth_id = o.id
          AND s.account_id = $1
        ORDER BY s2.scope
    )::varchar[] AS scopes
FROM oauth_authorizations a
JOIN oauth o ON o.id = a.oauth_id
WHERE a.account_id = $1
ORDER BY a.created DESC;

-- name: GetAuthorizedOAuth :one
SELECT
    o.id,
    o.name,
    o.description,
    a.created AS authorized_at,
    (
        SELECT COUNT(*)
        FROM oauth_authorizations a2
        WHERE a2.oauth_id = o.id
          AND a2.account_id != $1
    ) AS used_by,
    o.privacy_policy,
    ARRAY(
        SELECT DISTINCT s2.scope
        FROM oauth_sessions s
        JOIN oauth_session_scopes s2 ON s2.session_id = s.id
        WHERE s.oauth_id = o.id
          AND s.account_id = $1
        ORDER BY s2.scope
    )::varchar[] AS scopes
FROM oauth_authorizations a
JOIN oauth o ON o.id = a.oauth_id
WHERE a.oauth_id = $2
  AND a.account_id = $1;

-- name: GetOAuthSession :one
SELECT * FROM oauth_sessions WHERE token = $1;

-- name: GetScopes :many
SELECT * FROM scopes WHERE name = ANY($1::varchar[]);

-- name: GetOAuthSessionScopes :many
SELECT scope FROM oauth_session_scopes WHERE session_id = $1;

-- name: UpdateOAuth :execrows
UPDATE oauth SET name = $2, description = $3, redirect_uris = $4, privacy_policy = $5 WHERE id = $1;

-- name: UpdateOAuthSecretWithOwner :execrows
UPDATE oauth SET secret = $3 WHERE id = $1 AND owner = $2;

-- name: DeleteOAuthWithOwner :execrows
DELETE FROM oauth WHERE id = $1 AND owner = $2;

-- name: RemoveOAuthSession :execrows
DELETE FROM oauth_sessions WHERE token = $1;

-- name: HowManyOAuthSessions :one
SELECT COUNT(*) FROM oauth_sessions WHERE oauth_id = $1;

-- name: HowManyOAuthAuthorizations :one
SELECT COUNT(*) FROM oauth_authorizations WHERE oauth_id = $1;

-- name: ChangeOAuthPfp :execrows
INSERT INTO oauth_pfps (oauth_id, pfp, mime)
VALUES (
    $1,
    $2,
    $3
)
ON CONFLICT (oauth_id)
DO UPDATE SET pfp = excluded.pfp, mime = excluded.mime;

-- name: GetOAuthPfp :one
SELECT pfp, mime FROM oauth_pfps WHERE oauth_id = $1;