-- name: CreateOAuth :one
INSERT INTO oauth (name, description, secret, owner)
VALUES (
    $1,
    $2,
    $3,
    $4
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

-- name: GetOAuthSession :one
SELECT * FROM oauth_sessions WHERE token = $1;

-- name: GetScopes :many
SELECT * FROM scopes WHERE name = ANY($1::varchar[]);

-- name: GetOAuthSessionScopes :many
SELECT scope FROM oauth_session_scopes WHERE session_id = $1;

-- name: UpdateOAuth :execrows
UPDATE oauth SET name = $2, description = $3, redirect_uris = $4 WHERE id = $1;

-- name: UpdateOAuthSecretWithOwner :execrows
UPDATE oauth SET secret = $3 WHERE id = $1 AND owner = $2;

-- name: DeleteOAuthWithOwner :execrows
DELETE FROM oauth WHERE id = $1 AND owner = $2;

-- name: RemoveOAuthSession :execrows
DELETE FROM oauth_sessions WHERE token = $1;

-- name: HowManyOAuthSessions :one
SELECT COUNT(*) FROM oauth_sessions WHERE oauth_id = $1;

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