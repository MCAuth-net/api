-- +goose up
CREATE TABLE oauth_authorizations (
    oauth_id bigint REFERENCES oauth(id) ON DELETE CASCADE NOT NULL,
    account_id bigint REFERENCES accounts(id) ON DELETE CASCADE NOT NULL,
    created timestamptz NOT NULL DEFAULT NOW(),
    PRIMARY KEY (oauth_id, account_id)
);

CREATE INDEX oauth_authorizations_account_id_idx
    ON oauth_authorizations (account_id);

INSERT INTO oauth_authorizations (oauth_id, account_id, created)
SELECT oauth_id, account_id, MAX(created)
FROM oauth_sessions
GROUP BY oauth_id, account_id;

-- +goose down
DROP TABLE IF EXISTS
    oauth_authorizations
CASCADE;
