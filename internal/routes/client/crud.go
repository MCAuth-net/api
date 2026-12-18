package client

import (
	"MCAuth-api/internal/database"
	"MCAuth-api/internal/helpers"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"git.jgj52.dev/JGJ52/apiutil"
	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

func isValidPrivacyPolicy(value string) bool {
	if strings.ContainsAny(value, " \t\r\n") {
		return false
	}

	parsed, err := url.ParseRequestURI(value)
	if err != nil {
		return false
	}

	return (parsed.Scheme == "http" || parsed.Scheme == "https") && parsed.Hostname() != ""
}

type CreateClientRequest struct {
	Name          string `json:"name"`
	Description   string `json:"description"`
	PrivacyPolicy string `json:"privacy_policy"`
}

func CreateClient(c fiber.Ctx, account helpers.AuthedAccount, queries *database.Queries) error {
	body, err := apiutil.ParseBody[CreateClientRequest](c)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	if body.Name == "" {
		return helpers.WrongBody(c)
	}

	if body.PrivacyPolicy != "" && !isValidPrivacyPolicy(body.PrivacyPolicy) {
		return helpers.SendError(c, http.StatusBadRequest, "Invalid privacy policy URL")
	}

	ctx, cancel := apiutil.GetContext()
	defer cancel()

	token, err := helpers.GenerateToken()
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	id, err := queries.CreateOAuth(ctx, database.CreateOAuthParams{
		Name: pgtype.Text{
			String: body.Name,
			Valid:  true,
		},
		Description: pgtype.Text{
			String: body.Description,
			Valid:  true,
		},
		Secret: helpers.SHA256(token),
		Owner:  account.Account.ID,
		PrivacyPolicy: pgtype.Text{
			String: body.PrivacyPolicy,
			Valid:  body.PrivacyPolicy != "",
		},
	})
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	return c.JSON(fiber.Map{
		"id":     id,
		"secret": token,
	})
}

type ReadClientRequest struct {
	ID int64 `query:"id"`
}

func ReadClient(c fiber.Ctx, queries *database.Queries) error {
	query, err := apiutil.ParseQueries[ReadClientRequest](c)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	if query.ID == 0 {
		return helpers.WrongBody(c)
	}

	ctx, cancel := apiutil.GetContext()
	defer cancel()

	client, err := queries.GetOAuth(ctx, query.ID)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	var accountID int64
	if authed, ok := c.Locals(helpers.AccountKey).(helpers.AuthedAccount); ok {
		accountID = authed.Account.ID
	} else {
		token := c.Get(fiber.HeaderAuthorization)
		if token == "" {
			token = c.Cookies("session")
		}
		if token != "" {
			account, err := queries.GetAccountFromSessionToken(ctx, token)
			if err == nil {
				if account.Expires.Valid && time.Now().Before(account.Expires.Time) {
					accountID = account.ID
				}
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return apiutil.HandleError(c, err)
			}
		}
	}

	var authorizedAt int64
	scopes := []string{}
	var usedBy int64

	if accountID != 0 {
		authorized, err := queries.GetAuthorizedOAuth(ctx, database.GetAuthorizedOAuthParams{
			AccountID: accountID,
			OauthID:   client.ID,
		})
		if err != nil {
			if !errors.Is(err, pgx.ErrNoRows) {
				return apiutil.HandleError(c, err)
			}

			usedBy, err = queries.HowManyOAuthAuthorizations(ctx, client.ID)
			if err != nil {
				return apiutil.HandleError(c, err)
			}
		} else {
			usedBy = authorized.UsedBy
			if authorized.AuthorizedAt.Valid {
				authorizedAt = authorized.AuthorizedAt.Time.Unix()
			}
			if authorized.Scopes != nil {
				scopes = authorized.Scopes
			}
		}
	} else {
		usedBy, err = queries.HowManyOAuthAuthorizations(ctx, client.ID)
		if err != nil {
			return apiutil.HandleError(c, err)
		}
	}

	return c.JSON(fiber.Map{
		"id":             client.ID,
		"name":           client.Name.String,
		"description":    client.Description.String,
		"authorized_at":  authorizedAt,
		"used_by":        usedBy,
		"privacy_policy": client.PrivacyPolicy,
		"scopes":         scopes,
		"redirect_uris":  client.RedirectUris,
		"owner":          client.Owner,
		"created":        client.Created,
	})
}

type ReadPfpQueries struct {
	ID int64 `json:"id"`
}

func ReadPfp(c fiber.Ctx, queries *database.Queries) error {
	query, err := apiutil.ParseQueries[ReadPfpQueries](c)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	ctx, cancel := apiutil.GetContext()
	defer cancel()

	pfp, err := queries.GetOAuthPfp(ctx, query.ID)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	c.Set("Content-Type", pfp.Mime)
	return c.Send(pfp.Pfp)
}

type NullableString struct {
	Set   bool
	Value *string
}

func (s *NullableString) UnmarshalJSON(data []byte) error {
	s.Set = true
	if string(data) == "null" {
		s.Value = nil
		return nil
	}

	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	s.Value = &value
	return nil
}

type UpdateClientRequest struct {
	ID            int64          `json:"id"`
	Name          string         `json:"name"`
	Description   string         `json:"description"`
	RedirectURI   []string       `json:"redirect_uris"`
	PrivacyPolicy NullableString `json:"privacy_policy"`
}

func UpdateClient(c fiber.Ctx, account helpers.AuthedAccount, queries *database.Queries) error {
	body, err := apiutil.ParseBody[UpdateClientRequest](c)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	if body.ID == 0 {
		return helpers.WrongBody(c)
	}

	if body.PrivacyPolicy.Set && body.PrivacyPolicy.Value != nil && *body.PrivacyPolicy.Value != "" && !isValidPrivacyPolicy(*body.PrivacyPolicy.Value) {
		return helpers.SendError(c, http.StatusBadRequest, "Invalid privacy policy URL")
	}

	ctx, cancel := apiutil.GetContext()
	defer cancel()

	client, err := queries.GetOAuthWithOwner(ctx, database.GetOAuthWithOwnerParams{
		ID:    body.ID,
		Owner: account.Account.ID,
	})
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	name := body.Name
	if name == "" {
		name = client.Name.String
	}
	description := body.Description
	if description == "" {
		description = client.Description.String
	}
	redirectURIs := body.RedirectURI
	if redirectURIs == nil {
		redirectURIs = client.RedirectUris
	}
	privacyPolicy := client.PrivacyPolicy
	if body.PrivacyPolicy.Set {
		if body.PrivacyPolicy.Value == nil || *body.PrivacyPolicy.Value == "" {
			privacyPolicy = pgtype.Text{}
		} else {
			privacyPolicy = pgtype.Text{
				String: *body.PrivacyPolicy.Value,
				Valid:  true,
			}
		}
	}

	_, err = queries.UpdateOAuth(ctx, database.UpdateOAuthParams{
		ID: client.ID,
		Name: pgtype.Text{
			String: name,
			Valid:  true,
		},
		Description: pgtype.Text{
			String: description,
			Valid:  true,
		},
		RedirectUris:  redirectURIs,
		PrivacyPolicy: privacyPolicy,
	})
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	return helpers.SendNoError(c)
}

func UpdatePfp(c fiber.Ctx, account helpers.AuthedAccount, queries *database.Queries) error {
	id, err := strconv.ParseInt(c.FormValue("id"), 10, 64)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	ctx, cancel := apiutil.GetContext()
	defer cancel()

	client, err := queries.GetOAuthWithOwner(ctx, database.GetOAuthWithOwnerParams{
		ID:    id,
		Owner: account.Account.ID,
	})
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	file, err := c.FormFile("pfp")
	if err != nil {
		return helpers.WrongBody(c)
	}

	if file.Size > 1048576 {
		return helpers.SendError(c, 413, "File too large")
	}

	open, err := file.Open()
	if err != nil {
		return apiutil.HandleError(c, err)
	}
	defer open.Close()

	bytes, err := io.ReadAll(open)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	mime := http.DetectContentType(bytes)
	if !strings.HasPrefix(mime, "image/") {
		return helpers.WrongBody(c)
	}

	_, err = queries.ChangeOAuthPfp(ctx, database.ChangeOAuthPfpParams{
		OauthID: client.ID,
		Pfp:     bytes,
		Mime:    mime,
	})
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	return helpers.SendNoError(c)
}

type DeleteClientRequest struct {
	ID int64 `json:"id"`
}

func DeleteClient(c fiber.Ctx, account helpers.AuthedAccount, queries *database.Queries) error {
	body, err := apiutil.ParseBody[DeleteClientRequest](c)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	if body.ID == 0 {
		return helpers.WrongBody(c)
	}

	ctx, cancel := apiutil.GetContext()
	defer cancel()

	_, err = queries.DeleteOAuthWithOwner(ctx, database.DeleteOAuthWithOwnerParams{
		ID:    body.ID,
		Owner: account.Account.ID,
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return helpers.WrongBody(c)
		}
		return apiutil.HandleError(c, err)
	}

	return helpers.SendNoError(c)
}
