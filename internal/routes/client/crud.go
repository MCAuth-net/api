package client

import (
	"MCAuth-api/internal/database"
	"MCAuth-api/internal/helpers"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"git.jgj52.dev/JGJ52/apiutil"
	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

type CreateClientRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

func CreateClient(c fiber.Ctx, account helpers.AuthedAccount, queries *database.Queries) error {
	body, err := apiutil.ParseBody[CreateClientRequest](c)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	if body.Name == "" {
		return helpers.WrongBody(c)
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

func ReadClient(c fiber.Ctx, account helpers.AuthedAccount, queries *database.Queries) error {
	body, err := apiutil.ParseQueries[ReadClientRequest](c)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	if body.ID == 0 {
		return helpers.WrongBody(c)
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

	sessions, err := queries.HowManyOAuthSessions(ctx, client.ID)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	return c.JSON(fiber.Map{
		"id":            client.ID,
		"name":          client.Name,
		"description":   client.Description,
		"redirect_uris": client.RedirectUris,
		"owner":         client.Owner,
		"created":       client.Created,
		"used_by":       sessions,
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

type UpdateClientRequest struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	RedirectURI []string `json:"redirect_uris"`
}

func UpdateClient(c fiber.Ctx, account helpers.AuthedAccount, queries *database.Queries) error {
	body, err := apiutil.ParseBody[UpdateClientRequest](c)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	if body.ID == 0 {
		return helpers.WrongBody(c)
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
		RedirectUris: redirectURIs,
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
