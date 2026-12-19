package client

import (
	"MCAuth-api/internal/database"
	"MCAuth-api/internal/helpers"

	"git.jgj52.dev/JGJ52/apiutil"
	"github.com/gofiber/fiber/v3"
)

type DeauthorizeClientRequest struct {
	ID int64 `json:"id"`
}

func DeauthorizeClient(c fiber.Ctx, account helpers.AuthedAccount, queries *database.Queries) error {
	body, err := apiutil.ParseBody[DeauthorizeClientRequest](c)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	if body.ID == 0 {
		return helpers.WrongBody(c)
	}

	ctx, cancel := apiutil.GetContext()
	defer cancel()

	_, err = queries.DeleteOAuthAuthorization(ctx, database.DeleteOAuthAuthorizationParams{
		OauthID:   body.ID,
		AccountID: account.Account.ID,
	})
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	return helpers.SendNoError(c)
}

func ListAuthorizedClients(c fiber.Ctx, account helpers.AuthedAccount, queries *database.Queries) error {
	ctx, cancel := apiutil.GetContext()
	defer cancel()

	clients, err := queries.GetAuthorizedOAuths(ctx, account.Account.ID)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	result := make([]fiber.Map, 0, len(clients))

	for _, client := range clients {
		var authorizedAt int64
		if client.AuthorizedAt.Valid {
			authorizedAt = client.AuthorizedAt.Time.Unix()
		}

		scopes := client.Scopes
		if scopes == nil {
			scopes = []string{}
		}

		result = append(result, fiber.Map{
			"id":             client.ID,
			"name":           client.Name.String,
			"description":    client.Description.String,
			"created":        client.Created,
			"authorized_at":  authorizedAt,
			"used_by":        client.UsedBy,
			"privacy_policy": client.PrivacyPolicy,
			"scopes":         scopes,
		})
	}

	return c.JSON(result)
}

func ListClients(c fiber.Ctx, account helpers.AuthedAccount, queries *database.Queries) error {
	ctx, cancel := apiutil.GetContext()
	defer cancel()

	clients, err := queries.GetOAuths(ctx, account.Account.ID)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	result := make([]fiber.Map, 0, len(clients))

	for _, client := range clients {
		sessions, err := queries.HowManyOAuthSessions(ctx, client.ID)
		if err != nil {
			return apiutil.HandleError(c, err)
		}

		result = append(result, fiber.Map{
			"id":             client.ID,
			"name":           client.Name,
			"description":    client.Description,
			"redirect_uris":  client.RedirectUris,
			"owner":          client.Owner,
			"created":        client.Created,
			"used_by":        sessions,
			"privacy_policy": client.PrivacyPolicy,
		})
	}

	return c.JSON(result)
}

type UpdateSecretRequest struct {
	ID int64 `json:"id"`
}

func UpdateSecret(c fiber.Ctx, account helpers.AuthedAccount, queries *database.Queries) error {
	body, err := apiutil.ParseBody[UpdateSecretRequest](c)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	if body.ID == 0 {
		return helpers.WrongBody(c)
	}

	token, err := helpers.GenerateToken()
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	ctx, cancel := apiutil.GetContext()
	defer cancel()

	_, err = queries.UpdateOAuthSecretWithOwner(ctx, database.UpdateOAuthSecretWithOwnerParams{
		ID:     body.ID,
		Owner:  account.Account.ID,
		Secret: helpers.SHA256(token),
	})
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	return c.Status(200).SendString(token)
}
