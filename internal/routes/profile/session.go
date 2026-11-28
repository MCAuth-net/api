package profile

import (
	"MCAuth-api/internal/database"
	"MCAuth-api/internal/helpers"

	"git.jgj52.dev/JGJ52/apiutil"
	"github.com/gofiber/fiber/v3"
)

type GetSessionsResponse struct {
	ID             int64  `json:"id"`
	IP             string `json:"ip"`
	Browser        string `json:"browser"`
	BrowserVersion string `json:"browser_version"`
	OS             string `json:"os"`
	OSVersion      string `json:"os_version"`
	Device         string `json:"device"`
}

func GetSessions(c fiber.Ctx, account helpers.AuthedAccount, queries *database.Queries) error {
	ctx, cancel := apiutil.GetContext()
	defer cancel()

	sessions, err := queries.GetSessions(ctx, account.Account.ID)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	var res = make([]GetSessionsResponse, len(sessions))
	for i, session := range sessions {
		info := helpers.ParseUserAgent(session.Agent)
		res[i] = GetSessionsResponse{
			ID:             session.ID,
			IP:             session.Ip.String(),
			Browser:        info.Browser,
			BrowserVersion: info.BrowserVersion,
			OS:             info.OS,
			OSVersion:      info.OSVersion,
			Device:         info.Device,
		}
	}
	return c.JSON(&res)
}

type DeleteSessionRequest struct {
	ID int64 `json:"id"`
}

func DeleteSession(c fiber.Ctx, account helpers.AuthedAccount, queries *database.Queries) error {
	if !account.Sudo() {
		return helpers.NeedsSudo(c)
	}

	body, err := apiutil.ParseBody[DeleteSessionRequest](c)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	ctx, cancel := apiutil.GetContext()
	defer cancel()

	_, err = queries.DeleteSession(ctx, database.DeleteSessionParams{
		ID:        body.ID,
		AccountID: account.Account.ID,
	})
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	return helpers.SendNoError(c)
}
