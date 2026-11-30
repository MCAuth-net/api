package profile

import (
	"MCAuth-api/internal/database"
	"MCAuth-api/internal/helpers"
	"fmt"

	"git.jgj52.dev/JGJ52/apiutil"
	"github.com/gofiber/fiber/v3"
	"github.com/oschwald/geoip2-golang/v2"
	"github.com/redis/go-redis/v9"
)

type GetSessionsResponse struct {
	ID             int64  `json:"id"`
	IP             string `json:"ip"`
	Browser        string `json:"browser"`
	BrowserVersion string `json:"browser_version"`
	OS             string `json:"os"`
	OSVersion      string `json:"os_version"`
	Device         string `json:"device"`
	Current        bool   `json:"current"`
	LastUse        int64  `json:"last_use"`
	Country        string `json:"country"`
}

func GetSessions(c fiber.Ctx, account helpers.AuthedAccount, queries *database.Queries, rdb *redis.Client) error {
	ctx, cancel := apiutil.GetContext()
	defer cancel()

	sessions, err := queries.GetSessions(ctx, account.Account.ID)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	db, openErr := geoip2.Open(apiutil.GetEnv("MAXMIND_COUNTRIES", "GeoLite2-Country.mmdb"))
	if openErr == nil {
		defer db.Close()
	}

	var res = make([]GetSessionsResponse, len(sessions))
	for i, session := range sessions {
		info := helpers.ParseUserAgent(session.Agent)

		last, err := rdb.Get(ctx, fmt.Sprintf("last:%s", session.Token)).Int64()
		if err != nil {
			return apiutil.HandleError(c, err)
		}

		var country string
		if openErr == nil {
			co, err := db.Country(session.Ip)
			if err != nil {
				return apiutil.HandleError(c, err)
			}
			country = co.Country.ISOCode
		}

		res[i] = GetSessionsResponse{
			ID:             session.ID,
			IP:             session.Ip.String(),
			Browser:        info.Browser,
			BrowserVersion: info.BrowserVersion,
			OS:             info.OS,
			OSVersion:      info.OSVersion,
			Device:         info.Device,
			Current:        session.Token == account.Token,
			LastUse:        last,
			Country:        country,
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
