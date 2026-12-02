package helpers

import (
	"git.jgj52.dev/JGJ52/apiutil"
	"github.com/goccy/go-json/v2"
	"github.com/gofiber/fiber/v3"
	"github.com/mssola/useragent"
)

func SendSuccess(c fiber.Ctx, data any) error {
	dat, err := json.Marshal(data)
	if err != nil {
		return apiutil.HandleError(c, err)
	}
	c.Set("Content-Type", "application/json")
	return c.Status(200).Send(dat)
}

func SendNoError(c fiber.Ctx) error {
	return c.Status(200).JSON(fiber.Map{
		"success": true,
		"error":   nil,
	})
}

func SendError(c fiber.Ctx, status int, err string) error {
	return c.Status(status).JSON(fiber.Map{
		"success": false,
		"error":   err,
	})
}

func WrongBody(c fiber.Ctx) error {
	return SendError(c, 400, "Wrong body")
}
func NeedsSudo(c fiber.Ctx, err ...string) error {
	errM := ""

	if len(err) > 0 {
		errM = err[0]
	}

	return c.Status(403).JSON(fiber.Map{
		"success": false,
		"error":   errM,
		"sudo":    true,
	})
}

type UserAgentInfo struct {
	Browser        string `json:"browser"`
	BrowserVersion string `json:"browser_version"`
	OS             string `json:"os"`
	OSVersion      string `json:"os_version"`
	Platform       string `json:"platform"`
	Device         string `json:"device"`
	Mobile         bool   `json:"mobile"`
	Bot            bool   `json:"bot"`
}

func ParseUserAgent(value string) UserAgentInfo {
	ua := useragent.New(value)

	browser, browserVersion := ua.Browser()
	os := ua.OSInfo()

	return UserAgentInfo{
		Browser:        browser,
		BrowserVersion: browserVersion,
		OS:             os.Name,
		OSVersion:      os.Version,
		Platform:       ua.Platform(),
		Device:         ua.Model(),
		Mobile:         ua.Mobile(),
		Bot:            ua.Bot(),
	}
}
