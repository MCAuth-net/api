package client

import (
	"MCAuth-api/internal/database"
	"MCAuth-api/internal/helpers"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"git.jgj52.dev/JGJ52/apiutil"
	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5"
)

var reportReasons = map[int]string{
	1: "Spam",
	2: "Harmful picture or description",
	3: "Exposing private identifying information",
}

type ReportClientRequest struct {
	ID     int64 `json:"id"`
	Reason int   `json:"reason"`
}

type discordWebhookPayload struct {
	Content         string                 `json:"content"`
	AllowedMentions discordAllowedMentions `json:"allowed_mentions"`
}

type discordAllowedMentions struct {
	Parse []string `json:"parse"`
}

func reportWebhookURL() string {
	if url := strings.TrimSpace(apiutil.GetEnv("DISCORD_WEBHOOK_URL", "")); url != "" {
		return url
	}
	return strings.TrimSpace(apiutil.GetEnv("DISCORD_WEBHOOK", ""))
}

func sendDiscordWebhook(ctx context.Context, webhookURL, content string) error {
	payload, err := json.Marshal(discordWebhookPayload{
		Content: content,
		AllowedMentions: discordAllowedMentions{
			Parse: []string{},
		},
	})
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("discord webhook returned %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}

	return nil
}

func ReportClient(c fiber.Ctx, account helpers.AuthedAccount, queries *database.Queries) error {
	body, err := apiutil.ParseBody[ReportClientRequest](c)
	if err != nil {
		return apiutil.HandleError(c, err)
	}

	if body.ID == 0 {
		return helpers.WrongBody(c)
	}
	reason, ok := reportReasons[body.Reason]
	if !ok {
		return helpers.WrongBody(c)
	}

	ctx, cancel := apiutil.GetContext()
	defer cancel()

	client, err := queries.GetOAuth(ctx, body.ID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return helpers.SendError(c, http.StatusNotFound, "Client not found")
		}
		return apiutil.HandleError(c, err)
	}

	webhookURL := reportWebhookURL()
	if webhookURL == "" {
		slog.Error("report webhook is not configured")
		return helpers.SendError(c, http.StatusServiceUnavailable, "Reporting is not configured")
	}

	reporter := fmt.Sprintf("%s (ID: %d)", account.Account.Name.String, account.Account.ID)
	if account.Account.Email.Valid {
		reporter = fmt.Sprintf("%s, %s", reporter, account.Account.Email.String)
	}

	clientName := client.Name.String
	if clientName == "" {
		clientName = "Unnamed client"
	}

	content := fmt.Sprintf(
		"**New client report**\n**Client:** %s (ID: %d)\n**Reported by:** %s\n**Reason:** %d - %s",
		clientName,
		client.ID,
		reporter,
		body.Reason,
		reason,
	)

	webhookCtx, webhookCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer webhookCancel()

	if err := sendDiscordWebhook(webhookCtx, webhookURL, content); err != nil {
		slog.Error("failed to send report webhook", "err", err)
		return apiutil.HandleError(c, err)
	}

	return helpers.SendNoError(c)
}
