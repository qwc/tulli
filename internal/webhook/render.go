package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const userAgent = "tulli-webhook/1"

// Sign computes a Standard Webhooks signature (https://www.standardwebhooks.com/):
// "v1," + base64(HMAC-SHA256(key, id + "." + timestamp + "." + body)). A secret
// of the form "whsec_<base64>" is decoded to its key bytes, as the spec's
// libraries do; any other secret is used as is.
func Sign(secret []byte, id string, ts int64, body []byte) string {
	key := secret
	if rest, ok := bytes.CutPrefix(secret, []byte("whsec_")); ok {
		if k, err := base64.StdEncoding.DecodeString(string(rest)); err == nil {
			key = k
		}
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(id + "." + strconv.FormatInt(ts, 10) + "."))
	m.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// envelope is the json format's body.
type envelope struct {
	Type      string          `json:"type"`
	ID        string          `json:"id"`
	Timestamp time.Time       `json:"timestamp"`
	Data      json.RawMessage `json:"data"`
}

// matrixMessage is an m.room.message event content.
type matrixMessage struct {
	MsgType       string `json:"msgtype"`
	Body          string `json:"body"`
	Format        string `json:"format"`
	FormattedBody string `json:"formatted_body"`
}

// MatrixTxnID is the transaction ID of an event's message to a webhook. It
// stays the same across retries, so the homeserver drops a message it has
// already accepted.
func MatrixTxnID(eventID string, webhookID int64) string {
	return "tulli-" + eventID + "-" + strconv.FormatInt(webhookID, 10)
}

// BuildRequest renders ev for h. secret is the resolved secret (nil = none);
// now is the attempt time (the json format signs it).
func BuildRequest(ctx context.Context, h Webhook, ev Event, secret []byte, now time.Time) (*http.Request, error) {
	var (
		method = http.MethodPost
		target = h.URL
		body   []byte
		hdr    = http.Header{}
		err    error
	)
	switch h.Format {
	case FormatJSON:
		body, err = json.Marshal(envelope{Type: ev.Type, ID: ev.ID, Timestamp: ev.Time, Data: ev.Data})
		if err != nil {
			return nil, err
		}
		ts := now.Unix()
		hdr.Set("Content-Type", "application/json")
		hdr.Set("webhook-id", ev.ID)
		hdr.Set("webhook-timestamp", strconv.FormatInt(ts, 10))
		if len(secret) > 0 {
			hdr.Set("webhook-signature", Sign(secret, ev.ID, ts, body))
		}

	case FormatMatrix:
		method = http.MethodPut
		target = h.URL + "/_matrix/client/v3/rooms/" + url.PathEscape(h.Target) +
			"/send/m.room.message/" + url.PathEscape(MatrixTxnID(ev.ID, h.ID))
		plain := ev.Title + "\n" + ev.Text
		formatted := "<b>" + html.EscapeString(ev.Title) + "</b><br>" + html.EscapeString(ev.Text)
		if ev.Link != "" {
			plain += "\n" + ev.Link
			formatted += `<br><a href="` + html.EscapeString(ev.Link) + `">` + html.EscapeString(ev.Link) + `</a>`
		}
		body, err = json.Marshal(matrixMessage{MsgType: "m.notice", Body: plain,
			Format: "org.matrix.custom.html", FormattedBody: formatted})
		if err != nil {
			return nil, err
		}
		hdr.Set("Content-Type", "application/json")
		hdr.Set("Authorization", "Bearer "+string(secret))

	case FormatTeams:
		u, err := TeamsURL(secret)
		if err != nil {
			return nil, err
		}
		target = u
		body, err = json.Marshal(teamsMessage(ev))
		if err != nil {
			return nil, err
		}
		hdr.Set("Content-Type", "application/json")

	case FormatNtfy:
		target = h.URL + "/" + url.PathEscape(h.Target)
		body = []byte(ev.Text)
		hdr.Set("Content-Type", "text/plain; charset=utf-8")
		hdr.Set("Title", headerText(ev.Title))
		hdr.Set("Priority", ev.Priority)
		if len(ev.Tags) > 0 {
			hdr.Set("Tags", strings.Join(ev.Tags, ","))
		}
		if ev.Link != "" {
			hdr.Set("Click", ev.Link)
		}
		if len(secret) > 0 {
			hdr.Set("Authorization", "Bearer "+string(secret))
		}
	}

	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	req.Header.Set("User-Agent", userAgent)
	return req, nil
}

// headerText makes s a safe header value: one line, and RFC 2047 encoded when
// it is not plain ASCII (ntfy decodes that).
func headerText(s string) string {
	s = oneLine(s)
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return mime.BEncoding.Encode("utf-8", s)
		}
	}
	return s
}

// TeamsURL checks the resolved secret of a teams webhook: the Workflows URL,
// https only. The error never repeats the secret.
func TeamsURL(secret []byte) (string, error) {
	s := strings.TrimSpace(string(secret))
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return "", errors.New("the secret of a teams webhook must be the https:// Workflows URL")
	}
	return s, nil
}

// teamsMessage is the body Teams Workflows ("When a Teams webhook request is
// received") and the older incoming webhooks accept: a message with one
// Adaptive Card. Text goes into TextRuns, which Teams renders without
// Markdown, so a ref name like "[x](https://…)" cannot become a link.
func teamsMessage(ev Event) map[string]any {
	title := map[string]any{"type": "TextRun", "text": oneLine(ev.Title), "weight": "Bolder", "size": "Medium"}
	if ev.Priority == "high" {
		title["color"] = "Attention"
	}
	body := []any{
		map[string]any{"type": "RichTextBlock", "inlines": []any{title}},
	}
	if ev.Text != "" {
		body = append(body, map[string]any{"type": "RichTextBlock",
			"inlines": []any{map[string]any{"type": "TextRun", "text": ev.Text}}})
	}
	card := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard",
		"version": "1.4",
		"body":    body,
		"msteams": map[string]any{"width": "Full"},
	}
	if ev.Link != "" {
		card["actions"] = []any{map[string]any{"type": "Action.OpenUrl", "title": "Open in tulli", "url": ev.Link}}
	}
	return map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content":     card,
		}},
	}
}
