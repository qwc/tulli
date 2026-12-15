package aireview

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Client asks a model one question: system instructions plus the finding
// data, answered as JSON text that matches the schema.
type Client interface {
	Complete(ctx context.Context, system, user string, schema Schema) (string, error)
}

// Schema is the JSON schema an answer must match, with a name (OpenAI
// wants one).
type Schema struct {
	Name string
	Def  map[string]any
}

// ErrPermanent marks a failure a retry will not fix (bad key, bad model,
// refusal): the review fails at once.
var ErrPermanent = errors.New("permanent")

// The Claude API, called over plain HTTP: the official Go SDK is one
// generated package large enough (~2.5 GB to compile) to OOM small CI
// runners, and the reviewer needs a single endpoint.
const (
	anthropicBaseURL = "https://api.anthropic.com"
	anthropicVersion = "2026-10-21"
	anthropicBetas   = "server-side-fallback-2026-07-01"
)

// NewClient builds the client for a reviewer with its resolved API key.
// httpClient is nil in production; tests pass one.
func NewClient(r Reviewer, apiKey string, httpClient *http.Client) (Client, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: requestTimout}
	}
	switch r.Provider {
	case ProviderAnthropic:
		base := r.BaseURL
		if base == "" {
			base = anthropicBaseURL
		}
		return anthropicClient{base: base, key: apiKey, model: r.Model, http: httpClient}, nil
	case ProviderOpenAI:
		return openAIClient{base: r.BaseURL, key: apiKey, model: r.Model, http: httpClient}, nil
	}
	return nil, fmt.Errorf("%w: unknown provider %q", ErrPermanent, r.Provider)
}

// anthropicClient calls POST /v1/messages with structured output (the
// answer matches answerSchema), low effort and server-side refusal
// fallbacks. No thinking field: current models think adaptively and some
// reject an explicit "disabled".
type anthropicClient struct {
	base, key, model string
	http             *http.Client
}

func (a anthropicClient) Complete(ctx context.Context, system, user string, schema Schema) (string, error) {
	body, _ := json.Marshal(map[string]any{
		"model":      a.model,
		"max_tokens": 4096,
		"system":     []map[string]string{{"type": "text", "text": system}},
		"messages": []map[string]any{{
			"role": "user", "content": []map[string]string{{"type": "text", "text": user}},
		}},
		"output_config": map[string]any{
			"effort": "low",
			"format": map[string]any{"type": "json_schema", "schema": schema.Def},
		},
		"fallbacks": "default",
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.base+"/v1/messages", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrPermanent, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+a.key)
	req.Header.Set("Anthropic-Version", anthropicVersion)
	req.Header.Set("Anthropic-Beta", anthropicBetas)
	resp, err := a.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		// Only the host: an error string can carry request details.
		return "", fmt.Errorf("claude api: request to %s failed", req.URL.Host)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		// Only the status: the error body can echo request details.
		if permanentStatus(resp.StatusCode) {
			return "", fmt.Errorf("%w: claude api: %d", ErrPermanent, resp.StatusCode)
		}
		return "", fmt.Errorf("claude api: %d", resp.StatusCode)
	}
	var out struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StopReason string `json:"stop_reason"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("%w: unreadable response", ErrBadAnswer)
	}
	switch out.StopReason {
	case "refusal":
		return "", fmt.Errorf("%w: the model declined the review", ErrPermanent)
	case "max_tokens":
		return "", fmt.Errorf("%w: the answer was cut off", ErrBadAnswer)
	}
	var b strings.Builder
	for _, c := range out.Content {
		if c.Type == "text" {
			b.WriteString(c.Text)
		}
	}
	return b.String(), nil
}

// permanentStatus: client errors a retry will not fix (429 and 408 retry).
func permanentStatus(code int) bool {
	return code >= 400 && code < 500 && code != 408 && code != 409 && code != 429
}

// openAIClient talks to an OpenAI-compatible /chat/completions endpoint
// (Ollama, vLLM, LiteLLM, …) with a JSON-schema response format.
type openAIClient struct {
	base, key, model string
	http             *http.Client
}

func (o openAIClient) Complete(ctx context.Context, system, user string, schema Schema) (string, error) {
	body, _ := json.Marshal(map[string]any{
		"model": o.model,
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
		"temperature": 0,
		"response_format": map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name": schema.Name, "strict": true, "schema": schema.Def,
			},
		},
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.base+"/chat/completions", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrPermanent, err)
	}
	req.Header.Set("Content-Type", "application/json")
	if o.key != "" {
		req.Header.Set("Authorization", "Bearer "+o.key)
	}
	resp, err := o.http.Do(req)
	if err != nil {
		// Never echo the URL's details; the host is enough.
		return "", fmt.Errorf("request to %s failed", req.URL.Host)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		if permanentStatus(resp.StatusCode) {
			return "", fmt.Errorf("%w: %s: %d", ErrPermanent, req.URL.Host, resp.StatusCode)
		}
		return "", fmt.Errorf("%s: %d", req.URL.Host, resp.StatusCode)
	}
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
				Refusal string `json:"refusal"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Choices) == 0 {
		return "", fmt.Errorf("%w: no choices in the response", ErrBadAnswer)
	}
	c := out.Choices[0]
	if c.Message.Refusal != "" {
		return "", fmt.Errorf("%w: the model declined the review", ErrPermanent)
	}
	if c.FinishReason == "length" {
		return "", fmt.Errorf("%w: the answer was cut off", ErrBadAnswer)
	}
	return c.Message.Content, nil
}
