package aireview

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAnthropicClient_StructuredOutputAndFallbacks(t *testing.T) {
	var body map[string]any
	var hdr http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			t.Errorf("path = %s", r.URL.Path)
		}
		hdr = r.Header.Clone()
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-opus-5-5",
			"content":[{"type":"text","text":"{\"suggestion\":\"likely_real\",\"confidence\":0.7,\"rationale\":\"r\"}"}],
			"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`)
	}))
	defer srv.Close()
	c, err := NewClient(Reviewer{Provider: ProviderAnthropic, Model: "claude-opus-5-5", BaseURL: srv.URL}, "sk-ant-test", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	text, err := c.Complete(context.Background(), "sys", "<finding>{}</finding>", answerSchema)
	if err != nil {
		t.Fatal(err)
	}
	if a, err := parseAnswer(text); err != nil || a.Suggestion != LikelyReal {
		t.Fatalf("answer %+v %v", a, err)
	}
	if hdr.Get("Authorization") != "Bearer sk-ant-test" || hdr.Get("Anthropic-Version") != "2026-10-21" || !strings.Contains(hdr.Get("Anthropic-Beta"), "server-side-fallback-2026-07-01") {
		t.Errorf("headers = %v", hdr)
	}
	if body["model"] != "claude-opus-5-5" || body["fallbacks"] != "default" {
		t.Errorf("model/fallbacks = %v / %v", body["model"], body["fallbacks"])
	}
	oc, _ := body["output_config"].(map[string]any)
	format, _ := oc["format"].(map[string]any)
	if format["type"] != "json_schema" || format["schema"] == nil || oc["effort"] != "low" {
		t.Errorf("output_config = %v", oc)
	}
	if _, ok := body["thinking"]; ok {
		t.Error("thinking sent; Opus 5.5 rejects explicit disabled thinking and needs none")
	}
	if sys, _ := body["system"].([]any); len(sys) != 1 {
		t.Errorf("system = %v", body["system"])
	}
}

func TestAnthropicClient_Errors(t *testing.T) {
	for _, tc := range []struct {
		status    int
		body      string
		permanent bool
		badAnswer bool
	}{
		{401, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key sk-ant-test"}}`, true, false},
		{529, `{"type":"error","error":{"type":"overloaded_error","message":"overloaded"}}`, false, false},
		{200, `{"id":"m","type":"message","role":"assistant","model":"m","content":[],"stop_reason":"refusal","usage":{"input_tokens":1,"output_tokens":1}}`, true, false},
		{200, `{"id":"m","type":"message","role":"assistant","model":"m","content":[{"type":"text","text":"{\"sugg"}],"stop_reason":"max_tokens","usage":{"input_tokens":1,"output_tokens":1}}`, false, true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(tc.status)
			_, _ = io.WriteString(w, tc.body)
		}))
		c, _ := NewClient(Reviewer{Provider: ProviderAnthropic, Model: "m", BaseURL: srv.URL}, "sk-ant-test", srv.Client())
		_, err := c.Complete(context.Background(), "s", "u", answerSchema)
		srv.Close()
		if err == nil {
			t.Errorf("%d: no error", tc.status)
			continue
		}
		if errors.Is(err, ErrPermanent) != tc.permanent || errors.Is(err, ErrBadAnswer) != tc.badAnswer {
			t.Errorf("%d %s: err = %v", tc.status, tc.body[:20], err)
		}
		if strings.Contains(err.Error(), "sk-ant-test") || strings.Contains(err.Error(), srv.URL) {
			t.Errorf("error leaks the key or the URL: %v", err)
		}
	}
}

func TestOpenAIClient(t *testing.T) {
	var body map[string]any
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path = %s", r.URL.Path)
		}
		auth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"{\"suggestion\":\"needs_human\",\"confidence\":0.5,\"rationale\":\"r\"}"},"finish_reason":"stop"}]}`)
	}))
	defer srv.Close()
	c, _ := NewClient(Reviewer{Provider: ProviderOpenAI, Model: "llama3.1:8b", BaseURL: srv.URL + "/v1"}, "", srv.Client())
	text, err := c.Complete(context.Background(), "sys", "user", answerSchema)
	if err != nil {
		t.Fatal(err)
	}
	if a, _ := parseAnswer(text); a.Suggestion != NeedsHuman {
		t.Errorf("answer = %s", text)
	}
	if auth != "" {
		t.Errorf("Authorization sent without a key: %q", auth)
	}
	rf, _ := body["response_format"].(map[string]any)
	if body["model"] != "llama3.1:8b" || rf["type"] != "json_schema" {
		t.Errorf("body = %v", body)
	}
	msgs, _ := body["messages"].([]any)
	if len(msgs) != 2 {
		t.Errorf("messages = %v", msgs)
	}

	// With a key: a bearer token; errors name only the host.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, "bad key sk-local")
	}))
	defer srv2.Close()
	c, _ = NewClient(Reviewer{Provider: ProviderOpenAI, Model: "m", BaseURL: srv2.URL + "/v1?x"}, "sk-local", srv2.Client())
	_, err = c.Complete(context.Background(), "s", "u", answerSchema)
	if auth != "Bearer sk-local" || !errors.Is(err, ErrPermanent) || strings.Contains(err.Error(), "sk-local") {
		t.Errorf("auth %q, err %v", auth, err)
	}
}

func TestOpenAIClient_RefusalAndLength(t *testing.T) {
	for reply, want := range map[string]error{
		`{"choices":[{"message":{"content":"","refusal":"no"},"finish_reason":"stop"}]}`: ErrPermanent,
		`{"choices":[{"message":{"content":"{"},"finish_reason":"length"}]}`:             ErrBadAnswer,
		`{"choices":[]}`: ErrBadAnswer,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, reply) }))
		c, _ := NewClient(Reviewer{Provider: ProviderOpenAI, Model: "m", BaseURL: srv.URL}, "", srv.Client())
		_, err := c.Complete(context.Background(), "s", "u", answerSchema)
		srv.Close()
		if !errors.Is(err, want) {
			t.Errorf("%s: err = %v, want %v", reply, err, want)
		}
	}
}
