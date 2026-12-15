package aireview

import (
	"strings"
	"testing"
)

func TestShapeOf(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want Shape
	}{
		{"", Shape{}},
		{"aaaa", Shape{Length: 4, Lower: true, Entropy: 0}},
		{"aB3$", Shape{Length: 4, Lower: true, Upper: true, Digit: true, Symbol: true, Entropy: 2}},
		{"${API_KEY}", Shape{Length: 10, Upper: true, Symbol: true, Entropy: 3.3, Template: true}},
		{"{{ .Token }}", Shape{Length: 12, Upper: true, Lower: true, Symbol: true, Entropy: 3.1, Template: true}},
		{"<your-key>", Shape{Length: 10, Lower: true, Symbol: true, Entropy: 3.1, Template: true}},
		{"ключ", Shape{Length: 4, Lower: true, Entropy: 2}},
	} {
		if got := ShapeOf(tc.in); got != tc.want {
			t.Errorf("ShapeOf(%q) = %+v, want %+v", tc.in, got, tc.want)
		}
	}
	s := "ghp_R3alT0kenV4lue9xQzLm2PkWd7YbNc"
	if j := ShapeJSON(s); strings.Contains(j, "R3al") || !strings.Contains(j, `"length":34`) {
		t.Errorf("ShapeJSON = %s", j)
	}
}

func TestNormalize(t *testing.T) {
	ok := []Reviewer{
		{Name: "c", Provider: "Anthropic", SecretRef: "env:TULLI_AI_SECRET_C"},
		{Name: "o", Provider: "openai", Model: "llama3.1:8b", BaseURL: "http://ollama:11434/v1/"},
		{Name: "f", Provider: "anthropic", Model: "claude-sonnet-5-5", SecretRef: "file:claude", BaseURL: "https://proxy.internal"},
	}
	for _, r := range ok {
		got, err := Normalize(r)
		if err != nil {
			t.Errorf("%+v: %v", r, err)
			continue
		}
		if got.DailyBudget != DefaultDailyBudget || got.Provider != strings.ToLower(r.Provider) || strings.HasSuffix(got.BaseURL, "/") {
			t.Errorf("normalized = %+v", got)
		}
	}
	if got, _ := Normalize(ok[0]); got.Model != DefaultAnthropicModel {
		t.Errorf("default model = %q", got.Model)
	}
	bad := []Reviewer{
		{Provider: "anthropic", SecretRef: "env:TULLI_AI_SECRET_C"},
		{Name: "x", Provider: "gemini"},
		{Name: "x", Provider: "anthropic"},                                      // no key
		{Name: "x", Provider: "anthropic", SecretRef: "env:HOME"},               // wrong prefix
		{Name: "x", Provider: "openai", Model: "m"},                             // no base_url
		{Name: "x", Provider: "openai", BaseURL: "http://h/v1"},                 // no model
		{Name: "x", Provider: "openai", Model: "m", BaseURL: "ftp://h"},         // scheme
		{Name: "x", Provider: "openai", Model: "m", BaseURL: "http://u:p@h/v1"}, // user info
		{Name: "x", Provider: "openai", Model: "m", BaseURL: "http://h/v1?k=s"}, // query
		{Name: "x", Provider: "openai", Model: "a b", BaseURL: "http://h/v1"},   // model with space
		{Name: "x", Provider: "openai", Model: "m", BaseURL: "http://h", DailyBudget: -1},
		{Name: "x", Provider: "openai", Model: "m", BaseURL: "http://h", Prompt: strings.Repeat("p", 20001)},
	}
	for _, r := range bad {
		if _, err := Normalize(r); err == nil {
			t.Errorf("%+v: accepted", r)
		}
	}
}

func TestPromptVersion(t *testing.T) {
	if PromptVersion("") != BuiltinPromptVersion || PromptVersion("  \n") != BuiltinPromptVersion {
		t.Error("empty prompt is not the built-in")
	}
	a, b := PromptVersion("x"), PromptVersion("y")
	if a == b || len(a) != len("custom:")+12 || PromptVersion("x") != a {
		t.Errorf("versions %q %q", a, b)
	}
	if (Reviewer{Provider: "openai", Model: "m"}).Label() != "ai:openai/m" {
		t.Error("label")
	}
}
