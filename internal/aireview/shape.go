package aireview

import (
	"encoding/json"
	"math"
	"strings"
	"unicode"
)

// Shape describes a secret without revealing it (spec §6.8): computed at
// scan time, while the secret is in memory, and stored with the finding, so
// a review can tell a random token from a word or a template later.
type Shape struct {
	Length int  `json:"length"`
	Lower  bool `json:"lower"`
	Upper  bool `json:"upper"`
	Digit  bool `json:"digit"`
	Symbol bool `json:"symbol"`
	// Entropy is the Shannon entropy in bits per character, one decimal.
	Entropy float64 `json:"entropy"`
	// Template: it looks like a reference, not a value (${…}, {{…}}, <…>).
	Template bool `json:"template"`
}

// ShapeOf computes the shape of a secret.
func ShapeOf(secret string) Shape {
	var s Shape
	counts := map[rune]int{}
	for _, r := range secret {
		s.Length++
		counts[r]++
		switch {
		case unicode.IsLower(r):
			s.Lower = true
		case unicode.IsUpper(r):
			s.Upper = true
		case unicode.IsDigit(r):
			s.Digit = true
		default:
			s.Symbol = true
		}
	}
	if s.Length > 0 {
		var h float64
		for _, c := range counts {
			p := float64(c) / float64(s.Length)
			h -= p * math.Log2(p)
		}
		s.Entropy = math.Round(h*10) / 10
	}
	t := strings.TrimSpace(secret)
	s.Template = strings.Contains(t, "${") || strings.Contains(t, "{{") ||
		(strings.HasPrefix(t, "<") && strings.HasSuffix(t, ">"))
	return s
}

// ShapeJSON is ShapeOf as the stored text.
func ShapeJSON(secret string) string {
	b, _ := json.Marshal(ShapeOf(secret))
	return string(b)
}
