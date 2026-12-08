package main

import (
	"fmt"
	"os"
	"strings"

	"codeberg.org/qwc/tulli/internal/mail"
)

// mailConfigFromEnv reads TULLI_SMTP_* / TULLI_MAIL_FROM. ok is false when
// mail is not configured (TULLI_SMTP_URL unset).
func mailConfigFromEnv(getenv func(string) string) (cfg mail.Config, ok bool, err error) {
	u := strings.TrimSpace(getenv("TULLI_SMTP_URL"))
	if u == "" {
		return cfg, false, nil
	}
	cfg = mail.Config{URL: u, From: getenv("TULLI_MAIL_FROM"), CAFile: getenv("TULLI_SMTP_CA_FILE"),
		Password: getenv("TULLI_SMTP_PASSWORD"), Insecure: getenv("TULLI_SMTP_INSECURE") == "true"}
	if f := getenv("TULLI_SMTP_PASSWORD_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return cfg, true, fmt.Errorf("TULLI_SMTP_PASSWORD_FILE: %w", err)
		}
		cfg.Password = strings.TrimRight(string(b), "\r\n")
	}
	if cfg.From == "" {
		return cfg, true, fmt.Errorf("TULLI_MAIL_FROM is required with TULLI_SMTP_URL (e.g. \"tulli <tulli@example.org>\")")
	}
	return cfg, true, nil
}
