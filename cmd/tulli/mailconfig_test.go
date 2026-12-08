package main

import "testing"

func TestMailConfigFromEnv(t *testing.T) {
	if _, ok, err := mailConfigFromEnv(envMap(nil)); ok || err != nil {
		t.Fatalf("unset: ok=%v err=%v", ok, err)
	}
	if _, _, err := mailConfigFromEnv(envMap(map[string]string{"TULLI_SMTP_URL": "smtps://mail.corp"})); err == nil {
		t.Error("missing TULLI_MAIL_FROM accepted")
	}
	cfg, ok, err := mailConfigFromEnv(envMap(map[string]string{"TULLI_SMTP_URL": "smtp://relay.corp:25",
		"TULLI_MAIL_FROM": "tulli <tulli@corp.example>", "TULLI_SMTP_INSECURE": "true"}))
	if err != nil || !ok || !cfg.Insecure || cfg.From != "tulli <tulli@corp.example>" {
		t.Errorf("cfg = %+v ok=%v err=%v", cfg, ok, err)
	}
}
