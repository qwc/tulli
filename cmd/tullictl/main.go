// Command tullictl is a thin client for the tulli web API (stage 6b) — the
// kubectl→apiserver shape: it never touches the database or the mirrors, it just
// calls the API with a bearer token. Configure it with:
//
//	TULLI_URL     base URL of the web API (e.g. http://localhost:8081)
//	TULLI_TOKEN   bearer token (a user token, or the bootstrap admin token)
//
// Usage:
//
//	tullictl repos
//	tullictl repo <id>
//	tullictl repo-rm <id>                             (admin; removes mirror + all data)
//	tullictl block   <repoID> <ref|-> <reason...>     (- = repo-wide)
//	tullictl unblock <repoID> <ref|-> <reason...>
//	tullictl override <repoID> <ref|-> <fingerprint|leak_id> <reason...>
//	tullictl user-create  <role> <kind> <email|robot-name> [display name]
//	tullictl password-link <userID>
//	tullictl users | user <id> | user-set <id> <file.json|-> | user-rm <id>   (admin; people)
//	tullictl keys <userID> | key-add <userID> <pubkey-file|-> | key-rm <userID> <keyID>
//	tullictl token-create <userID> <name> <scopes> [days]
//	tullictl tokens | token <id> | token-new <name> <scopes> [days] | token-revoke <id>
//	tullictl refresh  <repoID>                        (reviewer; "update now", #22)
//	tullictl rescan   <repoID>                        (reviewer; rescan full history, #59)
//	tullictl triage   [query string, e.g. kind=secret&q=docs or mine=1]   (reviewer or team grant; the queue as JSON)
//	tullictl triage-decide <triageID> <accept|dismiss|quarantine> [note...]   (reviewer; a CVE match)
//	tullictl confirm  <repoID> <leak_id|fingerprint> <reason...>   (reviewer; a real secret, stays blocked)
//	tullictl confirm-undo <repoID> <ackID>            (reviewer)
//	tullictl triage-bulk <decision> <reason...> < items.json   (reviewer; spec §6.6 bulk)
//	tullictl overrides <repoID>                       (viewer; the repo's waivers)
//	tullictl override-rm <repoID> <overrideID>        (reviewer; the findings block again)
//	tullictl update-approve     <repoID> <updateID> <reason...>   (reviewer; release a held tag move)
//	tullictl update-reject      <repoID> <updateID> <reason...>   (reviewer)
//	tullictl update-promote-now <repoID> <updateID> <reason...>   (admin; skip the cooldown)
//	tullictl cooldown <repoID> <duration|default>     (admin; e.g. 24h, 0)
//	tullictl settings                                 (admin; runtime settings, spec §5.3)
//	tullictl setting <key>                            (admin)
//	tullictl setting-set <key> <value...>             (admin; e.g. upstream_hosts github.com go.googlesource.com)
//	tullictl setting-reset <key>                      (admin; back to the env value)
//	tullictl oidc-providers                           (admin; sign-in providers, spec §5.4)
//	tullictl oidc-provider <id>                       (admin)
//	tullictl oidc-provider-create <file.json>         (admin; - reads stdin)
//	tullictl oidc-provider-set <id> <file.json>       (admin; replaces it; slug and type stay)
//	tullictl oidc-provider-rm <id>                    (admin; refused while accounts are linked)
//	tullictl sso-link <user-id> <provider-id>         (admin; next sign-in there converts the local account, 7 days)
//	tullictl sso-link-show <user-id>                  (admin)
//	tullictl sso-link-rm <user-id>                    (admin; cancel the mark)
//	tullictl totp <user-id>                           (admin; is two-factor sign-in on, recovery codes left)
//	tullictl totp-reset <user-id>                     (admin; remove it and sign them out; not your own)
//	tullictl ai-reviewers                             (admin; AI pre-review, spec §6.8)
//	tullictl ai-reviewer <id>                         (admin)
//	tullictl ai-reviewer-create <file.json>           (admin; - reads stdin)
//	tullictl ai-reviewer-set <id> <file.json>         (admin; replaces it)
//	tullictl ai-reviewer-rm <id>                      (admin)
//	tullictl ai-reviewer-test <id>                    (admin; reviews a built-in sample)
//	tullictl ai-reviews <repoID>                      (viewer; the repo's AI suggestions)
//	tullictl ai-review <repoID> <leak_id|fingerprint> (reviewer; ask for a review now, or a fresh one)
//	tullictl ai-summary < items.json                  (reviewer; AI summary before a bulk waive, §6.8 stage 2a)
//	tullictl ai-waive <reason...> < summary.json      (reviewer; waive the items left in ai-summary's output)
//	tullictl ai-waive-rules                           (admin; auto-waive rules, §6.8 stage 2b)
//	tullictl ai-waive-rule <id>                       (admin)
//	tullictl ai-waive-rule-create <file.json>         (admin; - reads stdin; off unless "enabled": true)
//	tullictl ai-waive-rule-set <id> <file.json>       (admin; replaces it)
//	tullictl ai-waive-rule-rm <id>                    (admin; its waivers stay)
//	tullictl ai-auto-waivers [repoID]                 (viewer; what the AI waived)
//	tullictl robots                                   (admin; robot users, §5.6)
//	tullictl robot <id>                               (admin)
//	tullictl robot-create <file.json>                 (admin; - reads stdin; viewer unless "role" says otherwise)
//	tullictl robot-set <id> <file.json>               (admin; replaces it; admin needs "confirm_admin": true)
//	tullictl robot-rm <id>                            (admin; its tokens and keys go with it)
//	tullictl robot-tokens <id>                        (admin)
//	tullictl robot-token-create <id> <name> <scopes> [days]  (admin; scopes comma-separated; 1-365 days, default 90)
//	tullictl robot-token-rotate <id> <tid> [grace-hours]     (admin; the old token works grace-hours longer, default 24)
//	tullictl robot-token-revoke <id> <tid>            (admin)
//	tullictl robot-keys <id>                          (admin)
//	tullictl robot-key-add <id> <pubkey-file|->       (admin)
//	tullictl robot-key-rm <id> <kid>                  (admin)
//	tullictl teams                                    (admin; teams and repo rules, §5.7)
//	tullictl team <id>                                (admin)
//	tullictl team-create <file.json>                  (admin; {"name","description","members":[user ids]})
//	tullictl team-set <id> <file.json>                (admin; replaces it)
//	tullictl team-rm <id>                             (admin; its repo rules go with it)
//	tullictl repo-rules [team-id]                     (admin)
//	tullictl repo-rule-create <team-id> <pattern> <reviewer|watcher>  (admin)
//	tullictl repo-rule-set <id> <team-id> <pattern> <reviewer|watcher> (admin)
//	tullictl repo-rule-rm <id>                        (admin)
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	base := strings.TrimRight(os.Getenv("TULLI_URL"), "/")
	if base == "" {
		base = "http://localhost:8081"
	}
	c := &client{base: base, token: os.Getenv("TULLI_TOKEN")}

	args := os.Args[2:]
	var err error
	switch os.Args[1] {
	case "repos":
		err = c.get("/api/v1/repos")
	case "repo":
		err = needN(args, 1, "repo <id>", func() error { return c.get("/api/v1/repos/" + args[0]) })
	case "repo-rm":
		err = needN(args, 1, "repo-rm <id>", func() error { return c.del("/api/v1/repos/" + args[0]) })
	case "block":
		err = blockCmd(c, args, "block")
	case "unblock":
		err = blockCmd(c, args, "unblock")
	case "override":
		err = overrideCmd(c, args)
	case "user-create":
		err = needN(args, 3, "user-create <role> <kind> <email|robot-name> [display name...]", func() error {
			body := map[string]any{"role": args[0], "kind": args[1]}
			if args[1] == "robot" {
				body["name"] = args[2]
			} else {
				body["email"] = args[2]
				body["name"] = strings.Join(args[3:], " ")
			}
			return c.post("/api/v1/users", body)
		})
	case "password-link":
		err = needN(args, 1, "password-link <userID>", func() error {
			return c.post("/api/v1/users/"+args[0]+"/password-link", nil)
		})
	case "token-create": // admin: a token for any user (robots have no other way)
		err = needN(args, 3, "token-create <userID> <name> <scopes> [days]", func() error {
			body, err := tokenBody(args[1:])
			if err != nil {
				return err
			}
			return c.post("/api/v1/users/"+args[0]+"/tokens", body)
		})
	case "tokens":
		err = c.get("/api/v1/tokens")
	case "token-new":
		err = needN(args, 2, "token-new <name> <scopes> [days]", func() error {
			body, err := tokenBody(args)
			if err != nil {
				return err
			}
			return c.post("/api/v1/tokens", body)
		})
	case "token-revoke":
		err = needN(args, 1, "token-revoke <tokenID>", func() error { return c.del("/api/v1/tokens/" + args[0]) })
	case "token":
		err = needN(args, 1, "token <tokenID>", func() error { return c.get("/api/v1/tokens/" + url.PathEscape(args[0])) })
	case "users":
		err = c.get("/api/v1/users")
	case "user":
		err = needN(args, 1, "user <userID>", func() error { return c.get(userPath(args[0])) })
	case "user-set":
		err = needN(args, 2, "user-set <userID> <file.json|->", func() error {
			body, err := readJSONArg(args[1])
			if err != nil {
				return err
			}
			return c.do(http.MethodPut, userPath(args[0]), body)
		})
	case "user-rm":
		err = needN(args, 1, "user-rm <userID>", func() error { return c.del(userPath(args[0])) })
	case "keys":
		err = needN(args, 1, "keys <userID>", func() error { return c.get(userPath(args[0]) + "/keys") })
	case "key-add":
		err = needN(args, 2, "key-add <userID> <pubkey-file|->", func() error {
			b, err := readArg(args[1])
			if err != nil {
				return err
			}
			return c.post(userPath(args[0])+"/keys", map[string]any{"public_key": strings.TrimSpace(string(b))})
		})
	case "key-rm":
		err = needN(args, 2, "key-rm <userID> <keyID>", func() error {
			return c.del(userPath(args[0]) + "/keys/" + url.PathEscape(args[1]))
		})
	case "refresh":
		err = needN(args, 1, "refresh <repoID>", func() error { return c.post("/api/v1/repos/"+args[0]+"/refresh", nil) })
	case "triage":
		q := ""
		if len(args) > 0 {
			q = "?" + strings.TrimPrefix(args[0], "?")
		}
		err = c.get("/api/v1/triage" + q)
	case "fetches":
		err = needN(args, 2, "fetches <user_id=N&repo_id=N&contains=SHA> <reason...>", func() error {
			q, perr := url.ParseQuery(strings.TrimPrefix(args[0], "?"))
			if perr != nil {
				return perr
			}
			q.Set("reason", strings.Join(args[1:], " "))
			return c.get("/api/v1/fetches?" + q.Encode())
		})
	case "my-fetches":
		err = c.get("/api/v1/account/fetches")
	case "fetches-purge":
		err = c.post("/api/v1/fetches/purge", nil)
	case "release":
		err = needN(args, 3, "release <kind> <id-or-key> <reason...>", func() error {
			return c.post("/api/v1/managed/"+url.PathEscape(args[0])+"/"+url.PathEscape(args[1])+"/release",
				map[string]any{"reason": strings.Join(args[2:], " ")})
		})
	case "triage-decide":
		err = needN(args, 2, "triage-decide <triageID> <accept|dismiss|quarantine> [note...]", func() error {
			return c.post("/api/v1/triage/"+args[0], map[string]any{"decision": args[1], "note": strings.Join(args[2:], " ")})
		})
	case "triage-bulk":
		err = needN(args, 1, "triage-bulk <waive|confirm|accept|dismiss|quarantine> [reason...] < items.json", func() error {
			var items []map[string]any
			if err := json.NewDecoder(os.Stdin).Decode(&items); err != nil {
				return fmt.Errorf("items on stdin: a JSON array like [{\"kind\":\"secret\",\"repo_id\":1,\"leak_id\":\"…\"},{\"kind\":\"cve\",\"id\":7}]: %w", err)
			}
			return c.post("/api/v1/triage/bulk", map[string]any{"decision": args[0], "reason": strings.Join(args[1:], " "), "items": items})
		})
	case "confirm":
		err = needN(args, 3, "confirm <repoID> <leak_id|fingerprint> <reason...>", func() error {
			return c.post("/api/v1/repos/"+args[0]+"/acks", findingTarget(args[1], map[string]any{"reason": strings.Join(args[2:], " ")}))
		})
	case "confirm-undo":
		err = needN(args, 2, "confirm-undo <repoID> <ackID>", func() error { return c.del("/api/v1/repos/" + args[0] + "/acks/" + args[1]) })
	case "overrides":
		err = needN(args, 1, "overrides <repoID>", func() error { return c.get("/api/v1/repos/" + args[0] + "/overrides") })
	case "override-rm":
		err = needN(args, 2, "override-rm <repoID> <overrideID>", func() error { return c.del("/api/v1/repos/" + args[0] + "/overrides/" + args[1]) })
	case "rescan":
		err = needN(args, 1, "rescan <repoID>", func() error { return c.post("/api/v1/repos/"+args[0]+"/rescan", nil) })
	case "update-approve", "update-reject", "update-promote-now":
		err = updateCmd(c, args, strings.TrimPrefix(os.Args[1], "update-"))
	case "cooldown":
		err = needN(args, 2, "cooldown <repoID> <duration|default>", func() error {
			return c.do(http.MethodPut, "/api/v1/repos/"+args[0]+"/cooldown", map[string]any{"cooldown": args[1]})
		})
	case "settings":
		err = c.get("/api/v1/settings")
	case "setting":
		err = needN(args, 1, "setting <key>", func() error { return c.get("/api/v1/settings/" + url.PathEscape(args[0])) })
	case "setting-set":
		if len(args) < 2 {
			err = fmt.Errorf("setting-set <key> <value...>")
			break
		}
		err = c.do(http.MethodPut, "/api/v1/settings/"+url.PathEscape(args[0]), map[string]any{"value": settingValue(args[1:])})
	case "setting-reset":
		err = needN(args, 1, "setting-reset <key>", func() error { return c.del("/api/v1/settings/" + url.PathEscape(args[0])) })
	case "oidc-providers":
		err = c.get("/api/v1/oidc-providers")
	case "oidc-provider":
		err = needN(args, 1, "oidc-provider <id>", func() error { return c.get("/api/v1/oidc-providers/" + url.PathEscape(args[0])) })
	case "oidc-provider-create":
		err = needN(args, 1, "oidc-provider-create <file.json|->", func() error {
			body, err := readJSONArg(args[0])
			if err != nil {
				return err
			}
			return c.post("/api/v1/oidc-providers", body)
		})
	case "oidc-provider-set":
		err = needN(args, 2, "oidc-provider-set <id> <file.json|->", func() error {
			body, err := readJSONArg(args[1])
			if err != nil {
				return err
			}
			return c.do(http.MethodPut, "/api/v1/oidc-providers/"+url.PathEscape(args[0]), body)
		})
	case "sso-link":
		err = needN(args, 2, "sso-link <user-id> <provider-id>", func() error {
			pid, err := strconv.ParseInt(args[1], 10, 64)
			if err != nil {
				return fmt.Errorf("provider id: %w", err)
			}
			return c.do(http.MethodPut, "/api/v1/users/"+url.PathEscape(args[0])+"/sso-link", map[string]int64{"provider_id": pid})
		})
	case "sso-link-show":
		err = needN(args, 1, "sso-link-show <user-id>", func() error { return c.get("/api/v1/users/" + url.PathEscape(args[0]) + "/sso-link") })
	case "sso-link-rm":
		err = needN(args, 1, "sso-link-rm <user-id>", func() error { return c.del("/api/v1/users/" + url.PathEscape(args[0]) + "/sso-link") })
	case "totp":
		err = needN(args, 1, "totp <user-id>", func() error { return c.get("/api/v1/users/" + url.PathEscape(args[0]) + "/totp") })
	case "totp-reset":
		err = needN(args, 1, "totp-reset <user-id>", func() error { return c.del("/api/v1/users/" + url.PathEscape(args[0]) + "/totp") })
	case "ai-reviewers":
		err = c.get("/api/v1/ai-reviewers")
	case "ai-reviewer":
		err = needN(args, 1, "ai-reviewer <id>", func() error { return c.get("/api/v1/ai-reviewers/" + url.PathEscape(args[0])) })
	case "ai-reviewer-create":
		err = needN(args, 1, "ai-reviewer-create <file.json|->", func() error {
			body, err := readJSONArg(args[0])
			if err != nil {
				return err
			}
			return c.post("/api/v1/ai-reviewers", body)
		})
	case "ai-reviewer-set":
		err = needN(args, 2, "ai-reviewer-set <id> <file.json|->", func() error {
			body, err := readJSONArg(args[1])
			if err != nil {
				return err
			}
			return c.do(http.MethodPut, "/api/v1/ai-reviewers/"+url.PathEscape(args[0]), body)
		})
	case "ai-reviewer-rm":
		err = needN(args, 1, "ai-reviewer-rm <id>", func() error { return c.del("/api/v1/ai-reviewers/" + url.PathEscape(args[0])) })
	case "ai-reviewer-test":
		err = needN(args, 1, "ai-reviewer-test <id>", func() error { return c.post("/api/v1/ai-reviewers/"+url.PathEscape(args[0])+"/test", nil) })
	case "ai-reviews":
		err = needN(args, 1, "ai-reviews <repoID>", func() error { return c.get("/api/v1/repos/" + url.PathEscape(args[0]) + "/ai-reviews") })
	case "ai-review":
		err = needN(args, 2, "ai-review <repoID> <leak_id|fingerprint>", func() error {
			return c.post("/api/v1/repos/"+url.PathEscape(args[0])+"/ai-reviews", findingTarget(args[1], map[string]any{}))
		})
	case "ai-summary":
		var items []map[string]any
		if err = json.NewDecoder(os.Stdin).Decode(&items); err != nil {
			err = fmt.Errorf("items on stdin: a JSON array like [{\"kind\":\"secret\",\"repo_id\":1,\"leak_id\":\"…\"}]: %w", err)
			break
		}
		err = c.post("/api/v1/triage/ai-summary", map[string]any{"items": items})
	case "ai-waive":
		err = needN(args, 1, "ai-waive <reason...> < summary.json", func() error { return aiWaive(c, strings.Join(args, " ")) })
	case "ai-waive-rules":
		err = c.get("/api/v1/ai-waive-rules")
	case "ai-waive-rule":
		err = needN(args, 1, "ai-waive-rule <id>", func() error { return c.get("/api/v1/ai-waive-rules/" + url.PathEscape(args[0])) })
	case "ai-waive-rule-create":
		err = needN(args, 1, "ai-waive-rule-create <file.json|->", func() error {
			body, err := readJSONArg(args[0])
			if err != nil {
				return err
			}
			return c.post("/api/v1/ai-waive-rules", body)
		})
	case "ai-waive-rule-set":
		err = needN(args, 2, "ai-waive-rule-set <id> <file.json|->", func() error {
			body, err := readJSONArg(args[1])
			if err != nil {
				return err
			}
			return c.do(http.MethodPut, "/api/v1/ai-waive-rules/"+url.PathEscape(args[0]), body)
		})
	case "ai-waive-rule-rm":
		err = needN(args, 1, "ai-waive-rule-rm <id>", func() error { return c.del("/api/v1/ai-waive-rules/" + url.PathEscape(args[0])) })
	case "ai-auto-waivers":
		q := ""
		if len(args) > 0 {
			q = "?repo=" + url.QueryEscape(args[0])
		}
		err = c.get("/api/v1/ai-auto-waivers" + q)
	case "robots":
		err = c.get("/api/v1/robots")
	case "robot":
		err = needN(args, 1, "robot <id>", func() error { return c.get(robotPath(args[0])) })
	case "robot-create":
		err = needN(args, 1, "robot-create <file.json|->", func() error {
			body, err := readJSONArg(args[0])
			if err != nil {
				return err
			}
			return c.post("/api/v1/robots", body)
		})
	case "robot-set":
		err = needN(args, 2, "robot-set <id> <file.json|->", func() error {
			body, err := readJSONArg(args[1])
			if err != nil {
				return err
			}
			return c.do(http.MethodPut, robotPath(args[0]), body)
		})
	case "robot-rm":
		err = needN(args, 1, "robot-rm <id>", func() error { return c.del(robotPath(args[0])) })
	case "robot-tokens":
		err = needN(args, 1, "robot-tokens <id>", func() error { return c.get(robotPath(args[0]) + "/tokens") })
	case "robot-token-create":
		err = needN(args, 3, "robot-token-create <id> <name> <scopes> [days]", func() error {
			body := map[string]any{"name": args[1], "scopes": strings.Split(args[2], ",")}
			if len(args) > 3 {
				days, err := strconv.Atoi(args[3])
				if err != nil {
					return fmt.Errorf("days: %w", err)
				}
				body["expires_in_days"] = days
			}
			return c.post(robotPath(args[0])+"/tokens", body)
		})
	case "robot-token-rotate":
		err = needN(args, 2, "robot-token-rotate <id> <tid> [grace-hours]", func() error {
			body := map[string]any{}
			if len(args) > 2 {
				h, err := strconv.Atoi(args[2])
				if err != nil {
					return fmt.Errorf("grace-hours: %w", err)
				}
				body["grace_hours"] = h
			}
			return c.post(robotPath(args[0])+"/tokens/"+url.PathEscape(args[1])+"/rotate", body)
		})
	case "robot-token-revoke":
		err = needN(args, 2, "robot-token-revoke <id> <tid>", func() error {
			return c.del(robotPath(args[0]) + "/tokens/" + url.PathEscape(args[1]))
		})
	case "robot-keys":
		err = needN(args, 1, "robot-keys <id>", func() error { return c.get(robotPath(args[0]) + "/keys") })
	case "robot-key-add":
		err = needN(args, 2, "robot-key-add <id> <pubkey-file|->", func() error {
			b, err := readArg(args[1])
			if err != nil {
				return err
			}
			return c.post(robotPath(args[0])+"/keys", map[string]any{"public_key": strings.TrimSpace(string(b))})
		})
	case "robot-key-rm":
		err = needN(args, 2, "robot-key-rm <id> <kid>", func() error {
			return c.del(robotPath(args[0]) + "/keys/" + url.PathEscape(args[1]))
		})
	case "teams":
		err = c.get("/api/v1/teams")
	case "team":
		err = needN(args, 1, "team <id>", func() error { return c.get(teamPath(args[0])) })
	case "team-create":
		err = needN(args, 1, "team-create <file.json|->", func() error {
			body, err := readJSONArg(args[0])
			if err != nil {
				return err
			}
			return c.post("/api/v1/teams", body)
		})
	case "team-set":
		err = needN(args, 2, "team-set <id> <file.json|->", func() error {
			body, err := readJSONArg(args[1])
			if err != nil {
				return err
			}
			return c.do(http.MethodPut, teamPath(args[0]), body)
		})
	case "team-rm":
		err = needN(args, 1, "team-rm <id>", func() error { return c.del(teamPath(args[0])) })
	case "repo-rules":
		q := ""
		if len(args) > 0 {
			q = "?team=" + url.QueryEscape(args[0])
		}
		err = c.get("/api/v1/repo-rules" + q)
	case "repo-rule-create":
		err = needN(args, 3, "repo-rule-create <team-id> <pattern> <reviewer|watcher>", func() error {
			team, err := strconv.ParseInt(args[0], 10, 64)
			if err != nil {
				return fmt.Errorf("team id: %w", err)
			}
			return c.post("/api/v1/repo-rules", map[string]any{"team_id": team, "pattern": args[1], "role": args[2]})
		})
	case "repo-rule-set":
		err = needN(args, 4, "repo-rule-set <id> <team-id> <pattern> <reviewer|watcher>", func() error {
			team, err := strconv.ParseInt(args[1], 10, 64)
			if err != nil {
				return fmt.Errorf("team id: %w", err)
			}
			return c.do(http.MethodPut, "/api/v1/repo-rules/"+url.PathEscape(args[0]), map[string]any{"team_id": team, "pattern": args[2], "role": args[3]})
		})
	case "repo-rule-rm":
		err = needN(args, 1, "repo-rule-rm <id>", func() error { return c.del("/api/v1/repo-rules/" + url.PathEscape(args[0])) })
	case "oidc-provider-rm":
		err = needN(args, 1, "oidc-provider-rm <id>", func() error { return c.del("/api/v1/oidc-providers/" + url.PathEscape(args[0])) })
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tullictl:", err)
		os.Exit(1)
	}
}

// readJSONArg reads a JSON document from a file, or stdin for "-".
// aiWaive waives the items of an ai-summary answer (edited: delete the
// items you doubt), with the summary attached for the audit.
func aiWaive(c *client, reason string) error {
	var sum struct {
		Items []struct {
			Kind        string `json:"kind"`
			RepoID      int64  `json:"repo_id"`
			LeakID      string `json:"leak_id,omitempty"`
			Fingerprint string `json:"fingerprint,omitempty"`
		} `json:"items"`
		Ref json.RawMessage `json:"ai_summary"`
	}
	if err := json.NewDecoder(os.Stdin).Decode(&sum); err != nil {
		return fmt.Errorf("summary on stdin (the output of ai-summary): %w", err)
	}
	if len(sum.Ref) == 0 {
		return fmt.Errorf("summary on stdin has no ai_summary")
	}
	return c.post("/api/v1/triage/bulk", map[string]any{"decision": "waive", "reason": reason, "items": sum.Items, "ai_summary": sum.Ref})
}

func robotPath(id string) string { return "/api/v1/robots/" + url.PathEscape(id) }

func userPath(id string) string { return "/api/v1/users/" + url.PathEscape(id) }

// readArg reads a file, or stdin for "-".
func readArg(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}

func teamPath(id string) string { return "/api/v1/teams/" + url.PathEscape(id) }

func readJSONArg(path string) (json.RawMessage, error) {
	var b []byte
	var err error
	if path == "-" {
		b, err = io.ReadAll(os.Stdin)
	} else {
		b, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	if !json.Valid(b) {
		return nil, fmt.Errorf("%s is not valid JSON", path)
	}
	return b, nil
}

// settingValue is the API value for setting-set: a JSON array or string is
// sent as is; anything else is text (several words joined by commas, so
// "upstream_hosts github.com gitlab.com" works), which every setting accepts.
func settingValue(args []string) json.RawMessage {
	if len(args) == 1 {
		a := strings.TrimSpace(args[0])
		if strings.HasPrefix(a, "[") || strings.HasPrefix(a, `"`) {
			if json.Valid([]byte(a)) {
				return json.RawMessage(a)
			}
		}
	}
	b, _ := json.Marshal(strings.Join(args, ","))
	return b
}

// blockCmd handles both block and unblock: <repoID> <ref|-> <reason...>.
func blockCmd(c *client, args []string, verb string) error {
	if len(args) < 3 {
		return fmt.Errorf("%s <repoID> <ref|-> <reason...>", verb)
	}
	return c.post(fmt.Sprintf("/api/v1/repos/%s/%s", args[0], verb), map[string]any{
		"ref":    refArg(args[1]),
		"reason": strings.Join(args[2:], " "),
	})
}

func overrideCmd(c *client, args []string) error {
	if len(args) < 4 {
		return fmt.Errorf("override <repoID> <ref|-> <fingerprint|leak_id> <reason...>")
	}
	return c.post(fmt.Sprintf("/api/v1/repos/%s/overrides", args[0]), findingTarget(args[2], map[string]any{
		"ref":    refArg(args[1]),
		"reason": strings.Join(args[3:], " "),
	}))
}

// findingTarget sets leak_id for a leak ID (32 hex characters, as the repo
// API shows it) and fingerprint otherwise.
func findingTarget(id string, body map[string]any) map[string]any {
	isLeak := len(id) == 32
	for _, c := range id {
		isLeak = isLeak && (c >= '0' && c <= '9' || c >= 'a' && c <= 'f')
	}
	if isLeak {
		body["leak_id"] = id
	} else {
		body["fingerprint"] = id
	}
	return body
}

// updateCmd decides on a staged upstream update: <repoID> <updateID> <reason...>.
func updateCmd(c *client, args []string, action string) error {
	if len(args) < 3 {
		return fmt.Errorf("update-%s <repoID> <updateID> <reason...>", action)
	}
	return c.post(fmt.Sprintf("/api/v1/repos/%s/updates/%s/%s", args[0], args[1], action), map[string]any{
		"reason": strings.Join(args[2:], " "),
	})
}

// refArg maps the "-" sentinel to "" (repo-wide).
func refArg(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

func needN(args []string, n int, usageLine string, fn func() error) error {
	if len(args) < n {
		return fmt.Errorf("usage: %s", usageLine)
	}
	return fn()
}

type client struct {
	base  string
	token string
}

// get prints a GET response. For a paged list it follows next_cursor and
// prints all items as one list.
func (c *client) get(path string) error {
	var all []json.RawMessage
	for page := path; ; {
		raw, err := c.call(http.MethodGet, page, nil)
		if err != nil {
			fmt.Println(pretty(raw))
			return err
		}
		var l struct {
			Items      []json.RawMessage `json:"items"`
			NextCursor *string           `json:"next_cursor"`
		}
		if json.Unmarshal(raw, &l) != nil || l.Items == nil || (l.NextCursor == nil && all == nil) {
			fmt.Println(pretty(raw)) // not a paged list, or a single page
			return nil
		}
		all = append(all, l.Items...)
		if l.NextCursor == nil {
			out, _ := json.Marshal(map[string]any{"items": all, "next_cursor": nil})
			fmt.Println(pretty(out))
			return nil
		}
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		page = path + sep + "cursor=" + url.QueryEscape(*l.NextCursor)
	}
}
func (c *client) post(path string, body any) error {
	return c.do(http.MethodPost, path, body)
}
func (c *client) del(path string) error { return c.do(http.MethodDelete, path, nil) }

func (c *client) do(method, path string, body any) error {
	raw, err := c.call(method, path, body)
	fmt.Println(pretty(raw))
	return err
}

// call sends one request and returns the body; an error status is an error
// (the body then holds the problem+json details).
func (c *client) call(method, path string, body any) ([]byte, error) {
	var buf io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		buf = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.base+path, buf)
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return raw, fmt.Errorf("server returned %s", resp.Status)
	}
	return raw, nil
}

// pretty re-indents a JSON response for the terminal, or returns it verbatim.
func pretty(raw []byte) string {
	var out bytes.Buffer
	if json.Indent(&out, raw, "", "  ") == nil {
		return out.String()
	}
	return string(raw)
}

func usage() {
	fmt.Fprintln(os.Stderr, strings.TrimSpace(`
tullictl — client for the tulli web API (set TULLI_URL, TULLI_TOKEN)

  repos
  repo          <id>
  repo-rm       <id>                             (admin; removes mirror + all data)
  block         <repoID> <ref|-> <reason...>     (- = repo-wide)
  unblock       <repoID> <ref|-> <reason...>
  override      <repoID> <ref|-> <fingerprint|leak_id> <reason...>
  user-create   <role> <kind> <email|robot-name> [display name]
  password-link <userID>                         (admin; one-time set-password link, 24h)
  users                                          (admin; people, robots are under robots)
  user          <userID>
  user-set      <userID> <file.json|->           (admin; PUT {name,email,role,disabled}, in full)
  user-rm       <userID>                         (admin; deletes the person, history keeps the name)
  keys          <userID>                         (admin; their SSH keys)
  key-add       <userID> <pubkey-file|->
  key-rm        <userID> <keyID>
  tokens                                         (your tokens)
  token-new     <name> <scopes> [days]           scopes: git,api:read,api; days: expiry (default never)
  token         <tokenID>                        (one of your tokens)
  token-revoke  <tokenID>
  token-create  <userID> <name> <scopes> [days]  (admin; e.g. a robot's git token)
  refresh       <repoID>                         (update now; changes are staged, not served)
  rescan        <repoID>                         (scan full history again; replaces the findings)
  triage        [kind=secret&q=docs&severity=HIGH&repo=1]   (the triage queue, by repo)
  triage-decide <triageID> <accept|dismiss|quarantine> [note...]
  confirm       <repoID> <leak_id|fingerprint> <reason...>   (a real secret: stays blocked, leaves the queue)
  confirm-undo  <repoID> <ackID>
  triage-bulk   <decision> [reason...] < items.json   (one decision for many; items as a JSON array)
  overrides     <repoID>                         (list the repo's waivers)
  fetches       <user_id=N&repo_id=N&contains=SHA> <reason...>   (who fetched what; admin or security officer,
                                                 fetch_records = investigate; audited and mailed to fetch_read_notify)
  fetches-purge                                  (admin: delete fetch records past fetch_retention now)
  my-fetches                                     (what tulli keeps about your own fetches)
  release <kind> <id-or-key> <reason...>         (free an object from Terraform; kind: user team repo_rule
                                                  webhook oidc_provider ai_reviewer ai_waive_rule setting override)
  override-rm   <repoID> <overrideID>            (remove a waiver: the findings block again)
  update-approve     <repoID> <updateID> <reason...>   (release a held tag move)
  update-reject      <repoID> <updateID> <reason...>
  update-promote-now <repoID> <updateID> <reason...>   (admin; skips the cooldown, not the scan)
  cooldown      <repoID> <duration|default>      (admin; e.g. 24h, 0 = as soon as scanned)
  settings                                       (admin; runtime settings)
  setting       <key>                            (admin)
  setting-set   <key> <value...>                 (admin; e.g. upstream_hosts github.com go.googlesource.com)
  setting-reset <key>                            (admin; back to the env value)
  oidc-providers                                 (admin; sign-in providers)
  oidc-provider <id>                             (admin)
  oidc-provider-create <file.json|->             (admin)
  oidc-provider-set <id> <file.json|->           (admin; slug and type stay)
  oidc-provider-rm <id>                          (admin; refused while accounts are linked)
  sso-link <user-id> <provider-id>               (admin; convert a local account at its next SSO sign-in)
  sso-link-show <user-id>                        (admin)
  sso-link-rm <user-id>                          (admin)
  totp <user-id>                                 (admin; two-factor sign-in status)
  totp-reset <user-id>                           (admin; remove it, sign them out; not your own)
  ai-reviewers                                   (admin; AI pre-review, spec §6.8)
  ai-reviewer <id> | ai-reviewer-rm <id> | ai-reviewer-test <id>   (admin)
  ai-reviewer-create <file.json|->               (admin)
  ai-reviewer-set <id> <file.json|->             (admin; replaces it)
  ai-reviews <repoID>                            (viewer; the repo's AI suggestions)
  ai-review  <repoID> <leak_id|fingerprint>      (reviewer; ask for a review now)
  ai-summary < items.json                        (reviewer; AI summary before a bulk waive)
  ai-waive <reason...> < summary.json            (reviewer; waive the items left in ai-summary's output)
  ai-waive-rules | ai-waive-rule <id> | ai-waive-rule-rm <id>      (admin; auto-waive rules)
  ai-waive-rule-create <file.json|->             (admin; off unless "enabled": true)
  ai-waive-rule-set <id> <file.json|->           (admin; replaces it)
  ai-auto-waivers [repoID]                       (viewer; what the AI waived)
  robots | robot <id>                            (admin; robot users)
  robot-create <file.json|->                     (admin; {"name","role","description","disabled","confirm_admin"})
  robot-set <id> <file.json|->                   (admin; replaces it)
  robot-rm <id>                                  (admin; with its tokens and keys)
  robot-tokens <id>                              (admin)
  robot-token-create <id> <name> <scopes> [days] (admin; e.g. git,api:read; 1-365 days, default 90)
  robot-token-rotate <id> <tid> [grace-hours]    (admin; default 24, 0 = cut off now)
  robot-token-revoke <id> <tid>                  (admin)
  robot-keys <id> | robot-key-add <id> <file|->  (admin)
  robot-key-rm <id> <kid>                        (admin)

Staged updates and their ids are listed under "refresh" in: tullictl repo <id>`))
}

// tokenBody builds a token request from <name> <scopes> [days].
func tokenBody(args []string) (map[string]any, error) {
	body := map[string]any{"name": args[0], "scopes": strings.Split(args[1], ",")}
	if len(args) > 2 {
		days, err := strconv.Atoi(args[2])
		if err != nil {
			return nil, fmt.Errorf("days: %w", err)
		}
		body["expires_in_days"] = days
	}
	return body, nil
}
