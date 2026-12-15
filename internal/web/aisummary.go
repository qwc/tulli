package web

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"codeberg.org/qwc/tulli/internal/aireview"
	"codeberg.org/qwc/tulli/internal/auth"
)

// Stage 2a of spec §6.8: before waiving a batch the AI called likely false
// positives, the enabled reviewer summarizes it. Nothing is stored. The
// answer carries a token: an HMAC over the summary, the reviewer, the
// prompt version, an expiry and the items it covered, so the bulk waive can
// record in its audit event a summary tulli really produced, and only for
// items that summary covered.

const aiSummaryTTL = time.Hour

// aiSummaryRef is what a bulk waive carries of the summary it follows.
type aiSummaryRef struct {
	Summary       string   `json:"summary"`
	Reviewer      string   `json:"reviewer"`
	PromptVersion string   `json:"prompt_version"`
	Covered       []string `json:"covered"` // "<repoID>:<key>" of every summarized item
	Expires       int64    `json:"expires"` // unix seconds
	Token         string   `json:"token"`
}

type aiSummaryItemJSON struct {
	bulkItem
	Suggestion string  `json:"suggestion"`
	Confidence float64 `json:"confidence"`
	LookSingly bool    `json:"look_singly"`
	Why        string  `json:"why,omitempty"`
}

type aiSummaryJSON struct {
	Summary         string              `json:"summary"`
	SuggestedReason string              `json:"suggested_reason"`
	Reviewer        string              `json:"reviewer"`
	PromptVersion   string              `json:"prompt_version"`
	Items           []aiSummaryItemJSON `json:"items"`
	// Ref goes back with the bulk waive as "ai_summary".
	Ref aiSummaryRef `json:"ai_summary"`
}

type aiSummaryReq struct {
	Items []bulkItem `json:"items"`
}

func coveredKey(repoID int64, key string) string { return strconv.FormatInt(repoID, 10) + ":" + key }

func (s *Server) aiSummaryKey() []byte {
	m := hmac.New(sha256.New, s.sessions.secret)
	m.Write([]byte("tulli-ai-summary"))
	return m.Sum(nil)
}

func (s *Server) aiSummaryMAC(ref aiSummaryRef) string {
	covered := slices.Sorted(slices.Values(ref.Covered))
	m := hmac.New(sha256.New, s.aiSummaryKey())
	for _, part := range []string{ref.Summary, ref.Reviewer, ref.PromptVersion, strconv.FormatInt(ref.Expires, 10), strings.Join(covered, "\n")} {
		fmt.Fprintf(m, "%d:%s\x00", len(part), part)
	}
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// checkAISummary verifies a bulk waive's summary: genuine, not expired,
// and covering every item.
func (s *Server) checkAISummary(ref aiSummaryRef, items []bulkItem, now time.Time) error {
	if !hmac.Equal([]byte(s.aiSummaryMAC(ref)), []byte(ref.Token)) {
		return errors.New("the AI summary does not match its token")
	}
	if now.Unix() > ref.Expires {
		return errors.New("the AI summary has expired; prepare the bulk waive again")
	}
	covered := map[string]bool{}
	for _, c := range ref.Covered {
		covered[c] = true
	}
	for i, it := range items {
		key, ie := ackKey(strings.TrimSpace(it.LeakID), strings.TrimSpace(it.Fingerprint))
		if ie != nil || !covered[coveredKey(it.RepoID, key)] {
			return fmt.Errorf("item %d was not in the AI summary", i+1)
		}
	}
	return nil
}

// applyAISummary validates the items and asks the reviewer.
func (s *Server) applyAISummary(r *http.Request, items []bulkItem, me auth.Identity) (aiSummaryJSON, *bulkError) {
	if s.aiStore == nil || s.aiWorker == nil {
		return aiSummaryJSON{}, &bulkError{code: http.StatusServiceUnavailable, msg: "AI pre-review is not running in this process"}
	}
	var sitems []aireview.SummaryItem
	var invalid []bulkInvalid
	for i, it := range items {
		if strings.ToLower(it.Kind) != "secret" {
			invalid = append(invalid, bulkInvalid{i, "only secrets can be summarized"})
			continue
		}
		key, ie := ackKey(strings.TrimSpace(it.LeakID), strings.TrimSpace(it.Fingerprint))
		if ie != nil {
			invalid = append(invalid, bulkInvalid{i, ie.msg})
			continue
		}
		if ie := s.mayDecide(r.Context(), me, it.RepoID); ie != nil {
			return aiSummaryJSON{}, &bulkError{code: ie.code, msg: "nothing was summarized: " + ie.msg}
		}
		sitems = append(sitems, aireview.SummaryItem{RepoID: it.RepoID, Key: key})
	}
	if len(invalid) > 0 {
		return aiSummaryJSON{}, &bulkError{code: http.StatusBadRequest, msg: "nothing was summarized", invalid: invalid}
	}
	sum, err := s.aiWorker.Summarize(r.Context(), sitems)
	var ie aireview.ItemsError
	switch {
	case errors.As(err, &ie):
		be := &bulkError{code: http.StatusBadRequest, msg: "nothing was summarized"}
		for _, x := range ie {
			be.invalid = append(be.invalid, bulkInvalid{x.Index, x.Msg})
		}
		return aiSummaryJSON{}, be
	case errors.Is(err, aireview.ErrNoReviewer):
		return aiSummaryJSON{}, &bulkError{code: http.StatusConflict, msg: err.Error()}
	case errors.Is(err, aireview.ErrBudget):
		return aiSummaryJSON{}, &bulkError{code: http.StatusTooManyRequests, msg: err.Error()}
	case err != nil:
		s.log.Warn("ai summary failed", "err", err)
		return aiSummaryJSON{}, &bulkError{code: http.StatusBadGateway, msg: "the AI summary failed: " + err.Error()}
	}
	out := aiSummaryJSON{Summary: sum.Text, SuggestedReason: sum.SuggestedReason, Reviewer: sum.Reviewer, PromptVersion: sum.PromptVersion}
	ref := aiSummaryRef{Summary: sum.Text, Reviewer: sum.Reviewer, PromptVersion: sum.PromptVersion,
		Expires: time.Now().Add(aiSummaryTTL).Unix()}
	for _, it := range sum.Items {
		bi := bulkItem{Kind: "secret", RepoID: it.RepoID}
		if leak, ok := strings.CutPrefix(it.Key, "leak:"); ok {
			bi.LeakID = leak
		} else {
			bi.Fingerprint = it.Key
		}
		out.Items = append(out.Items, aiSummaryItemJSON{bulkItem: bi, Suggestion: it.Suggestion,
			Confidence: roundConfidence(it.Confidence), LookSingly: it.LookSingly, Why: it.Why})
		ref.Covered = append(ref.Covered, coveredKey(it.RepoID, it.Key))
	}
	ref.Token = s.aiSummaryMAC(ref)
	out.Ref = ref
	return out, nil
}

func roundConfidence(c float64) float64 { return float64(int(c*100+0.5)) / 100 }

func (s *Server) apiTriageAISummary(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	var req aiSummaryReq
	if !decode(w, r, &req) {
		return
	}
	out, be := s.applyAISummary(r, req.Items, me)
	if be != nil {
		body := map[string]any{"error": be.msg}
		if be.invalid != nil {
			body["invalid"] = be.invalid
		}
		writeJSON(w, be.code, body)
		return
	}
	s.audit(r, "ai-summary", "success", me.Login, me.UserID, "tulli.ai.reviewer", out.Reviewer,
		"tulli.ai.prompt_version", out.PromptVersion, "tulli.bulk.count", len(out.Items))
	writeJSON(w, http.StatusOK, out)
}

// --- HTML ---

// aiSummaryRow is one summarized item on the page.
type aiSummaryRow struct {
	aiSummaryItemJSON
	Value    string // the bulk checkbox value
	Repo     string
	RuleID   string
	FilePath string
	Line     int
}

type aiSummaryView struct {
	aiSummaryJSON
	Rows []aiSummaryRow
}

// htmlTriageAISummary is "Prepare bulk waive": the triage page with the
// summary and a waive form, items that stand out unticked.
func (s *Server) htmlTriageAISummary(w http.ResponseWriter, r *http.Request, me auth.Identity) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	var items []bulkItem
	for _, v := range slices.Compact(slices.Sorted(slices.Values(r.Form["item"]))) {
		it, ok := parseBulkItem(v)
		if !ok {
			http.Error(w, "bad item", http.StatusBadRequest)
			return
		}
		items = append(items, it)
	}
	ret := safeReturn(r.FormValue("return"), "/triage")
	res, err := s.buildTriage(r.Context(), parseTriageFilter(queryOf(ret)), me)
	if err != nil {
		http.Error(w, "building the triage queue failed", http.StatusInternalServerError)
		return
	}
	out, be := s.applyAISummary(r, items, me)
	if be != nil {
		s.render(w, r, be.code, "triage", me, "Triage", triageView{triageResult: res, Return: ret, Error: be.text()})
		return
	}
	s.audit(r, "ai-summary", "success", me.Login, me.UserID, "tulli.ai.reviewer", out.Reviewer,
		"tulli.ai.prompt_version", out.PromptVersion, "tulli.bulk.count", len(out.Items))
	type groupRef struct {
		repo string
		g    findingGroup
	}
	known := map[string]groupRef{}
	for _, tr := range res.Repos {
		for _, g := range tr.Secrets {
			known[coveredKey(tr.RepoID, g.AckKey())] = groupRef{tr.Repo, g}
		}
	}
	v := &aiSummaryView{aiSummaryJSON: out}
	for _, it := range out.Items {
		key := it.Fingerprint
		if it.LeakID != "" {
			key = "leak:" + it.LeakID
		}
		row := aiSummaryRow{aiSummaryItemJSON: it, Value: "s:" + coveredKey(it.RepoID, key)}
		if gr, ok := known[coveredKey(it.RepoID, key)]; ok {
			row.Repo, row.RuleID, row.FilePath, row.Line = gr.repo, gr.g.RuleID, gr.g.FilePath, gr.g.Line
		}
		v.Rows = append(v.Rows, row)
	}
	s.render(w, r, http.StatusOK, "triage", me, "Triage", triageView{triageResult: res, Return: ret, AISummary: v})
}
