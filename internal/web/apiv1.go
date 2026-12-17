package web

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"codeberg.org/qwc/tulli/internal/fielderr"
)

// API v1 conventions (spec §5.8): problem+json errors, list envelopes and
// cursor paging. The routes themselves are in server.go under /api/v1.

// --- errors (RFC 9457) ---

// fieldError names one bad field of a request body, by its JSON path.
type fieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
}

type problem struct {
	Type   string       `json:"type"`
	Title  string       `json:"title"`
	Status int          `json:"status"`
	Detail string       `json:"detail"`
	Errors []fieldError `json:"errors,omitempty"`
}

func writeProblem(w http.ResponseWriter, code int, detail string, fields ...fieldError) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(problem{Type: "about:blank", Title: http.StatusText(code), Status: code,
		Detail: detail, Errors: fields})
}

// writeError answers err; a validation error that names its field
// (internal/fielderr) becomes a field error.
func writeError(w http.ResponseWriter, code int, err error) {
	if f := fieldOf(err); f != "" && code < 500 {
		writeProblem(w, code, err.Error(), fieldError{Field: f, Message: err.Error()})
		return
	}
	writeErr(w, code, err.Error())
}

// fieldOf is the request field err is about, or "".
func fieldOf(err error) string {
	f, _ := fielderr.Field(err)
	return f
}

// writeErr answers an API error as problem+json.
func writeErr(w http.ResponseWriter, code int, msg string) { writeProblem(w, code, msg) }

// decode reads a strict JSON body (unknown fields refused). A bad body is a
// 400 naming the field when the decoder knows it.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil {
		return true
	}
	if f, ok := decodeField(err); ok {
		writeProblem(w, http.StatusBadRequest, "invalid JSON body: "+f.Field+": "+f.Message, f)
		return false
	}
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		writeProblem(w, http.StatusRequestEntityTooLarge, "the body is larger than 1 MiB")
		return false
	}
	if errors.Is(err, io.EOF) {
		writeProblem(w, http.StatusBadRequest, "the body is empty; send a JSON object")
		return false
	}
	writeProblem(w, http.StatusBadRequest, "invalid JSON body")
	return false
}

// decodeField maps a decoder error to the field it is about: a value of the
// wrong type, or a field the object does not have.
func decodeField(err error) (fieldError, bool) {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) && te.Field != "" {
		return fieldError{Field: te.Field, Message: "must be " + jsonKind(te.Type.Kind().String())}, true
	}
	// encoding/json has no type for this one: `json: unknown field "x"`.
	if msg := err.Error(); strings.HasPrefix(msg, `json: unknown field "`) {
		name := strings.TrimSuffix(strings.TrimPrefix(msg, `json: unknown field "`), `"`)
		return fieldError{Field: name, Message: "unknown field"}, true
	}
	return fieldError{}, false
}

func jsonKind(goKind string) string {
	switch goKind {
	case "string":
		return "a string"
	case "bool":
		return "true or false"
	case "slice", "array":
		return "an array"
	case "map", "struct", "ptr":
		return "an object"
	case "int", "int8", "int16", "int32", "int64", "uint", "uint8", "uint16", "uint32", "uint64":
		return "an integer"
	case "float32", "float64":
		return "a number"
	}
	return "a " + goKind
}

// --- lists ---

const (
	defaultLimit = 100
	maxLimit     = 500
)

type listJSON[T any] struct {
	Items      []T     `json:"items"`
	NextCursor *string `json:"next_cursor"`
}

// writeList answers a list that does not page.
func writeList[T any](w http.ResponseWriter, items []T) {
	if items == nil {
		items = []T{}
	}
	writeJSON(w, http.StatusOK, listJSON[T]{Items: items})
}

// pageReq is a parsed ?limit=&cursor=.
type pageReq struct {
	limit int
	after int64 // 0 = from the start
}

// parsePage reads ?limit= and ?cursor=, answering 400 on a bad one.
func parsePage(w http.ResponseWriter, r *http.Request) (pageReq, bool) {
	p := pageReq{limit: defaultLimit}
	q := r.URL.Query()
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > maxLimit {
			writeProblem(w, http.StatusBadRequest, "limit must be 1 to "+strconv.Itoa(maxLimit),
				fieldError{Field: "limit", Message: "must be an integer from 1 to " + strconv.Itoa(maxLimit)})
			return p, false
		}
		p.limit = n
	}
	if s := q.Get("cursor"); s != "" {
		id, ok := decodeCursor(s)
		if !ok {
			writeProblem(w, http.StatusBadRequest, "invalid cursor", fieldError{Field: "cursor", Message: "use next_cursor from the previous page"})
			return p, false
		}
		p.after = id
	}
	return p, true
}

func encodeCursor(id int64) string {
	return base64.RawURLEncoding.EncodeToString([]byte("id:" + strconv.FormatInt(id, 10)))
}

func decodeCursor(s string) (int64, bool) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || !strings.HasPrefix(string(b), "id:") {
		return 0, false
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(string(b), "id:"), 10, 64)
	return id, err == nil && id > 0
}

// pageOf cuts one page from items, which are ordered by id (ascending, or
// descending with desc): those after the cursor, at most limit, and the
// cursor of the next page if more follow. The cursor is a position, not an
// index, so rows added or deleted between pages do not shift it.
func pageOf[T any](items []T, id func(T) int64, desc bool, p pageReq) ([]T, *string) {
	start := 0
	if p.after != 0 {
		start = len(items)
		for i, it := range items {
			if (!desc && id(it) > p.after) || (desc && id(it) < p.after) {
				start = i
				break
			}
		}
	}
	rest := items[start:]
	if len(rest) <= p.limit {
		return rest, nil
	}
	page := rest[:p.limit]
	next := encodeCursor(id(page[len(page)-1]))
	return page, &next
}

// writePage answers one page of items (ordered by id, see pageOf).
func writePage[T any](w http.ResponseWriter, p pageReq, items []T, id func(T) int64, desc bool) {
	page, next := pageOf(items, id, desc, p)
	if page == nil {
		page = []T{}
	}
	writeJSON(w, http.StatusOK, listJSON[T]{Items: page, NextCursor: next})
}

// optNum is v, or null when it is zero (an id or count that is not set).
func optNum[T int | int64](v T) *T {
	if v == 0 {
		return nil
	}
	return &v
}

// optStr is s, or null when it is empty.
func optStr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// nonNil is s, or an empty slice: a list field is [] in JSON, never null.
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
