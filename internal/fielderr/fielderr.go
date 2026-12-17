// Package fielderr is a validation error that names the request field it is
// about, so the API can report it as a field error (spec §5.8) while the web
// UI keeps showing the plain message.
package fielderr

import (
	"errors"
	"fmt"
)

// Error is a validation error about one field. Field is its JSON path in
// the request body, such as "events[1]" or "role_map.admin".
type Error struct {
	Field string
	err   error
}

// Error is the message alone: the UI shows it as before.
func (e *Error) Error() string { return e.err.Error() }

func (e *Error) Unwrap() error { return e.err }

// New is an error about field with this message.
func New(field, msg string) error { return &Error{Field: field, err: errors.New(msg)} }

// Errorf is an error about field; the format may wrap with %w.
func Errorf(field, format string, a ...any) error {
	return &Error{Field: field, err: fmt.Errorf(format, a...)}
}

// Field reports the field err is about, if it names one.
func Field(err error) (string, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e.Field, true
	}
	return "", false
}
