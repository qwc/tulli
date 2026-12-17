package fielderr

import (
	"errors"
	"fmt"
	"testing"
)

func TestField(t *testing.T) {
	inner := errors.New("at most 50 entries")
	err := fmt.Errorf("saving: %w", Errorf("role_map.admin", "role_map.admin: %w", inner))
	if f, ok := Field(err); !ok || f != "role_map.admin" {
		t.Errorf("Field = %q %v", f, ok)
	}
	if !errors.Is(err, inner) {
		t.Error("the wrapped error is lost")
	}
	if New("name", "give it a name").Error() != "give it a name" {
		t.Error("the message must stay the plain text the UI shows")
	}
	if _, ok := Field(errors.New("x")); ok {
		t.Error("a plain error names no field")
	}
}
