package web

import (
	"fmt"
	"testing"
)

// pageOf keeps its place by id, in both directions, also when the row the
// cursor names is gone.
func TestPageOf(t *testing.T) {
	id := func(n int64) int64 { return n }
	asc := []int64{2, 4, 6, 8, 10}
	desc := []int64{10, 8, 6, 4, 2}
	cases := []struct {
		items []int64
		desc  bool
		after int64
		limit int
		want  string
		next  int64 // 0 = last page
	}{
		{asc, false, 0, 2, "[2 4]", 4},
		{asc, false, 4, 2, "[6 8]", 8},
		{asc, false, 8, 2, "[10]", 0},
		{asc, false, 5, 2, "[6 8]", 8}, // the cursor's row was deleted
		{asc, false, 10, 2, "[]", 0},
		{desc, true, 0, 2, "[10 8]", 8},
		{desc, true, 8, 2, "[6 4]", 4},
		{desc, true, 7, 3, "[6 4 2]", 0},
		{desc, true, 2, 3, "[]", 0},
		{asc, false, 0, 5, "[2 4 6 8 10]", 0},
	}
	for _, c := range cases {
		page, next := pageOf(c.items, id, c.desc, pageReq{limit: c.limit, after: c.after})
		if page == nil {
			page = []int64{}
		}
		if fmt.Sprint(page) != c.want {
			t.Errorf("after %d limit %d desc %v: page %v, want %s", c.after, c.limit, c.desc, page, c.want)
		}
		switch {
		case c.next == 0 && next != nil:
			t.Errorf("after %d: a next cursor on the last page", c.after)
		case c.next != 0 && (next == nil || *next != encodeCursor(c.next)):
			t.Errorf("after %d: next cursor wrong", c.after)
		}
	}
	if id, ok := decodeCursor(encodeCursor(42)); !ok || id != 42 {
		t.Error("cursor does not round-trip")
	}
}
