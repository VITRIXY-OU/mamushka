package mamushka

import (
	"testing"
	"time"
)

// What the README says: Open is always true; RS256 before the switch, and a separate Reader for the trial token.
func TestReadme(t *testing.T) {
	f := setup(t)
	delete(f.Q, "kid")
	e, err := NewEntry(f.Q)
	if err != nil {
		t.Fatal(err)
	}
	l, err := List([]map[string]any{f.A, f.B}, []map[string]any{e})
	if err != nil {
		t.Fatal(err)
	}
	r := func(a string) *Reader {
		return &Reader{Fetch: func() ([]byte, error) { return l, nil }, Accept: []string{a}, Open: true, Sealed: true, MaxAge: 5 * time.Minute, MinRefetch: 30 * time.Second}
	}
	want(t, "existing", r("RS256").Verify(rs(t, f.r1, "rsa-1")), nil)
	want(t, "trial", r("ML-DSA-65").Verify(pq(t, f.q2, e["kid"].(string))), nil)
}
