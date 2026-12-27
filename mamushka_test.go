package mamushka

import (
	"context"
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type M = map[string]any

func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

type fixture struct {
	r1, r2 *rsa.PrivateKey
	q2     *mldsa.PrivateKey
	A, B   M // classical keys: rsa-1 stays, rsa-2 changes
	Q      M // new key for rsa-2
}

func setup(t *testing.T) fixture {
	t.Helper()
	r1, e1 := rsa.GenerateKey(rand.Reader, 2048)
	r2, e2 := rsa.GenerateKey(rand.Reader, 2048)
	q2, e3 := mldsa.GenerateKey(mldsa.MLDSA65())
	if err := errors.Join(e1, e2, e3); err != nil {
		t.Fatal(err)
	}
	pub := func(k *rsa.PrivateKey, kid string) M {
		return M{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": enc(k.N.Bytes()), "e": enc(big.NewInt(int64(k.E)).Bytes())}
	}
	return fixture{r1, r2, q2, pub(r1, "rsa-1"), pub(r2, "rsa-2"),
		M{"kty": "AKP", "use": "sig", "alg": "ML-DSA-65", "kid": "rsa-2", "pub": enc(q2.PublicKey().Bytes())}}
}

func wrap(t *testing.T, o, c M) M {
	t.Helper()
	w, err := Wrap(o, c)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// with builds an entry without the checks of Wrap, to test badly built sets.
func with(o M, in any) M {
	r := M{}
	for k, v := range o {
		r[k] = v
	}
	r[Member] = in
	return r
}

func doc(keys ...M) []byte { b, _ := json.Marshal(M{"keys": keys}); return b }

func input(alg, kid string) string {
	return enc([]byte(`{"alg":"`+alg+`","kid":"`+kid+`"}`)) + "." + enc([]byte(`{"sub":"u1"}`))
}

func rs(t *testing.T, k *rsa.PrivateKey, kid string) string {
	m := input("RS256", kid)
	d := sha256.Sum256([]byte(m))
	s, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return m + "." + enc(s)
}

func pq(t *testing.T, k *mldsa.PrivateKey, kid string) string {
	m := input("ML-DSA-65", kid)
	s, err := k.Sign(rand.Reader, []byte(m), &mldsa.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return m + "." + enc(s)
}

// source returns the documents in order and repeats the last one.
func source(n *int, docs ...[]byte) func() ([]byte, error) {
	return func() ([]byte, error) { d := docs[min(*n, len(docs)-1)]; *n++; return d, nil }
}

func TestReader(t *testing.T) {
	f := setup(t)
	set := doc(wrap(t, f.A, f.A), wrap(t, f.B, f.Q))
	odd := doc(wrap(t, f.A, f.A), wrap(t, f.B, M{"kty": "ZZZ", "alg": "ML-DSA-65", "kid": "rsa-2", "pub": M{"x": 1}}))
	before := doc(f.A, f.B)
	otherKid := with(f.B, M{"kty": "AKP", "alg": "ML-DSA-65", "kid": "other", "pub": f.Q["pub"]})
	old, new_, both := []string{"RS256"}, []string{"ML-DSA-65"}, []string{"RS256", "ML-DSA-65"}

	for _, c := range []struct {
		name   string
		token  string
		accept []string
		open   bool
		docs   [][]byte
		want   error
	}{
		{"did not ask for the new key: unchanged key", rs(t, f.r1, "rsa-1"), old, false, [][]byte{set}, nil},
		{"did not ask for the new key: changed key, signed with the old one", rs(t, f.r2, "rsa-2"), old, false, [][]byte{set}, nil},
		{"did not ask for the new key: new token", pq(t, f.q2, "rsa-2"), old, false, [][]byte{set}, ErrAlg},
		{"asked for the new key: new token", pq(t, f.q2, "rsa-2"), new_, true, [][]byte{set}, nil},
		{"asked for the new key: signed with the old one of the changed key", rs(t, f.r2, "rsa-2"), new_, true, [][]byte{set}, ErrAlg},
		{"asked for the new key: signed with another unchanged old key", rs(t, f.r1, "rsa-1"), new_, true, [][]byte{set}, ErrAlg},
		{"opens but accepts both: the old one of the changed key", rs(t, f.r2, "rsa-2"), both, true, [][]byte{set}, ErrMismatch},
		{"opens but accepts both: unchanged old key (known gap)", rs(t, f.r1, "rsa-1"), both, true, [][]byte{set}, nil},
		{"unknown type inside: that key", pq(t, f.q2, "rsa-2"), new_, true, [][]byte{odd}, ErrUnusable},
		{"unknown type inside: the next key", rs(t, f.r1, "rsa-1"), both, true, [][]byte{odd}, nil},
		{"old copy: downloads again and finds the new key", pq(t, f.q2, "rsa-2"), new_, true, [][]byte{before, set}, nil},
		{"old copy: signed with the old key, rejected", rs(t, f.r2, "rsa-2"), new_, true, [][]byte{before, set}, ErrAlg},
		{"signature by another key", pq(t, setup(t).q2, "rsa-2"), new_, true, [][]byte{set}, ErrSig},
		{"another kid inside", pq(t, f.q2, "rsa-2"), new_, true, [][]byte{doc(otherKid)}, ErrUnusable},
		{"classical set, nothing inside: old token, rejected", rs(t, f.r2, "rsa-2"), new_, true, [][]byte{before}, ErrAlg},
		{"classical set, nothing inside: new token, rejected", pq(t, f.q2, "rsa-2"), new_, true, [][]byte{before}, ErrMismatch},
		{"existing key, nothing inside, and the client accepts its algorithm", rs(t, f.r1, "rsa-1"), both, true, [][]byte{before}, nil},
		{"null inside", pq(t, f.q2, "rsa-2"), new_, true, [][]byte{doc(with(f.B, nil))}, ErrUnusable},
		{"a string inside", pq(t, f.q2, "rsa-2"), new_, true, [][]byte{doc(with(f.B, "hello"))}, ErrUnusable},
		{"two levels of nesting", pq(t, f.q2, "rsa-2"), new_, true, [][]byte{doc(with(f.B, with(f.Q, f.Q)))}, ErrUnusable},
		{"repeated kid", rs(t, f.r1, "rsa-1"), old, false, [][]byte{doc(f.A, f.A)}, ErrUnusable},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := 0
			r := &Reader{Fetch: source(&n, c.docs...), Accept: c.accept, Open: c.open, MaxAge: time.Hour, MinRefetch: time.Minute}
			if got := r.Verify(c.token); !errors.Is(got, c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestNoEndlessDownloads(t *testing.T) {
	f := setup(t)
	n := 0
	r := &Reader{Fetch: source(&n, doc(f.A)), Accept: []string{"RS256"}, MaxAge: 2 * time.Hour, MinRefetch: time.Hour}
	for range 50 {
		if err := r.Verify(rs(t, f.r2, "missing")); !errors.Is(err, ErrNoKey) {
			t.Fatal(err)
		}
	}
	if n != 2 {
		t.Fatalf("%d downloads, want 2", n)
	}
}

func TestWrapRejects(t *testing.T) {
	const rsa = "RSA"
	for n, c := range map[string][2]M{
		"private outside":     {{"kty": rsa, "kid": "a", "d": "x"}, {"kid": "a"}},
		"private inside":      {{"kty": rsa, "kid": "a"}, {"kid": "a", "priv": "x"}},
		"no kid":              {{"kty": rsa}, {"kty": rsa}},
		"empty kid":           {{"kty": rsa, "kid": ""}, {"kid": ""}},
		"different kid":       {{"kty": rsa, "kid": "a"}, {"kid": "b"}},
		"nothing inside":      {{"kty": rsa, "kid": "a"}, nil},
		"two levels":          {{"kty": rsa, "kid": "a"}, {"kid": "a", Member: M{}}},
		"outer not classical": {{"kty": "AKP", "kid": "a"}, {"kty": "AKP", "kid": "a"}},
	} {
		if _, err := Wrap(c[0], c[1]); err == nil {
			t.Errorf("%s: accepted", n)
		}
	}
}

// clock is a time that the test moves by hand.
type clock struct{ t time.Time }

func (r *clock) now() time.Time { return r.t }

func want(t *testing.T, what string, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("%s: got %v, want %v", what, got, want)
	}
}

// A new key replaces another new key: new entry, with another kid and another classical key outside.
func TestReplaceNewKey(t *testing.T) {
	f, g := setup(t), setup(t)
	third := func(k M) M { k["kid"] = "rsa-3"; return k }
	entry := wrap(t, third(g.B), third(g.Q))
	before := doc(wrap(t, f.B, f.Q))
	during := doc(wrap(t, f.B, f.Q), entry)
	after := doc(wrap(t, f.B, f.B), entry) // once the tokens expired, the earlier one carries itself again
	a, b := pq(t, f.q2, "rsa-2"), pq(t, g.q2, "rsa-3")

	n, h := 0, &clock{time.Unix(1e9, 0)}
	r := &Reader{Fetch: source(&n, before, during, after), Accept: []string{"ML-DSA-65"}, Open: true, MaxAge: time.Hour, MinRefetch: time.Minute, now: h.now}
	want(t, "before, the previous one", r.Verify(a), nil)
	want(t, "during, the new one", r.Verify(b), nil)
	want(t, "during, the previous one", r.Verify(a), nil)
	h.t = h.t.Add(time.Hour)
	want(t, "after, the new one", r.Verify(b), nil)
	want(t, "after, the previous one", r.Verify(a), ErrMismatch)

	old := &Reader{Fetch: source(new(int), after), Accept: []string{"RS256"}, MaxAge: time.Hour, MinRefetch: time.Minute}
	want(t, "the one that did not switch", old.Verify(rs(t, f.r2, "rsa-2")), nil)
}

func TestCopyExpires(t *testing.T) {
	f := setup(t)
	n, h := 0, &clock{time.Unix(1e9, 0)}
	r := &Reader{Fetch: source(&n, doc(wrap(t, f.B, f.Q)), doc(wrap(t, f.A, f.A))), Accept: []string{"ML-DSA-65"}, Open: true, MaxAge: time.Hour, MinRefetch: time.Minute, now: h.now}
	tok := pq(t, f.q2, "rsa-2")
	want(t, "fresh copy", r.Verify(tok), nil)
	h.t = h.t.Add(59 * time.Minute)
	want(t, "valid copy", r.Verify(tok), nil)
	if n != 1 {
		t.Fatalf("%d downloads, want 1", n)
	}
	h.t = h.t.Add(24 * time.Hour) // a day without using it
	want(t, "withdrawn key", r.Verify(tok), ErrNoKey)
	if (&Reader{Accept: []string{"ML-DSA-65"}}).Verify(tok) == nil {
		t.Fatal("accepted without a maximum age")
	}
}

func TestServerDown(t *testing.T) {
	f := setup(t)
	down := errors.New("down")
	n, up, h := 0, false, &clock{time.Unix(1e9, 0)}
	r := &Reader{Fetch: func() ([]byte, error) {
		n++
		if !up {
			return nil, down
		}
		return doc(f.A), nil
	}, Accept: []string{"RS256"}, MaxAge: time.Hour, MinRefetch: time.Minute, now: h.now}
	tok := rs(t, f.r1, "rsa-1")
	want(t, "first attempt", r.Verify(tok), down)
	for range 20 {
		want(t, "waiting", r.Verify(tok), ErrStale)
	}
	if n != 1 {
		t.Fatalf("%d downloads, want 1", n)
	}
	up = true
	h.t = h.t.Add(retryExpired)
	want(t, "back up", r.Verify(tok), nil)
	up = false
	h.t = h.t.Add(time.Hour)
	want(t, "expired copy and server down", r.Verify(tok), down)
}

// The switch: both signatures are valid until the agreed date; after it, only the new one.
func TestSwitch(t *testing.T) {
	f := setup(t)
	h := &clock{time.Unix(1e9, 0)}
	r := &Reader{Fetch: source(new(int), doc(wrap(t, f.A, f.A), wrap(t, f.B, f.Q))), Accept: []string{"ML-DSA-65"}, Open: true,
		Old: []string{"RS256"}, OldUntil: h.t.Add(time.Hour), MaxAge: 24 * time.Hour, MinRefetch: time.Minute, now: h.now}
	oldTok, newKey := rs(t, f.r1, "rsa-1"), pq(t, f.q2, "rsa-2")
	want(t, "during, old", r.Verify(oldTok), nil)
	want(t, "during, new", r.Verify(newKey), nil)
	h.t = h.t.Add(time.Hour)
	want(t, "after, old", r.Verify(oldTok), ErrAlg)
	want(t, "after, new", r.Verify(newKey), nil)
}

func TestHTTPFetch(t *testing.T) {
	f := setup(t)
	hung := make(chan struct{})
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/hung" {
			<-hung
			return
		}
		// Acts as an intermediate cache: keeps the old set and only goes to the origin when asked.
		if q.Header.Get("Cache-Control") == "no-cache" {
			w.Write(doc(wrap(t, f.B, f.Q)))
			return
		}
		w.Write(doc(wrap(t, f.B, f.B)))
	}))
	defer s.Close()
	defer close(hung)
	r := &Reader{Fetch: HTTPFetch(s.Client(), s.URL, 50000, 5*time.Second), Accept: []string{"ML-DSA-65"}, Open: true, MaxAge: time.Hour, MinRefetch: time.Minute}
	want(t, "asks to revalidate", r.Verify(pq(t, f.q2, "rsa-2")), nil)
	if _, err := HTTPFetch(s.Client(), s.URL, 10, 5*time.Second)(); err == nil {
		t.Fatal("accepted a set larger than the maximum")
	}
	if _, err := HTTPFetch(s.Client(), "http://127.0.0.1", 10, time.Second)(); err == nil {
		t.Fatal("accepted an address without HTTPS")
	}
	_, err := HTTPFetch(s.Client(), s.URL+"/hung", 10, 50*time.Millisecond)()
	want(t, "hung server", err, context.DeadlineExceeded)
}

func TestRSAExponent(t *testing.T) {
	f := setup(t)
	for _, e := range []string{"", "AQ", "Ag", "AQAA", "_____w", "gAAAAQ"} { // empty, 1, 2, 65536, 2^32-1, 2^31+1
		k := M{}
		for a, v := range f.A {
			k[a] = v
		}
		k["e"] = e
		r := &Reader{Fetch: source(new(int), doc(k)), Accept: []string{"RS256"}, MaxAge: time.Hour, MinRefetch: time.Minute}
		want(t, "e="+e, r.Verify(rs(t, f.r1, "rsa-1")), ErrUnusable)
	}
}

// Many verifications at once on a slow network share a single download.
func TestSlowNetwork(t *testing.T) {
	f := setup(t)
	const delay = 200 * time.Millisecond
	var n atomic.Int32
	r := &Reader{Fetch: func() ([]byte, error) { n.Add(1); time.Sleep(delay); return doc(f.A), nil },
		Accept: []string{"RS256"}, MaxAge: time.Hour, MinRefetch: time.Minute}
	good, forged := rs(t, f.r1, "rsa-1"), rs(t, f.r1, "missing")
	all := func(tok string, want error) time.Duration {
		var wg sync.WaitGroup
		t0 := time.Now()
		for range 50 {
			wg.Go(func() {
				if err := r.Verify(tok); !errors.Is(err, want) {
					t.Errorf("got %v, want %v", err, want)
				}
			})
		}
		wg.Wait()
		return time.Since(t0)
	}
	if d := all(good, nil); d > 5*delay || n.Load() != 1 {
		t.Fatalf("empty copy: %v, %d downloads", d, n.Load())
	}
	// While a forged token causes a new download, good tokens do not wait.
	var wg sync.WaitGroup
	wg.Go(func() { r.Verify(forged) })
	for n.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	if d := all(good, nil); d > delay/2 {
		t.Errorf("good tokens waited %v", d)
	}
	wg.Wait()
	if d := all(forged, ErrNoKey); d > delay || n.Load() != 2 {
		t.Fatalf("forged tokens: %v, %d downloads", d, n.Load())
	}
}

func TestHeaderAndUse(t *testing.T) {
	f := setup(t)
	sign := func(h string) string {
		m := enc([]byte(h)) + "." + enc([]byte(`{"sub":"u1"}`))
		d := sha256.Sum256([]byte(m))
		s, err := rsa.SignPKCS1v15(rand.Reader, f.r1, crypto.SHA256, d[:])
		if err != nil {
			t.Fatal(err)
		}
		return m + "." + enc(s)
	}
	change := func(name string, v any) M { r := maps.Clone(f.A); r[name] = v; return r }
	normal := `{"alg":"RS256","kid":"rsa-1"}`
	for _, c := range []struct {
		name, h string
		key     M
		want    error
	}{
		{"normal", normal, f.A, nil},
		{"upper-case ALG", `{"ALG":"RS256","kid":"rsa-1"}`, f.A, ErrAlg},
		{"ALG besides alg", `{"alg":"none","ALG":"RS256","kid":"rsa-1"}`, f.A, ErrAlg},
		{"upper-case KID", `{"alg":"RS256","KID":"rsa-1"}`, f.A, ErrFormat},
		{"unknown critical extension", `{"alg":"RS256","kid":"rsa-1","crit":["x"],"x":1}`, f.A, ErrCrit},
		{"encryption key", normal, change("use", "enc"), ErrUnusable},
		{"key without verify", normal, change("key_ops", []string{"encrypt"}), ErrUnusable},
		{"key with verify", normal, change("key_ops", []string{"verify"}), nil},
		{"broken kty", normal, change("kty", 7), ErrUnusable},
	} {
		r := &Reader{Fetch: source(new(int), doc(c.key)), Accept: []string{"RS256"}, MaxAge: time.Hour, MinRefetch: time.Minute}
		want(t, c.name, r.Verify(sign(c.h)), c.want)
	}
}

func TestReportsFailedRenewal(t *testing.T) {
	f := setup(t)
	down := errors.New("down")
	n := 0
	r := &Reader{Fetch: func() ([]byte, error) {
		if n++; n > 1 {
			return nil, down
		}
		return doc(f.A), nil
	}, Accept: []string{"RS256"}, MaxAge: time.Hour, MinRefetch: time.Minute}
	err := r.Verify(rs(t, f.r1, "missing"))
	want(t, "the key is not there", err, ErrNoKey)
	want(t, "and the set could not be renewed", err, down)
	if (&Reader{Fetch: r.Fetch, Accept: r.Accept, MaxAge: time.Hour}).Verify(rs(t, f.r1, "rsa-1")) == nil {
		t.Fatal("accepted without a minimum wait")
	}
}

// Example of RFC 7638, section 3.1.
func TestThumbprintRFC7638(t *testing.T) {
	got, err := Thumbprint(M{"kty": "RSA", "e": "AQAB", "alg": "RS256", "kid": "2011-04-29",
		"n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"})
	if err != nil || got != "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" {
		t.Fatal(got, err)
	}
}

// With the seal: the first change also gets a new entry, and the kid comes from the inner key.
func TestSeal(t *testing.T) {
	f, g, x := setup(t), setup(t), setup(t)
	seal := func(o, c M) (M, string) {
		w, err := WrapSealed(o, c)
		if err != nil {
			t.Fatal(err)
		}
		return w, w["kid"].(string)
	}
	same := wrap(t, f.B, f.B)
	s1, id1 := seal(g.A, f.Q)
	s2, id2 := seal(x.A, g.Q)
	t1, t2 := pq(t, f.q2, id1), pq(t, g.q2, id2)
	h := &clock{time.Unix(1e9, 0)}
	reader := func(docs ...[]byte) *Reader {
		return &Reader{Fetch: source(new(int), docs...), Accept: []string{"ML-DSA-65"}, Open: true, Sealed: true, MaxAge: time.Hour, MinRefetch: time.Minute, now: h.now}
	}
	r := reader(doc(same), doc(same, s1), doc(same, s1, s2))
	want(t, "first change", r.Verify(t1), nil)
	want(t, "second change, before the minimum wait", r.Verify(t2), ErrNoKey)
	h.t = h.t.Add(time.Minute)
	want(t, "second change", r.Verify(t2), nil)
	want(t, "the previous one, still valid", r.Verify(t1), nil)
	want(t, "the previous one, withdrawn", reader(doc(same, s2)).Verify(t1), ErrNoKey)

	// The issuer forgets and changes the inner key without changing the kid.
	bad := with(s1, M{"kty": "AKP", "alg": "ML-DSA-65", "kid": id1, "pub": g.Q["pub"]})
	want(t, "change without a new kid", reader(doc(same, bad)).Verify(pq(t, g.q2, id1)), ErrSeal)
	// First change in place, with the old kid: not accepted with the seal.
	want(t, "first change with the old kid", reader(doc(wrap(t, f.B, f.Q))).Verify(pq(t, f.q2, "rsa-2")), ErrSeal)
	// The unchanged key carries itself inside, with its historic kid.
	r = reader(doc(same, s1))
	r.Accept = []string{"RS256"}
	want(t, "the unchanged one", r.Verify(rs(t, f.r2, "rsa-2")), nil)
	// Those who did not switch notice nothing.
	r = &Reader{Fetch: source(new(int), doc(s2, s1, same)), Accept: []string{"RS256"}, MaxAge: time.Hour, MinRefetch: time.Minute}
	want(t, "the one that did not switch", r.Verify(rs(t, f.r2, "rsa-2")), nil)
}

// The RFC 9964 examples use as kid the thumbprint of the key derived from an all-zero seed.
func TestThumbprintRFC9964(t *testing.T) {
	k, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Thumbprint(M{"kty": "AKP", "alg": "ML-DSA-65", "pub": enc(k.PublicKey().Bytes())})
	if err != nil || got != "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM" {
		t.Fatal(got, err)
	}
}

// A short outage while looking for a new key must not delay the renewal of the expired copy.
func TestShortOutage(t *testing.T) {
	f := setup(t)
	down := errors.New("down")
	n, up, t0 := 0, true, time.Unix(1e9, 0)
	h := &clock{t0}
	r := &Reader{Fetch: func() ([]byte, error) {
		n++
		if !up {
			return nil, down
		}
		return doc(f.A), nil
	}, Accept: []string{"RS256"}, MaxAge: time.Minute, MinRefetch: 10 * time.Second, now: h.now}
	tok := rs(t, f.r1, "rsa-1")
	want(t, "at the start", r.Verify(tok), nil)
	h.t, up = t0.Add(59*time.Second), false
	want(t, "second 59, unknown key and server down", r.Verify(rs(t, f.r2, "rsa-2")), down)
	h.t, up = t0.Add(60*time.Second), true
	want(t, "second 60, expired copy and server back", r.Verify(tok), nil)
	if n != 3 {
		t.Fatalf("%d downloads, want 3", n)
	}
}

// Urgent withdrawal of a stolen classical key without losing the new key.
func TestWithdrawClassical(t *testing.T) {
	facade := func(kid string) M {
		k, err := Facade(kid)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	// run checks the same tokens against the set before and after, with readers that had a copy.
	type step struct {
		what          string
		tok           string
		before, after error
	}
	run := func(t *testing.T, before, after []byte, newSteps, oldSteps []step) {
		for i, g := range [][]step{newSteps, oldSteps} {
			for _, p := range g {
				h := &clock{time.Unix(1e9, 0)}
				r := &Reader{Fetch: source(new(int), before, after), Accept: []string{"RS256"}, MaxAge: time.Hour, MinRefetch: time.Minute, now: h.now}
				if i == 0 {
					r.Accept, r.Open = []string{"ML-DSA-65"}, true
				}
				r.search = h.t // no download on its own: the copy is checked as it is
				want(t, p.what+", before", r.Verify(p.tok), p.before)
				h.t = h.t.Add(time.Hour)
				want(t, p.what+", with the renewed set", r.Verify(p.tok), p.after)
			}
		}
	}

	t.Run("sealed, the signing classical key is stolen", func(t *testing.T) {
		f := setup(t)
		s, err := WrapSealed(facade("x"), f.Q)
		if err != nil {
			t.Fatal(err)
		}
		id := s["kid"].(string)
		A, B := wrap(t, f.A, f.A), wrap(t, f.B, f.B)
		run(t, doc(A, B, s), doc(A, s),
			[]step{{"new token", pq(t, f.q2, id), nil, nil}},
			[]step{{"forged token with the stolen key", rs(t, f.r2, "rsa-2"), nil, ErrNoKey}, {"token of another classical key", rs(t, f.r1, "rsa-1"), nil, nil}})
	})
	t.Run("sealed, the outer key of the new one is replaced", func(t *testing.T) {
		f := setup(t)
		s1, _ := WrapSealed(f.B, f.Q)
		s2, _ := WrapSealed(facade("x"), f.Q)
		id := s1["kid"].(string)
		if s2["kid"] != id || s1["n"] == s2["n"] {
			t.Fatal("only the outer key should change")
		}
		A := wrap(t, f.A, f.A)
		run(t, doc(A, s1), doc(A, s2),
			[]step{{"new token", pq(t, f.q2, id), nil, nil}},
			[]step{{"forged token with the stolen outer key", rs(t, f.r2, id), nil, ErrSig}, {"token of another classical key", rs(t, f.r1, "rsa-1"), nil, nil}})
	})
	t.Run("unsealed, the stolen key signed for existing readers", func(t *testing.T) {
		f, g := setup(t), setup(t)
		newKey := maps.Clone(g.A)
		newKey["kid"] = "rsa-3"
		run(t, doc(wrap(t, f.B, f.Q)), doc(wrap(t, facade("rsa-2"), f.Q), wrap(t, newKey, newKey)),
			[]step{{"new token", pq(t, f.q2, "rsa-2"), nil, nil}},
			[]step{{"forged token with the stolen key", rs(t, f.r2, "rsa-2"), nil, ErrSig}, {"token of the new classical key", rs(t, g.r1, "rsa-3"), ErrNoKey, nil}})
	})
}

// The proposed form: required in new keys, recommended in existing ones. Everything must come out
// the same whether the existing keys carry their copy or not.
func TestIssuerSet(t *testing.T) {
	f, g := setup(t), setup(t)
	n1, err1 := NewEntry(f.Q)
	n2, err2 := NewEntry(g.Q)
	if err := errors.Join(err1, err2); err != nil {
		t.Fatal(err)
	}
	id1, id2 := n1["kid"].(string), n2["kid"].(string)
	withCopy, err := List([]map[string]any{f.A, f.B}, []map[string]any{n1, n2})
	if err != nil {
		t.Fatal(err)
	}
	for name, set := range map[string][]byte{"existing keys carry their copy": withCopy, "existing keys untouched": doc(n2, f.A, n1, f.B)} {
		t.Run(name, func(t *testing.T) {
			reader := func(open bool, accept ...string) *Reader {
				return &Reader{Fetch: source(new(int), set), Accept: accept, Open: open, Sealed: open, MaxAge: time.Hour, MinRefetch: time.Minute}
			}
			switched, plain := reader(true, "ML-DSA-65"), reader(false, "RS256")
			want(t, "switched, new token", switched.Verify(pq(t, f.q2, id1)), nil)
			want(t, "switched, another new key", switched.Verify(pq(t, g.q2, id2)), nil)
			want(t, "switched, old token", switched.Verify(rs(t, f.r1, "rsa-1")), ErrAlg)
			want(t, "switched, new token with the kid of an old key", switched.Verify(pq(t, f.q2, "rsa-1")), ErrMismatch)
			want(t, "the one that did not switch", plain.Verify(rs(t, f.r1, "rsa-1")), nil)
			want(t, "not switched, new token", plain.Verify(pq(t, f.q2, id1)), ErrAlg)
			want(t, "old token with the kid of a new key", plain.Verify(rs(t, f.r1, id1)), ErrSig)
			want(t, "already opens, but accepts the old one", reader(true, "RS256").Verify(rs(t, f.r1, "rsa-1")), nil)
		})
	}
	// On day one there is no new key yet.
	first, err := List([]map[string]any{f.A}, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := &Reader{Fetch: source(new(int), first), Accept: []string{"RS256"}, MaxAge: time.Hour, MinRefetch: time.Minute}
	want(t, "day one", r.Verify(rs(t, f.r1, "rsa-1")), nil)
}

// An answer that is not a set (a maintenance page, for example) does not replace the good copy.
func TestAnswerIsNotASet(t *testing.T) {
	f := setup(t)
	t0 := time.Unix(1e9, 0)
	good, forged := rs(t, f.r1, "rsa-1"), rs(t, f.r2, "nobody")
	for _, page := range []string{"<html>maintenance</html>", "{}", `{"keys":null}`, `{"keys":{}}`, "[]", "null"} {
		h := &clock{t0}
		r := &Reader{Fetch: source(new(int), doc(f.A), []byte(page), doc(f.A)), Accept: []string{"RS256"}, MaxAge: 5 * time.Minute, MinRefetch: 30 * time.Second, now: h.now}
		want(t, "at the start", r.Verify(good), nil)
		h.t = t0.Add(time.Minute)
		want(t, page+": forged token", r.Verify(forged), ErrNoKey)
		want(t, page+": good token right after", r.Verify(good), nil)

		h = &clock{t0}
		r = &Reader{Fetch: source(new(int), doc(f.A), []byte(page), doc(f.A)), Accept: []string{"RS256"}, MaxAge: 5 * time.Minute, MinRefetch: 30 * time.Second, now: h.now}
		want(t, "at the start", r.Verify(good), nil)
		h.t = t0.Add(5 * time.Minute)
		want(t, page+": expired copy", r.Verify(good), ErrList)
		h.t = h.t.Add(retryExpired)
		want(t, page+": one second later", r.Verify(good), nil)
	}
}

// The download does not follow a redirect to an address without HTTPS, and respects the client in the others.
func TestRedirect(t *testing.T) {
	f := setup(t)
	set := http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { w.Write(doc(f.A)) })
	clear, secure := httptest.NewServer(set), httptest.NewTLSServer(set)
	defer clear.Close()
	defer secure.Close()
	badSrv, good := httptest.NewTLSServer(http.RedirectHandler(clear.URL, 302)), httptest.NewTLSServer(http.RedirectHandler(secure.URL, 302))
	defer badSrv.Close()
	defer good.Close()
	if _, err := HTTPFetch(badSrv.Client(), badSrv.URL, 50000, 5*time.Second)(); err == nil {
		t.Fatal("followed a redirect to http")
	}
	c := good.Client()
	_, err := HTTPFetch(c, good.URL, 50000, 5*time.Second)()
	want(t, "redirect to https", err, nil)
	no := errors.New("no redirects")
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return no }
	_, err = HTTPFetch(c, good.URL, 50000, 5*time.Second)()
	want(t, "the client wants no redirects", err, no)
}

// The deadline and the maximum age apply when accepting, not only when starting.
func TestSlowDownload(t *testing.T) {
	f := setup(t)
	t0 := time.Unix(1e9, 0)
	h := &clock{t0}
	r := &Reader{Fetch: func() ([]byte, error) { h.t = h.t.Add(3 * time.Second); return doc(f.A), nil },
		Accept: []string{"ML-DSA-65"}, Open: true, Old: []string{"RS256"}, OldUntil: t0.Add(time.Second), MaxAge: time.Minute, MinRefetch: time.Second, now: h.now}
	want(t, "the deadline passed while downloading", r.Verify(rs(t, f.r1, "rsa-1")), ErrAlg)

	n := 0
	h = &clock{t0}
	r = &Reader{Fetch: func() ([]byte, error) {
		if n++; n == 1 {
			return doc(f.B), nil
		}
		h.t = h.t.Add(2 * time.Minute)
		return doc(f.A, f.B), nil
	}, Accept: []string{"RS256"}, MaxAge: time.Minute, MinRefetch: time.Second, now: h.now}
	want(t, "the new set arrived expired", r.Verify(rs(t, f.r1, "rsa-1")), ErrNoKey)
}

// During the switch the old signature is valid with existing keys, with or without their copy, and not with
// the outer key of a new entry.
func TestSwitchWithoutOuter(t *testing.T) {
	f := setup(t)
	newKey, err := WrapSealed(f.B, f.Q)
	if err != nil {
		t.Fatal(err)
	}
	h := &clock{time.Unix(1e9, 0)}
	for _, existing := range []M{f.A, wrap(t, f.A, f.A)} {
		r := &Reader{Fetch: source(new(int), doc(existing, newKey)), Accept: []string{"ML-DSA-65"}, Open: true, Sealed: true,
			Old: []string{"RS256"}, OldUntil: h.t.Add(time.Hour), MaxAge: time.Minute, MinRefetch: time.Second, now: h.now}
		want(t, "existing key", r.Verify(rs(t, f.r1, "rsa-1")), nil)
		want(t, "new key", r.Verify(pq(t, f.q2, newKey["kid"].(string))), nil)
		want(t, "the outer key of the new entry", r.Verify(rs(t, f.r2, newKey["kid"].(string))), ErrMismatch)
	}
}

// List does not publish a set with repeated kids or outer keys, or with broken entries.
func TestListRejects(t *testing.T) {
	f := setup(t)
	e, err := NewEntry(f.Q)
	if err != nil {
		t.Fatal(err)
	}
	repeated, err := WrapSealed(f.A, f.Q)
	if err != nil {
		t.Fatal(err)
	}
	for what, l := range map[string][2][]map[string]any{
		"repeated kid":          {nil, {e, e}},
		"repeated outer key":    {{f.A}, {repeated}},
		"null inside":           {nil, {with(f.B, nil)}},
		"nothing inside":        {nil, {f.B}},
		"another kid inside":    {nil, {with(f.B, f.A)}},
		"two levels of nesting": {nil, {with(f.B, with(f.B, f.B))}},
	} {
		if _, err := List(l[0], l[1]); err == nil {
			t.Errorf("%s: List accepted it", what)
		}
	}
	if _, err := List([]map[string]any{f.A, f.B}, []map[string]any{e}); err != nil {
		t.Error(err)
	}
}
