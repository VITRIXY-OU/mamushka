// Package mamushka is a reference example for the proposal "Nested JWKs: the new key inside the old key".
//
// Each new key is added to the JWK Set as one more entry. On the outside it looks like a classical key, so that
// existing readers do not reject the set. Inside, the member "current" (a provisional name) carries the complete
// JWK of the new key. Every new key gets its own entry and its own kid; one key never replaces another under the
// same kid. Existing keys are recommended to carry that member from day one, with a full copy of themselves.
// The reader understands keys with and without it.
//
// This is an example to try the idea. It is not a production library: it only verifies the signature (RS256 and
// ML-DSA-65), not the token claims (iss, aud, exp).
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
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// Member is the provisional name of the member that carries the key to use.
const Member = "current"

var (
	ErrFormat   = errors.New("malformed token")
	ErrCrit     = errors.New("the token requires an extension this reader does not know")
	ErrAlg      = errors.New("algorithm not accepted by this recipient")
	ErrList     = errors.New("malformed JWK Set")
	ErrNoKey    = errors.New("no key with that kid")
	ErrUnusable = errors.New("unusable key")
	ErrMismatch = errors.New("the key to use has another algorithm")
	ErrSig      = errors.New("invalid signature")
	ErrSeal     = errors.New("the kid does not match the inner key")
	ErrStale    = errors.New("too soon to download the JWK Set again")
)

// Wrap puts one key inside another with the same kid. For an existing key, both are the same key.
// For a new key, use NewEntry.
// It rejects private material in either key, keys without a kid, keys with different kids, and an outer key
// that is not classical.
func Wrap(outer, current map[string]any) (map[string]any, error) {
	for _, k := range []map[string]any{outer, current} {
		for _, p := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"} {
			if _, ok := k[p]; ok {
				return nil, fmt.Errorf("private member %q must not be published", p)
			}
		}
		if _, ok := k[Member]; ok {
			return nil, errors.New("one level only: the key already has another inside")
		}
	}
	if kty, _ := outer["kty"].(string); !slices.Contains([]string{"RSA", "EC", "OKP"}, kty) {
		return nil, errors.New("the outer key is not classical: existing readers would not understand it")
	}
	kid, _ := outer["kid"].(string)
	if kid == "" {
		return nil, errors.New("the key has no kid")
	}
	if current["kid"] != kid {
		return nil, errors.New("the inner key does not have the same kid as the outer one")
	}
	r := maps.Clone(outer)
	r[Member] = current
	return r, nil
}

// Thumbprint computes the RFC 7638 SHA-256 thumbprint of a public key. The kid is not part of the input.
func Thumbprint(k map[string]any) (string, error) {
	kty, _ := k["kty"].(string)
	req := map[string][]string{"RSA": {"e", "kty", "n"}, "AKP": {"alg", "kty", "pub"}}[kty]
	if req == nil {
		return "", ErrUnusable
	}
	m := map[string]string{}
	for _, f := range req {
		v, _ := k[f].(string)
		if _, err := b64(v); v == "" || (f != "alg" && f != "kty" && err != nil) {
			return "", ErrUnusable
		}
		m[f] = v
	}
	b, err := json.Marshal(m) // sorts the names and adds no spaces, as the RFC requires
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(h[:]), nil
}

// NewEntry builds the entry an issuer adds for each new key: a classical key outside that never signs, the new
// key inside, and the thumbprint of the new key as kid. That kid goes in the tokens.
func NewEntry(current map[string]any) (map[string]any, error) {
	outer, err := Facade("")
	if err != nil {
		return nil, err
	}
	return WrapSealed(outer, current)
}

// List builds the issuer's whole set: each existing key with a copy of itself inside, then the entries of the
// new keys. entries are results of NewEntry, which the issuer stores: they are not created again on every
// publication. At the start there may be none.
// It rejects broken entries and repeated kids or outer keys.
func List(classical, entries []map[string]any) ([]byte, error) {
	keys := make([]map[string]any, 0, len(classical)+len(entries))
	for _, k := range classical {
		w, err := Wrap(k, k)
		if err != nil {
			return nil, err
		}
		keys = append(keys, w)
	}
	keys = append(keys, entries...)
	kids, material := map[any]bool{}, map[any]bool{}
	for _, k := range keys {
		in, ok := k[Member].(map[string]any)
		if !ok {
			return nil, errors.New("an entry has no key inside")
		}
		o := maps.Clone(k)
		delete(o, Member)
		if _, err := Wrap(o, in); err != nil {
			return nil, err
		}
		m := fmt.Sprint(k["kty"], k["crv"], k["n"], k["e"], k["x"], k["y"])
		if kids[k["kid"]] || material[m] {
			return nil, errors.New("repeated kid or outer key")
		}
		kids[k["kid"]], material[m] = true, true
	}
	return json.Marshal(map[string]any{"keys": keys})
}

// WrapSealed does the same with an outer key chosen by the issuer. outer must be a fresh classical key, not a
// repeated one: some existing readers treat two entries with the same key as one.
func WrapSealed(outer, current map[string]any) (map[string]any, error) {
	id, err := Thumbprint(current)
	if err != nil {
		return nil, err
	}
	o, c := maps.Clone(outer), maps.Clone(current)
	o["kid"], c["kid"] = id, id
	return Wrap(o, c)
}

// Facade creates a classical outer key for a new key. It will never sign anything, so its private part is
// discarded right here. If it has to be withdrawn, replace it with another one and leave the kid and the inner
// key untouched.
func Facade(kid string) (map[string]any, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	enc := base64.RawURLEncoding.EncodeToString
	return map[string]any{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
		"n": enc(k.N.Bytes()), "e": enc(big.NewInt(int64(k.E)).Bytes())}, nil
}

// Reader verifies tokens of one issuer for one recipient. It is safe for concurrent use.
type Reader struct {
	// Fetch downloads the JWK Set. If the answer is not a set, the previous copy is kept. It must ask any
	// intermediate cache to revalidate with the origin, and must have a time limit.
	Fetch  func() ([]byte, error)
	Accept []string // algorithms this recipient accepts; required
	Open   bool     // true: open the entry and use what is inside, old or new; a new reader always does this. false: use the outer key, like an existing reader
	Sealed bool     // the kid as a seal: it must be the thumbprint of the inner key

	// Old and OldUntil cover the switch from the old key to the new one: until that date these algorithms are
	// accepted too, only with existing keys: the outer key of a new entry is never valid.
	// After that date, only Accept.
	Old      []string
	OldUntil time.Time

	// MaxAge is the maximum age of the saved copy; required. It is checked on every use, so it also renews a copy
	// that was idle for a long time. If the copy cannot be renewed, the token is rejected.
	MaxAge time.Duration
	// MinRefetch is the minimum wait between downloads made to look for a key that is not in the copy, so that a
	// forged token cannot cause endless downloads. Required, and not greater than MaxAge. The first good download
	// does not count: at startup there may be two downloads in a row.
	// Renewing an expired copy does not use this wait; it uses retryExpired.
	MinRefetch time.Duration

	mu      sync.Mutex // guards what follows; never held while waiting for the network
	cache   []byte
	version int       // goes up with every good download
	fetched time.Time // start of the last good download
	search  time.Time // last attempt that counts for MinRefetch
	failed  time.Time // last failed renewal
	flight  *flight   // download in progress, if any
	now     func() time.Time
}

// retryExpired is the wait after a failed renewal. It is short, to work again as soon as the server recovers,
// and long enough not to hammer a server that is down.
const retryExpired = time.Second

// flight is a download in progress. Those who arrive meanwhile wait for the same result.
type flight struct {
	done chan struct{}
	err  error
}

// HTTPFetch returns a Fetch function that downloads url, always over HTTPS, even if the server redirects.
func HTTPFetch(c *http.Client, url string, maxBytes int64, timeout time.Duration) func() ([]byte, error) {
	safe := *c
	safe.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return errors.New("the JWK Set is only fetched over HTTPS")
		}
		if c.CheckRedirect != nil {
			return c.CheckRedirect(req, via)
		}
		if len(via) >= 10 {
			return errors.New("too many redirects")
		}
		return nil
	}
	return func() ([]byte, error) {
		if !strings.HasPrefix(url, "https://") {
			return nil, errors.New("the JWK Set is only fetched over HTTPS")
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Cache-Control", "no-cache")
		res, err := safe.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("the JWK Set server answered %s", res.Status)
		}
		doc, err := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
		if err == nil && int64(len(doc)) > maxBytes {
			err = errors.New("the JWK Set is larger than the maximum")
		}
		return doc, err
	}
}

func (r *Reader) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// load renews the saved copy if the relevant wait has passed: one when the copy is expired or there is none yet,
// another when looking for a key that is not there. If a download is in progress, it waits for that one.
func (r *Reader) load() error {
	r.mu.Lock()
	if f := r.flight; f != nil {
		r.mu.Unlock()
		<-f.done
		return f.err
	}
	t := r.clock()
	expired := r.version == 0 || t.Sub(r.fetched) >= r.MaxAge
	last, wait := r.search, r.MinRefetch
	if expired {
		last, wait = r.failed, retryExpired
	}
	if !last.IsZero() && t.Sub(last) < wait {
		r.mu.Unlock()
		return ErrStale
	}
	f := &flight{done: make(chan struct{}), err: errors.New("the download was interrupted")}
	r.flight = f
	r.mu.Unlock()

	var doc []byte
	defer func() {
		r.mu.Lock()
		if expired && f.err != nil {
			r.failed = t
		} else if r.version > 0 {
			r.search = t
		}
		if f.err == nil {
			r.cache, r.fetched = doc, t
			r.version++
		}
		r.flight = nil
		r.mu.Unlock()
		close(f.done)
	}()
	doc, f.err = r.Fetch()
	if f.err == nil {
		_, f.err = entries(doc) // an answer that is not a set does not replace the good copy
	}
	return f.err
}

// saved returns the saved copy, its version and whether it is still valid.
func (r *Reader) saved() ([]byte, int, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cache, r.version, r.version > 0 && r.clock().Sub(r.fetched) < r.MaxAge
}

type header struct{ alg, kid string }
type jwk struct{ kty, alg, kid, n, e, pub string }

// object reads a JSON object with case-sensitive names, as the RFC requires.
// encoding/json structs do not work for this: they take "ALG" as if it were "alg".
func object(raw []byte) (map[string]json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("not an object")
	}
	return m, nil
}

// texts copies the member of each name into its destination. It is false if one is present and not a string.
func texts(m map[string]json.RawMessage, dst map[string]*string) bool {
	for name, d := range dst {
		raw, ok := m[name]
		if !ok {
			continue
		}
		var v *string
		if json.Unmarshal(raw, &v) != nil || v == nil {
			return false
		}
		*d = *v
	}
	return true
}

func b64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// Verify checks the signature of a compact JWS.
func (r *Reader) Verify(token string) error {
	if r.MaxAge <= 0 {
		return errors.New("missing maximum age of the saved copy")
	}
	if r.MinRefetch <= 0 || r.MinRefetch > r.MaxAge {
		return errors.New("missing minimum wait between downloads, or it is greater than the maximum age")
	}
	p := strings.Split(token, ".")
	if len(p) != 3 {
		return ErrFormat
	}
	hb, err := b64(p[0])
	if err != nil {
		return ErrFormat
	}
	m, err := object(hb)
	if err != nil {
		return ErrFormat
	}
	var h header
	if !texts(m, map[string]*string{"alg": &h.alg, "kid": &h.kid}) || h.kid == "" {
		return ErrFormat
	}
	if _, ok := m["crit"]; ok {
		return ErrCrit
	}
	old := false
	if !slices.Contains(r.Accept, h.alg) {
		if !slices.Contains(r.Old, h.alg) || !r.clock().Before(r.OldUntil) {
			return ErrAlg
		}
		old = true
	}
	sig, err := b64(p[2])
	if err != nil {
		return ErrFormat
	}
	k, err := r.find(h)
	if err != nil {
		return err
	}
	if err := check(k, []byte(p[0]+"."+p[1]), sig); err != nil {
		return err
	}
	if old && !r.clock().Before(r.OldUntil) {
		return ErrAlg // the deadline passed while verifying
	}
	return nil
}

// find looks for the key in the saved copy and renews it when needed.
func (r *Reader) find(h header) (*jwk, error) {
	doc, version, ok := r.saved()
	if !ok {
		err := r.load()
		if doc, version, ok = r.saved(); !ok {
			if err == nil {
				err = ErrStale
			}
			return nil, err
		}
	}
	k, err := r.pick(doc, h)
	if err == nil {
		return k, nil
	}
	// The copy may be old even if the kid is there: also download again if the algorithm does not match.
	loadErr := r.load()
	if newer, v, ok := r.saved(); ok && v != version {
		k, err = r.pick(newer, h)
	}
	if err != nil {
		return nil, errors.Join(err, loadErr) // if it could not be renewed, say so too
	}
	return k, nil
}

// entries splits the entries of the set without interpreting them.
func entries(doc []byte) ([]json.RawMessage, error) {
	set, err := object(doc)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrList, err)
	}
	var keys []json.RawMessage
	if err := json.Unmarshal(set["keys"], &keys); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrList, err)
	}
	if keys == nil {
		return nil, fmt.Errorf("%w: keys is not an array", ErrList)
	}
	return keys, nil
}

// pick chooses the key by kid and opens only that one. The others are not interpreted.
func (r *Reader) pick(doc []byte, h header) (*jwk, error) {
	keys, err := entries(doc)
	if err != nil {
		return nil, err
	}
	var raw json.RawMessage
	var m map[string]json.RawMessage
	for _, one := range keys {
		var kid string
		o, err := object(one)
		if err != nil || !texts(o, map[string]*string{"kid": &kid}) || kid != h.kid {
			continue
		}
		if m != nil {
			return nil, fmt.Errorf("%w: repeated kid", ErrUnusable)
		}
		raw, m = one, o
	}
	if m == nil {
		return nil, ErrNoKey
	}
	if r.Open {
		// If there is a key inside, that is the one to use, even if it is not understood: never fall back to the
		// outer one. If there is none, it is an existing key, and below it only works if its algorithm is the one in
		// the token, which this recipient was already checked to accept.
		in, ok := m[Member]
		if !ok {
			return keyFrom(m, h)
		}
		if m, err = object(in); err != nil {
			return nil, ErrUnusable
		}
		if _, ok := m[Member]; ok {
			return nil, fmt.Errorf("%w: more than one level", ErrUnusable)
		}
		if r.Sealed {
			if err := checkSeal(raw, in, h.kid); err != nil {
				return nil, err
			}
		}
	}
	return keyFrom(m, h)
}

// keyFrom builds the chosen key and checks that it can verify this token.
func keyFrom(m map[string]json.RawMessage, h header) (*jwk, error) {
	var k jwk
	use := "sig"
	if !texts(m, map[string]*string{"kty": &k.kty, "alg": &k.alg, "kid": &k.kid, "n": &k.n, "e": &k.e, "pub": &k.pub, "use": &use}) {
		return nil, ErrUnusable
	}
	if k.kid != h.kid {
		return nil, fmt.Errorf("%w: the inner kid does not match", ErrUnusable)
	}
	if use != "sig" {
		return nil, fmt.Errorf("%w: not for signatures", ErrUnusable)
	}
	if ops, ok := m["key_ops"]; ok {
		var l []string
		if json.Unmarshal(ops, &l) != nil || !slices.Contains(l, "verify") {
			return nil, fmt.Errorf("%w: not for verification", ErrUnusable)
		}
	}
	if k.alg != h.alg {
		return nil, ErrMismatch
	}
	return &k, nil
}

// checkSeal checks that kid is the thumbprint of the inner key, unless it is the same key as the outer one.
func checkSeal(outer, inner json.RawMessage, kid string) error {
	var o, i map[string]any
	if json.Unmarshal(outer, &o) != nil || json.Unmarshal(inner, &i) != nil {
		return ErrUnusable
	}
	ti, err := Thumbprint(i)
	if err != nil {
		return err
	}
	if ti == kid {
		return nil
	}
	to, err := Thumbprint(o)
	if err != nil {
		return err
	}
	if to != ti {
		return ErrSeal
	}
	return nil
}

func check(k *jwk, msg, sig []byte) error {
	switch {
	case k.kty == "RSA" && k.alg == "RS256":
		n, e1 := b64(k.n)
		e, e2 := b64(k.e)
		mod, exp := new(big.Int).SetBytes(n), new(big.Int).SetBytes(e)
		// Odd exponent, from 3 up and within 31 bits, so that it behaves the same on 32 and 64 bits.
		if e1 != nil || e2 != nil || mod.BitLen() < 2048 || exp.BitLen() < 2 || exp.BitLen() > 31 || exp.Bit(0) == 0 {
			return ErrUnusable
		}
		d := sha256.Sum256(msg)
		pub := &rsa.PublicKey{N: mod, E: int(exp.Int64())}
		if rsa.VerifyPKCS1v15(pub, crypto.SHA256, d[:], sig) != nil {
			return ErrSig
		}
		return nil
	case k.kty == "AKP" && k.alg == "ML-DSA-65":
		raw, err := b64(k.pub)
		if err != nil {
			return ErrUnusable
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
		if err != nil {
			return ErrUnusable
		}
		if mldsa.Verify(pub, msg, sig, nil) != nil {
			return ErrSig
		}
		return nil
	}
	return ErrUnusable
}
