package mamushka_test

import (
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"github.com/VITRIXY-OU/mamushka"
)

// The whole path: the issuer adds a new key and signs with it; the client verifies.
func Example() {
	b64 := base64.RawURLEncoding.EncodeToString

	// ISSUER, step 1: create the new key and build its entry.
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		panic(err)
	}
	entry, err := mamushka.NewEntry(map[string]any{
		"kty": "AKP", "use": "sig", "alg": "ML-DSA-65", "pub": b64(key.PublicKey().Bytes()),
	})
	if err != nil {
		panic(err)
	}

	// ISSUER, step 2: store that entry and publish the set, existing keys first.
	classical := []map[string]any{ /* the existing keys */ }
	published, err := mamushka.List(classical, []map[string]any{entry})
	if err != nil {
		panic(err)
	}

	// ISSUER, step 3: sign with the new key, only for the client that asked for it.
	header, _ := json.Marshal(map[string]any{"alg": "ML-DSA-65", "kid": entry["kid"]})
	input := b64(header) + "." + b64([]byte(`{"sub":"cliente-1"}`))
	sig, err := key.Sign(rand.Reader, []byte(input), &mldsa.Options{})
	if err != nil {
		panic(err)
	}
	token := input + "." + b64(sig)

	// CLIENT: a single reader per issuer. In production, Fetch is HTTPFetch with the address of the set.
	reader := &mamushka.Reader{
		Fetch:      func() ([]byte, error) { return published, nil },
		Accept:     []string{"ML-DSA-65"},
		Open:       true,
		Sealed:     true,
		MaxAge:     5 * time.Minute,
		MinRefetch: 30 * time.Second,
	}
	fmt.Println(reader.Verify(token))
	// Output: <nil>
}
