package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime/debug"
	"strings"

	kf1 "github.com/MicahParks/keyfunc"
	kf2 "github.com/MicahParks/keyfunc/v2"
	kf3 "github.com/MicahParks/keyfunc/v3"
	"github.com/coreos/go-oidc/v3/oidc"
	gj3 "github.com/go-jose/go-jose/v3"
	gj4 "github.com/go-jose/go-jose/v4"
	jwt4 "github.com/golang-jwt/jwt/v4"
	jwt5 "github.com/golang-jwt/jwt/v5"
	jwk1 "github.com/lestrrat-go/jwx/jwk"
	jwtx1 "github.com/lestrrat-go/jwx/jwt"
	jwk2 "github.com/lestrrat-go/jwx/v2/jwk"
	jwtx2 "github.com/lestrrat-go/jwx/v2/jwt"
	jwk3 "github.com/lestrrat-go/jwx/v3/jwk"
	jwtx3 "github.com/lestrrat-go/jwx/v3/jwt"
	gj2 "gopkg.in/square/go-jose.v2"
)

func must(e error) {
	if e != nil {
		panic(e)
	}
}

func main() {
	fx := os.Getenv("FX")
	docs := []string{"a_control", "b1_mezcla_primera", "b2_mezcla_ultima", "c1_aparte_despues", "c2_aparte_antes", "z_sin_clave"}
	tb, _ := os.ReadFile(fx + "/token_rs256.txt")
	tok := string(tb)
	bi, _ := debug.ReadBuildInfo()
	ver := map[string]string{}
	for _, d := range bi.Deps {
		ver[d.Path] = d.Version
	}
	ctx := context.Background()
	libs := []struct {
		mod string
		f   func(d string, doc []byte) error
	}{
		{"gopkg.in/square/go-jose.v2", func(_ string, doc []byte) error {
			var s gj2.JSONWebKeySet
			if e := json.Unmarshal(doc, &s); e != nil {
				return e
			}
			j, e := gj2.ParseSigned(tok)
			must(e)
			k := s.Key("rsa-1")
			if len(k) == 0 {
				return fmt.Errorf("kid no encontrado")
			}
			_, e = j.Verify(k[0])
			return e
		}},
		{"github.com/go-jose/go-jose/v3", func(_ string, doc []byte) error {
			var s gj3.JSONWebKeySet
			if e := json.Unmarshal(doc, &s); e != nil {
				return e
			}
			j, e := gj3.ParseSigned(tok)
			must(e)
			k := s.Key("rsa-1")
			if len(k) == 0 {
				return fmt.Errorf("kid no encontrado")
			}
			_, e = j.Verify(k[0])
			return e
		}},
		{"github.com/go-jose/go-jose/v4", func(_ string, doc []byte) error {
			var s gj4.JSONWebKeySet
			if e := json.Unmarshal(doc, &s); e != nil {
				return e
			}
			j, e := gj4.ParseSigned(tok, []gj4.SignatureAlgorithm{gj4.RS256})
			must(e)
			k := s.Key("rsa-1")
			if len(k) == 0 {
				return fmt.Errorf("kid no encontrado")
			}
			_, e = j.Verify(k[0])
			return e
		}},
		{"github.com/lestrrat-go/jwx", func(_ string, doc []byte) error {
			s, e := jwk1.Parse(doc)
			if e != nil {
				return e
			}
			_, e = jwtx1.Parse([]byte(tok), jwtx1.WithKeySet(s))
			return e
		}},
		{"github.com/lestrrat-go/jwx/v2", func(_ string, doc []byte) error {
			s, e := jwk2.Parse(doc)
			if e != nil {
				return e
			}
			_, e = jwtx2.Parse([]byte(tok), jwtx2.WithKeySet(s))
			return e
		}},
		{"github.com/lestrrat-go/jwx/v3", func(_ string, doc []byte) error {
			s, e := jwk3.Parse(doc)
			if e != nil {
				return e
			}
			_, e = jwtx3.Parse([]byte(tok), jwtx3.WithKeySet(s))
			return e
		}},
		{"github.com/MicahParks/keyfunc", func(_ string, doc []byte) error {
			k, e := kf1.NewJSON(doc)
			if e != nil {
				return e
			}
			_, e = jwt4.Parse(tok, k.Keyfunc)
			return e
		}},
		{"github.com/MicahParks/keyfunc/v2", func(_ string, doc []byte) error {
			k, e := kf2.NewJSON(doc)
			if e != nil {
				return e
			}
			_, e = jwt5.Parse(tok, k.Keyfunc)
			return e
		}},
		{"github.com/MicahParks/keyfunc/v3", func(_ string, doc []byte) error {
			k, e := kf3.NewJWKSetJSON(bytes.TrimSpace(doc))
			if e != nil {
				return e
			}
			_, e = jwt5.Parse(tok, k.Keyfunc)
			return e
		}},
		{"github.com/coreos/go-oidc/v3", func(d string, _ []byte) error {
			ks := oidc.NewRemoteKeySet(ctx, "http://127.0.0.1:8899/"+d+".json")
			_, e := oidc.NewVerifier("https://issuer.test", ks, &oidc.Config{ClientID: "api"}).Verify(ctx, tok)
			return e
		}},
	}
	for _, l := range libs {
		for _, d := range docs {
			doc, _ := os.ReadFile(fx + "/" + d + ".json")
			e := l.f(d, doc)
			r, m := "OK", ""
			if e != nil {
				r, m = "FALLA", strings.ReplaceAll(e.Error(), "\n", " ")
			}
			fmt.Printf("Go|%s|%s|%s|%s|%.160s\n", l.mod, ver[l.mod], d, r, m)
		}
	}
}
