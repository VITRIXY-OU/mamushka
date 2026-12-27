// Lector nuevo (paso 3 y paso 8) y pruebas 2, 3 y 4.
package main

import (
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
)

type JWK struct{ Kty, Alg, Kid, Use, N, E, Pub string }
type Set struct {
	Keys    []JWK  `json:"keys"`
	KeysAll *[]JWK `json:"keys_all"`
}

func dec(s string) []byte { b, e := base64.RawURLEncoding.DecodeString(s); if e != nil { panic(e) }; return b }

// fetch simula la red: devuelve el documento en caché la 1.ª vez y el actual al releer.
type Source struct {
	docs   [][]byte
	lecturas int
}

func (s *Source) get() []byte {
	i := min(s.lecturas, len(s.docs)-1)
	s.lecturas++
	return s.docs[i]
}

func find(doc []byte, kid, alg string) (*JWK, error) {
	var s Set
	if e := json.Unmarshal(doc, &s); e != nil {
		return nil, e
	}
	l := s.Keys
	if s.KeysAll != nil {
		l = *s.KeysAll
	}
	var f []JWK
	for _, k := range l {
		if k.Kid == kid {
			f = append(f, k)
		}
	}
	if len(f) > 1 {
		return nil, errors.New("kid repetido: rechazo")
	}
	if len(f) == 0 {
		return nil, nil
	}
	if f[0].Alg != alg {
		return nil, fmt.Errorf("la clave %s es %s, el token pide %s", kid, f[0].Alg, alg)
	}
	return &f[0], nil
}

// permitido: único algoritmo que este destinatario acepta.
func verify(tok string, src *Source, permitido string) error {
	p := strings.Split(strings.TrimSpace(tok), ".")
	var h struct{ Alg, Kid string }
	json.Unmarshal(dec(p[0]), &h)
	if permitido != "" && h.Alg != permitido {
		return fmt.Errorf("algoritmo %s no aceptado, solo %s", h.Alg, permitido)
	}
	k, e := find(src.get(), h.Kid, h.Alg)
	if e != nil {
		return e
	}
	if k == nil {
		if k, e = find(src.get(), h.Kid, h.Alg); e != nil {
			return e
		}
	}
	if k == nil {
		return errors.New("kid no encontrado tras releer una vez")
	}
	msg, sig := []byte(p[0]+"."+p[1]), dec(p[2])
	switch k.Alg {
	case "ML-DSA-65":
		pk, e := mldsa.NewPublicKey(mldsa.MLDSA65(), dec(k.Pub))
		if e != nil {
			return e
		}
		return mldsa.Verify(pk, msg, sig, nil)
	case "RS256":
		d := sha256.Sum256(msg)
		return rsa.VerifyPKCS1v15(&rsa.PublicKey{N: new(big.Int).SetBytes(dec(k.N)), E: int(new(big.Int).SetBytes(dec(k.E)).Int64())}, crypto.SHA256, d[:], sig)
	}
	return errors.New("algoritmo desconocido")
}

func main() {
	rd := func(n string) []byte { b, e := os.ReadFile(os.Getenv("FX") + "/" + n); if e != nil { panic(e) }; return b }
	a, c, dup := rd("a_control.json"), rd("c1_aparte_despues.json"), rd("d_kid_repetido.json")
	pq, rs, pqR := string(rd("token_mldsa_pq-1.txt")), string(rd("token_rs256.txt")), string(rd("token_mldsa_rsa-1.txt"))
	i := strings.LastIndex(pq, ".") + 10
	x := "A"
	if pq[i] == 'A' { x = "B" }
	malo := pq[:i] + x + pq[i+1:]
	t := func(n, tok, alg string, espera bool, docs ...[]byte) {
		s := &Source{docs: docs}
		e := verify(tok, s, alg)
		r, m := "ACEPTA", ""
		if e != nil { r, m = "RECHAZA", e.Error() }
		ok := "como se esperaba"
		if (e == nil) != espera { ok = "INESPERADO" }
		fmt.Printf("%s|%s|lecturas=%d|%s|%s\n", n, r, s.lecturas, ok, m)
	}
	t("P2 token ML-DSA-65, documento con keys_all", pq, "ML-DSA-65", true, c)
	t("P2 firma alterada", malo, "ML-DSA-65", false, c)
	t("P2 caché vieja sin keys_all, el sitio ya la publica", pq, "ML-DSA-65", true, a, c)
	t("P2 caché vieja y al releer sigue la vieja (caché intermedia)", pq, "ML-DSA-65", false, a, a)
	t("P2 destinatario sin cambiar, token RS256, documento con keys_all", rs, "RS256", true, c)
	t("P3 RS256 válido contra destinatario que ya cambió", rs, "ML-DSA-65", false, c)
	t("P3 CONTROL: mismo RS256 si el destinatario NO fija el algoritmo", rs, "", true, c)
	t("P3 kid repetido, RS256", rs, "RS256", false, dup)
	t("P3 kid repetido, ML-DSA-65", pqR, "ML-DSA-65", false, dup)
	for _, n := range []string{"a_control.json", "t4_mezcla_2y2.json", "t4_2y2.json"} {
		b := rd(n)
		var z bytes.Buffer
		w := gzip.NewWriter(&z); w.Write(b); w.Close()
		fmt.Printf("P4 %s|%d bytes|gzip %d bytes\n", n, len(b), z.Len())
	}
	fmt.Printf("P4 token RS256 %d bytes, token ML-DSA-65 %d bytes\n", len(rs), len(pq))
}
