// Genera claves de prueba (RSA-2048, EC P-256, 2 ML-DSA-65), los JWK Sets y los tokens.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
)

func b(x []byte) string { return base64.RawURLEncoding.EncodeToString(x) }
func ck(e error) {
	if e != nil {
		panic(e)
	}
}

type J = map[string]any

func w(n, s string) { ck(os.WriteFile("../fx/"+n, []byte(s), 0644)) }
func js(v any) string { x, e := json.Marshal(v); ck(e); return string(x) }

const claims = `{"iss":"https://issuer.test","aud":"api","sub":"u1","iat":1790000000,"exp":4102444800}`

func in(alg, kid string) string {
	return b([]byte(fmt.Sprintf(`{"alg":"%s","typ":"JWT","kid":"%s"}`, alg, kid))) + "." + b([]byte(claims))
}

func main() {
	r, e := rsa.GenerateKey(rand.Reader, 2048)
	ck(e)
	ec, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ck(e)
	m1, e := mldsa.GenerateKey(mldsa.MLDSA65())
	ck(e)
	m2, e := mldsa.GenerateKey(mldsa.MLDSA65())
	ck(e)
	xy, e := ec.PublicKey.Bytes()
	ck(e)
	R := js(J{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "rsa-1", "n": b(r.N.Bytes()), "e": b(big.NewInt(int64(r.E)).Bytes())})
	E := js(J{"kty": "EC", "use": "sig", "alg": "ES256", "kid": "ec-1", "crv": "P-256", "x": b(xy[1:33]), "y": b(xy[33:])})
	ak := func(kid string, k *mldsa.PrivateKey) string {
		return js(J{"kty": "AKP", "use": "sig", "alg": "ML-DSA-65", "kid": kid, "pub": b(k.PublicKey().Bytes())})
	}
	P, Q := ak("pq-1", m1), ak("pq-2", m2)
	w("a_control.json", `{"keys":[`+R+`,`+E+`]}`)
	w("b1_mezcla_primera.json", `{"keys":[`+P+`,`+R+`,`+E+`]}`)
	w("b2_mezcla_ultima.json", `{"keys":[`+R+`,`+E+`,`+P+`]}`)
	w("c1_aparte_despues.json", `{"keys":[`+R+`,`+E+`],"keys_all":[`+R+`,`+E+`,`+P+`]}`)
	w("c2_aparte_antes.json", `{"keys_all":[`+P+`,`+R+`,`+E+`],"keys":[`+R+`,`+E+`]}`)
	w("t4_2y2.json", `{"keys":[`+R+`,`+E+`],"keys_all":[`+R+`,`+E+`,`+P+`,`+Q+`]}`)
	w("t4_mezcla_2y2.json", `{"keys":[`+R+`,`+E+`,`+P+`,`+Q+`]}`)
	// Control de falla: sin la clave que firma. Todo lector debe rechazar.
	w("z_sin_clave.json", `{"keys":[`+E+`]}`)
	// kid repetido con otro alg (prueba 3)
	w("d_kid_repetido.json", `{"keys":[`+R+`,`+E+`],"keys_all":[`+R+`,`+ak("rsa-1", m1)+`]}`)

	s := in("RS256", "rsa-1")
	h := sha256.Sum256([]byte(s))
	sg, e := rsa.SignPKCS1v15(rand.Reader, r, crypto.SHA256, h[:])
	ck(e)
	w("token_rs256.txt", s+"."+b(sg))
	for _, k := range []string{"pq-1", "rsa-1"} {
		s = in("ML-DSA-65", k)
		sg, e = m1.Sign(rand.Reader, []byte(s), &mldsa.Options{})
		ck(e)
		w("token_mldsa_"+k+".txt", s+"."+b(sg))
	}
}
