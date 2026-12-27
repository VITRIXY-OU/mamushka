import sys,os,json,importlib.metadata as md
lib=sys.argv[1]; FX=os.environ["FX"]; tok=open(FX+"/token_rs256.txt").read()
def pyjwt(doc,d):
    import jwt
    k=jwt.PyJWKClient(f"http://127.0.0.1:8899/{d}.json").get_signing_key_from_jwt(tok); jwt.decode(tok,k.key,algorithms=["RS256"],audience="api")
def jwcrypto(doc,d):
    from jwcrypto import jwk,jwt
    jwt.JWT(jwt=tok,key=jwk.JWKSet.from_json(doc),algs=["RS256"])
def authlib(doc,d):
    from authlib.jose import jwt,JsonWebKey
    jwt.decode(tok,JsonWebKey.import_key_set(json.loads(doc)))
def joserfc(doc,d):
    from joserfc import jwt; from joserfc.jwk import KeySet
    jwt.decode(tok,KeySet.import_key_set(json.loads(doc)),algorithms=["RS256"])
def python_jose(doc,d):
    from jose import jwt
    jwt.decode(tok,json.loads(doc),algorithms=["RS256"],audience="api")
f=globals()[lib.replace("-","_")]
for d in "a_control b1_mezcla_primera b2_mezcla_ultima c1_aparte_despues c2_aparte_antes z_sin_clave".split():
    r,m="OK",""
    try: f(open(f"{FX}/{d}.json").read(),d)
    except Exception as e: r,m="FALLA",f"{type(e).__name__}: {e}".replace("\n"," ")[:160]
    print("Python",lib,md.version(lib),d,r,m,sep="|")
