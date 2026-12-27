import os,json,importlib.metadata as md
from cryptojwt.key_bundle import KeyBundle; from cryptojwt.jws.jws import factory
FX=os.environ["FX"]; tok=open(FX+"/token_rs256.txt").read()
for d in "a_control b1_mezcla_primera b2_mezcla_ultima c1_aparte_despues c2_aparte_antes z_sin_clave".split():
    r,m="OK",""
    try:
        kb=KeyBundle(source=f"http://127.0.0.1:8899/{d}.json",fileformat="jwks"); factory(tok).verify_compact(tok,kb.keys())
    except Exception as e: r,m="FALLA",f"{type(e).__name__}: {e}"[:160]
    print("Python","cryptojwt",md.version("cryptojwt"),d,r,m,sep="|")
