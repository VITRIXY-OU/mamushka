import sys,glob,collections
R=collections.OrderedDict()
for f in sorted(glob.glob(sys.argv[1]+"/*.txt")):
    for l in open(f):
        p=l.rstrip("\n").split("|",5)
        if len(p)==6: R.setdefault(tuple(p[:3]),{})[p[3]]=p[4]
C=["a_control","b1_mezcla_primera","b2_mezcla_ultima","c1_aparte_despues","c2_aparte_antes","z_sin_clave"]
bad=[k for k,v in R.items() if v.get("a_control")!="OK" or v.get("z_sin_clave")!="FALLA" or len(v)!=6]
print("| Lenguaje | Biblioteca | Versión | "+" | ".join(C)+" |\n|"+"---|"*9)
for k,v in sorted(R.items()): print("| "+" | ".join(k)+" | "+" | ".join(v.get(c,"?") for c in C)+" |")
g=[(k,v) for k,v in R.items() if k not in bad]
print(f"\nCasos válidos (biblioteca+versión): {len(g)}; bibliotecas distintas: {len({k[:2] for k,_ in g})}; descartados: {bad}")
for c in C: 
    x=[k for k,v in g if v[c]!="OK"]; print(f"{c}: fallan {len(x)} versiones, {len({k[:2] for k in x})} bibliotecas")
m=[k for k,v in g if "FALLA" in(v[C[1]],v[C[2]])]; s=[k for k,v in g if "FALLA" in(v[C[3]],v[C[4]])]
print(f"mezclada (primera o última): {len(m)} versiones, {len({k[:2] for k in m})} bibliotecas\naparte: {len(s)} versiones: {s}")

def proj(k):
    n=k[1]
    for p in ("go-jose","jwx","keyfunc"):
        if k[0]=="Go" and p in n: n=p
    return (k[0],n)
A={proj(k) for k,_ in g}; M={proj(k) for k in m}; S={proj(k) for k in s}
print(f"Juntando versiones mayores del mismo proyecto: {len(A)} proyectos en {len({a[0] for a in A})} lenguajes; mezclada falla en alguna versión de {len(M)}; aparte en {len(S)}")
import re
last={}
for k,v in g:
    n=[int(x) for x in re.findall(r"\d+",k[2])]
    if proj(k) not in last or n>last[proj(k)][0]: last[proj(k)]=(n,k,v)
print("Solo la versión más nueva probada de cada proyecto: mezclada falla", [k[1:] for n,k,v in last.values() if "FALLA" in (v[C[1]],v[C[2]])], "| aparte falla", [k for n,k,v in last.values() if "FALLA" in (v[C[3]],v[C[4]])])
