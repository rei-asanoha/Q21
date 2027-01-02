# Converts the official files (NIST ACVP internalProjection.json, C2SP Wycheproof v1) to one line per case.
#   python3 convert.py FOLDER OUTPUT
# FOLDER holds acvp/<name of the ACVP folder>.json and wyche/<name of the file, without _test>.json.
import json,sys
R=sys.argv[1]+"/"; out=open(sys.argv[2],"w"); skip={}
P={"ML-DSA-65":"65","ML-DSA-87":"87","ML-KEM-1024":"1024"}
h=lambda s:(s or "").lower() or "-"
def w(*a): out.write(" ".join(a)+"\n")
def sk(k): skip[k]=skip.get(k,0)+1
def acvp(n): return json.load(open(R+f"acvp/{n}.json"))["testGroups"]
for g in acvp("ML-DSA-keyGen-FIPS204"):
    for t in g["tests"]:
        if g["parameterSet"] in P: w("keygen",P[g["parameterSet"]],"valid",h(t["seed"]),h(t["pk"]),h(t["sk"]))
for g in acvp("ML-DSA-sigGen-FIPS204"):
    if g["parameterSet"] not in P: continue
    for t in g["tests"]:
        if g["preHash"]=="preHash": sk("sigGen preHash"); continue
        kind="sign" if g["signatureInterface"]=="external" else ("signmu" if g["externalMu"] else "signint")
        m=t["mu"] if kind=="signmu" else t["message"]
        w(kind,P[g["parameterSet"]],"valid",h(t["sk"]),h(m),h(t.get("context")),h(t.get("rnd")),h(t["signature"]))
for g in acvp("ML-DSA-sigVer-FIPS204"):
    if g["parameterSet"] not in P: continue
    for t in g["tests"]:
        if g["preHash"]=="preHash": sk("sigVer preHash"); continue
        kind="verify" if g["signatureInterface"]=="external" else ("verifymu" if g["externalMu"] else "verifyint")
        w(kind,P[g["parameterSet"]],"valid" if t["testPassed"] else "invalid",h(t["pk"]),h(t["mu"] if kind=="verifymu" else t["message"]),h(t.get("context")),h(t["signature"]))
for g in acvp("ML-KEM-keyGen-FIPS203"):
    for t in g["tests"]:
        if g["parameterSet"] in P: w("kemkey","1024","valid",h(t["d"]+t["z"]),h(t["ek"]),h(t["dk"]))
for g in acvp("ML-KEM-encapDecap-FIPS203"):
    if g["parameterSet"] not in P: continue
    for t in g["tests"]:
        r="valid" if t.get("testPassed",True) else "invalid"; f=g["function"]
        if f=="encapsulation": w("encaps","1024","valid",h(t["ek"]),h(t["m"]),h(t["c"]),h(t["k"]))
        elif f=="decapsulation": w("decaps","1024","valid",h(t["dk"]),h(t["c"]),h(t["k"]))
        elif f=="encapsulationKeyCheck": w("ekcheck","1024",r,h(t["ek"]))
        else: w("dkcheck","1024",r,h(t["dk"]))
def wy(n): return json.load(open(R+f"wyche/{n}.json"))["testGroups"]
for p in ("65","87"):
    for g in wy(f"mldsa_{p}_verify"):
        for t in g["tests"]: w("verify",p,t["result"],h(g["publicKey"]),h(t["msg"]),h(t.get("ctx")),h(t["sig"]))
    for g in wy(f"mldsa_{p}_sign_seed"):
        for t in g["tests"]:
            if "msg" not in t: w("signseedmu",p,t["result"],h(g["privateSeed"]),h(t["mu"]),"-",h(t.get("sig"))); continue
            w("signseed",p,t["result"],h(g["privateSeed"]),h(t["msg"]),h(t.get("ctx")),h(t.get("sig")),h(t.get("rnd")))
for g in wy("mlkem_1024"):
    for t in g["tests"]: w("seeddecaps","1024",t["result"],h(t["seed"]),h(t.get("ek")),h(t["c"]),h(t.get("K")))
for g in wy("mlkem_1024_encaps"):
    for t in g["tests"]: w("encaps","1024",t["result"],h(t["ek"]),h(t["m"]),h(t["c"]),h(t["K"]))
for g in wy("mlkem_1024_keygen_seed"):
    for t in g["tests"]: w("kemkey","1024",t["result"],h(t["seed"]),h(t["ek"]),h(t["dk"]))
for g in wy("mlkem_1024_semi_expanded_decaps"):
    for t in g["tests"]: w("decaps","1024",t["result"],h(t["dk"]),h(t["c"]),h(t.get("K")))
print("skipped",skip)
