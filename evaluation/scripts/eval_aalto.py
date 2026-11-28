"""Evaluate Cadence Guard's 8-zone keystroke representation on real typists
(Aalto 136M Keystrokes subset) vs. a key-level (non-private) baseline.
Detector: scaled-Manhattan anomaly detector (Killourhy & Maxion 2009)."""
import glob, os, json, math, collections, sys
import numpy as np
rng=np.random.default_rng(1)
D=sys.argv[1]
# ---------- zone windows from the real Rust extractor ----------
Z={}
for f in sorted(glob.glob(f'{D}/zones/*.csv')):
    a=np.genfromtxt(f,delimiter=',',skip_header=1)
    if a.ndim==1: a=a[None]
    Z[os.path.basename(f)[:-4]]=a[:,5:]          # 56-dim vectors
KEY=list(range(0,22)); ERR=list(range(34,47))
def split(X):
    n=len(X); k=int(round(n*2/3)); return X[:k],X[k:]
def detector_scores(enroll, tests, cols):
    E=enroll[:,cols]
    med=np.nanmedian(E,0)
    ok=~np.isnan(med)
    E=E[:,ok]; med=med[ok]
    mad=np.nanmean(np.abs(E-med),0); mad[mad<1e-6]=1e-6
    out=[]
    for T in tests:
        T=T[:,cols][:,ok]
        d=np.abs(T-med)/mad
        out.append(np.nanmean(d,1))
    return out
def eer(g,i):
    s=np.concatenate([g,i]); y=np.concatenate([np.zeros(len(g)),np.ones(len(i))])  # higher score = impostor
    o=np.argsort(s); y=y[o]
    frr=np.cumsum(y==0)[::-1]; # not used
    thr=np.unique(s); best=(1,)
    G=np.sort(g); I=np.sort(i)
    t=np.quantile(s,np.linspace(0,1,400))
    fr=np.array([(G>x).mean() for x in t]); fa=np.array([(I<=x).mean() for x in t])
    j=np.argmin(np.abs(fr-fa)); return (fr[j]+fa[j])/2
def smooth(x,k):
    if k==1 or len(x)<k: return x if k==1 else np.array([x.mean()])
    c=np.convolve(x,np.ones(k)/k,'valid'); return c
def run(W,cols,ks=(1,3,5),max_imp=200):
    names=[n for n in W if len(W[n])>=15]
    parts={n:split(W[n]) for n in names}
    res={k:[] for k in ks}
    for n in names:
        en,te=parts[n]
        others=[m for m in names if m!=n]
        others=list(rng.choice(others,min(max_imp,len(others)),replace=False))
        sc=detector_scores(en,[te]+[parts[m][1] for m in others],cols)
        for k in ks:
            g=smooth(sc[0],k); imp=np.concatenate([smooth(s,k) for s in sc[1:]])
            res[k].append(eer(g,imp))
    PER[len(PER)]=res
    return {k:(float(np.mean(v)),float(np.median(v)),float(np.std(v)),len(v)) for k,v in res.items()}
out={}
PER={}
out['zone_keystroke']=run(Z,KEY)
out['zone_keystroke+error']=run(Z,KEY+ERR)
out['zone_dwell_only']=run(Z,list(range(0,8)))
out['zone_flight_only']=run(Z,list(range(8,18)))
# ---------- key-level baseline (NOT privacy preserving) on same people ----------
import csv
raw=collections.defaultdict(list)
with open(f'{D}/aalto_pairs.csv') as f:
    r=csv.reader(f); next(r)
    for s,k,p,q in r: raw[s].append((int(k),float(p),float(q)))
cnt=collections.Counter(); dig=collections.Counter()
for s,v in raw.items():
    v.sort(key=lambda t:t[1])
    for a,b in zip(v,v[1:]): dig[(a[0],b[0])]+=1
    for t in v: cnt[t[0]]+=1
topk=[k for k,_ in cnt.most_common(30)]; topd=[d for d,_ in dig.most_common(60)]
ki={k:i for i,k in enumerate(topk)}; di={d:i for i,d in enumerate(topd)}
K={}
for s,v in raw.items():
    rows=[]
    for c in range(0,len(v)-34,35):
        ch=v[c:c+35]; x=np.full(len(topk)+len(topd),np.nan); acc=collections.defaultdict(list)
        for t in ch:
            if t[0] in ki: acc[ki[t[0]]].append(t[2]-t[1])
        for a,b in zip(ch,ch[1:]):
            if (a[0],b[0]) in di and b[1]-a[1]<1500: acc[len(topk)+di[(a[0],b[0])]].append(b[1]-a[1])
        for i,l in acc.items(): x[i]=np.median(l)
        rows.append(x)
    if rows: K[s]=np.array(rows)
out['key_level_baseline']=run(K,list(range(len(topk)+len(topd))))
# ---------- information hidden by zones ----------
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from zonemap import zone_of
kc=collections.Counter(); zc=collections.Counter(); kz=collections.Counter()
for s,v in raw.items():
    for t in v:
        z=zone_of(t[0])
        if z is None: continue
        kc[t[0]]+=1; zc[z]+=1
def H(c):
    n=sum(c.values()); return -sum(v/n*math.log2(v/n) for v in c.values())
out['entropy_bits']={'H_key':H(kc),'H_zone':H(zc),'H_key_given_zone':H(kc)-H(zc),'n_keystrokes':sum(kc.values()),'distinct_keys':len(kc)}
out['dataset']={'subjects_zone':len(Z),'zone_windows':int(sum(len(v) for v in Z.values())),'subjects_key':len(K),'key_windows':int(sum(len(v) for v in K.values()))}
json.dump(out,open(f'{D}/results.json','w'),indent=1); json.dump({'zone_keystroke':{str(k):list(map(float,v)) for k,v in PER[0].items()},'key_level':{str(k):list(map(float,v)) for k,v in PER[4].items()}},open(f'{D}/per_subject.json','w')); print(json.dumps(out,indent=1))
