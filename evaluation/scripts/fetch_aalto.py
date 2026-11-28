"""Download the first N participant files (plus metadata) of the Aalto 136M Keystrokes
archive with HTTP range requests, without fetching the full 1.4 GB zip.
Usage: python3 fetch_aalto.py <out_dir> <N>   (the report used N=600)"""
import json, os, sys, time
from remotezip import RemoteZip
URL='https://userinterfaces.aalto.fi/136Mkeystrokes/data/Keystrokes.zip'
out=sys.argv[1]; N=int(sys.argv[2])
os.makedirs(out, exist_ok=True)
np_=os.path.join(out,'names.json')
if not os.path.exists(np_):
    json.dump(RemoteZip(URL).namelist(), open(np_,'w'))
names=json.load(open(np_))
files=['Keystrokes/files/metadata_participants.txt']+[n for n in names if n.endswith('_keystrokes.txt')][:N]
todo=[f for f in files if not os.path.exists(os.path.join(out,f))]
print('todo',len(todo),flush=True)
z=None; fails=0
i=0
while i < len(todo):
    try:
        if z is None: z=RemoteZip(URL)
        z.extract(todo[i],out); i+=1
        if i%50==0: print(i,flush=True)
    except Exception as e:
        fails+=1; z=None; time.sleep(2)
        if fails>200: print('too many fails'); break
print('done fails',fails)
