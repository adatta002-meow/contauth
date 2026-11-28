"""Convert downloaded Aalto 136M Keystrokes participant files into the CSV that
`cadenced replay` expects. Only KEYCODE, PRESS_TIME and RELEASE_TIME are read;
the typed text is never read. Participants on small/on-screen keyboards are excluded.
Usage: python3 prepare_pairs.py <aalto_dir> <out.csv>"""
import glob, csv, os, sys
D, OUT = sys.argv[1], sys.argv[2]
meta = {}
with open(os.path.join(D, 'Keystrokes/files/metadata_participants.txt'), encoding='latin-1') as f:
    for row in csv.DictReader(f, delimiter='\t'): meta[row['PARTICIPANT_ID']] = row
out = open(OUT, 'w'); out.write('subject,keycode,press_ms,release_ms\n'); kept = 0
for p in sorted(glob.glob(os.path.join(D, 'Keystrokes/files/*_keystrokes.txt'))):
    pid = os.path.basename(p).split('_')[0]; m = meta.get(pid)
    if not m or m['KEYBOARD_TYPE'] not in ('full', 'laptop'): continue
    lines = open(p, encoding='latin-1', errors='replace').read().splitlines(); hdr = lines[0].split('\t')
    iK, iP, iR = hdr.index('KEYCODE'), hdr.index('PRESS_TIME'), hdr.index('RELEASE_TIME')
    for ln in lines[1:]:
        c = ln.split('\t')
        if len(c) != len(hdr): continue
        try: out.write(f'{pid},{int(c[iK])},{float(c[iP]):.0f},{float(c[iR]):.0f}\n')
        except ValueError: continue
    kept += 1
print('participants kept:', kept)
