import json, re, subprocess, sys
pdf, markers, out = sys.argv[1:4]
M = json.load(open(markers))
n = int(re.search(r'Pages:\s+(\d+)', subprocess.run(['pdfinfo', pdf], capture_output=True, text=True).stdout).group(1))
pages = [subprocess.run(['pdftotext', '-layout', '-f', str(i), '-l', str(i), pdf, '-'], capture_output=True, text=True).stdout for i in range(1, n + 1)]
norm = lambda s: re.sub(r'\s+', ' ', s).strip()
P = [norm(p) for p in pages]
def roman(k):
    vals = [(10,'x'),(9,'ix'),(5,'v'),(4,'iv'),(1,'i')]; r=''
    for v,s in vals:
        while k>=v: r+=s; k-=v
    return r
# main matter starts at the page beginning with "Chapter 1 Introduction"
main = next(i for i,p in enumerate(P) if p.startswith('Chapter 1 Introduction'))
res = {}
for k in M['FM']:
    i = next(i for i,p in enumerate(P[1:main],1) if p.startswith(k))
    res['FM:'+k] = roman(i)       # page index 1 => i (cover is index 0)
def find_main(text, start=main):
    t = norm(text)
    for i in range(start, n):
        if t in P[i]: return i
    return None
for e in M['toc']:
    t = e['text']
    if t.startswith('Chapter'):
        num = t.split()[1]; i = next(i for i in range(main, n) if P[i].startswith(f'Chapter {num} '))
    else:
        num, title = t.split(' ', 1); i = find_main(f'{num} {title}')
    res[e['key']] = i - main + 1
for grp in ('figs','tabs','algs'):
    for e in M[grp]:
        i = find_main(e['text']); res[e['key']] = i - main + 1
res['BIB'] = next(i for i in range(main, n) if P[i].startswith('Bibliography')) - main + 1
for a in 'ABC':
    res['APP'+a] = next(i for i in range(main, n) if P[i].startswith(f'Appendix {a}')) - main + 1
json.dump(res, open(out,'w'), indent=1); print(res)
