import json, math, os, sys, numpy as np, matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle
plt.rcParams.update({'font.family':'Liberation Serif','font.size':10,'axes.edgecolor':'#52514e','axes.labelcolor':'#0b0b0b',
 'xtick.color':'#52514e','ytick.color':'#52514e','axes.spines.top':False,'axes.spines.right':False,'axes.grid':True,'grid.color':'#e6e5e1','grid.linewidth':0.6,'axes.axisbelow':True})
C=['#2a78d6','#eb6834','#1baf7a','#eda100','#e87ba4','#008300','#6250d6','#e34948']
INK='#0b0b0b'; MUT='#52514e'
HERE=os.path.dirname(os.path.abspath(__file__)); ROOT=os.path.dirname(os.path.dirname(HERE))
F=os.path.join(ROOT,'report','figures')+os.sep; RES=os.path.join(ROOT,'evaluation','results')
R=json.load(open(os.path.join(RES,'results.json'))); P=json.load(open(os.path.join(RES,'per_subject.json')))
def save(n): plt.savefig(F+n,dpi=220,bbox_inches='tight',facecolor='white'); plt.close()

def box(ax,x,y,w,h,t,fc='#ffffff',ec=MUT,fs=9,bold=False):
    ax.add_patch(FancyBboxPatch((x,y),w,h,boxstyle='round,pad=0.02,rounding_size=0.08',fc=fc,ec=ec,lw=1))
    ax.text(x+w/2,y+h/2,t,ha='center',va='center',fontsize=fs,color=INK,fontweight='bold' if bold else 'normal',wrap=True)
def arrow(ax,a,b,t=None,off=(0,0.12)):
    ax.annotate('',xy=b,xytext=a,arrowprops=dict(arrowstyle='-|>',color=MUT,lw=1.1))
    if t: ax.text((a[0]+b[0])/2+off[0],(a[1]+b[1])/2+off[1],t,ha='center',va='bottom',fontsize=7.5,color=MUT,style='italic')

# 1 architecture
fig,ax=plt.subplots(figsize=(7.2,4.3)); ax.set_xlim(0,10); ax.set_ylim(0,6.2); ax.axis('off')
ax.add_patch(Rectangle((0.1,0.2),4.6,5.8,fc='#f3f7fd',ec=C[0],lw=1,ls='--')); ax.text(0.25,5.75,'User session (unprivileged)',fontsize=9,color=C[0],fontweight='bold')
ax.add_patch(Rectangle((5.3,0.2),4.6,5.8,fc='#fdf4f0',ec=C[1],lw=1,ls='--')); ax.text(5.45,5.75,'Privileged service (SYSTEM / root)',fontsize=9,color=C[1],fontweight='bold')
box(ax,0.5,4.1,3.8,1.2,'OS input hooks\nWindows LL hooks · macOS CGEventTap\nkey code → zone (0–7); injected input dropped',fs=8)
box(ax,0.5,2.3,3.8,1.2,'cadenced agent\nSPSC ring (8,192) → 56-feature windows\nlock / step-up executor',fs=8,bold=False)
box(ax,0.5,0.55,3.8,1.2,'Dashboard (Tauri v2 + React)\ntrust gauge · calibration grid · audit log\nprotection switch',fs=8)
box(ax,5.7,3.2,3.8,2.1,'cadenced service\ncontext engine · IF + LOF · ONNX embedding\nEWMA trust engine · strike engine\nsingle request_lock() safety gate',fs=8)
box(ax,5.7,0.55,3.8,1.6,'Encrypted vault (SQLCipher)\nfeature windows · models · strikes · audit\nkey sealed by DPAPI / Keychain',fs=8)
arrow(ax,(2.4,4.1),(2.4,3.5),'zone events',(0.55,-0.05))
arrow(ax,(4.3,3.0),(5.7,3.9),'feature windows',(-0.05,0.15)); arrow(ax,(5.7,3.55),(4.3,2.65),'Lock / StepUp',(0.25,-0.5))
arrow(ax,(4.3,1.15),(5.7,3.3),'state, commands',(-0.35,-0.25))
arrow(ax,(7.6,3.2),(7.6,2.15),'read / write',(0.55,-0.05))
ax.text(5.0,0.0,'All channels: Noise_NK_25519_ChaChaPoly_BLAKE2s over named pipe / Unix socket',ha='center',fontsize=7.5,color=MUT,style='italic')
save('fig_arch.png')

# 2 zone keyboard map
rows=[list('`1234567890-='),list('QWERTYUIOP[]\\'),list("ASDFGHJKL;'"),list('ZXCVBNM,./')]
zmap={}
for k in 'ASDFG': zmap[k]=0
for k in "HJKL;'": zmap[k]=1
for k in 'QWERTZXCVB`12345': zmap[k]=2
for k in 'YUIOP[]\\NM,./67890-=': zmap[k]=3
names=['LEFT_HOME','RIGHT_HOME','LEFT_TOP_BOT','RIGHT_TOP_BOT','MODIFIER','SPACE_ENTER','BACKSPACE_DEL','NAV_ARROWS']
fig,ax=plt.subplots(figsize=(7.2,3.2)); ax.set_xlim(-0.2,16.4); ax.set_ylim(-0.4,5.3); ax.axis('off'); ax.set_aspect('equal')
def key(x,y,w,label,z):
    ax.add_patch(FancyBboxPatch((x+0.05,y+0.05),w-0.1,0.9,boxstyle='round,pad=0,rounding_size=0.12',fc=C[z],ec='white',lw=1,alpha=0.85))
    ax.text(x+w/2,y+0.5,label,ha='center',va='center',fontsize=7,color='white',fontweight='bold')
off=[0,1.5,1.8,2.3]
for r,row in enumerate(rows):
    y=4-r
    if r==0: key(0,y,1,'Esc',2)
    if r==1: key(0,y,1.5,'Tab',2)
    if r==2: key(0,y,1.8,'Caps',4)
    if r==3: key(0,y,2.3,'Shift',4)
    for i,k in enumerate(row): key(off[r]+i+(1 if r==0 else 0),y,1,k,zmap[k])
key(14,4,2,'Bksp',6); key(14.5,3,1.5,'Del',6); key(12.8,2,2.2,'Enter',5); key(12.3,1,1.8,'Shift',4)
key(0,0,1.5,'Ctrl',4); key(1.5,0,1.3,'Win',4); key(2.8,0,1.3,'Alt',4); key(4.1,0,6,'Space',5); key(10.1,0,1.3,'Alt',4)
key(13.2,0,1,'←',7); key(14.2,0,1,'↓',7); key(15.2,0,1,'→',7); key(14.2,1,1,'↑',7)
for i,n in enumerate(names):
    yy=-0.6 if i<4 else -1.1
    ax.add_patch(Rectangle((0.2+(i%4)*4,yy-0.15),0.3,0.3,fc=C[i],ec='none'))
    ax.text(0.6+(i%4)*4,yy,f'{i}  {n}',fontsize=7,va='center',color=INK)
ax.set_ylim(-1.4,5.1)
plt.subplots_adjust(top=0.98); 
# move legend above keyboard
save('fig_zones.png')

# 3 pipeline
fig,ax=plt.subplots(figsize=(7.2,2.3)); ax.set_xlim(0,14.4); ax.set_ylim(0,3.4); ax.axis('off')
st=[('Capture','OS hook\ncallback'),('Zone map','key → zone\nkey dropped'),('Ring','wait-free\n8,192 slots'),('Features','56 dims\n5 s / 35 keys'),('Context','8 slots ×\n2 day types'),('Models','IF + LOF,\nembedding'),('Trust','EWMA\n0–100'),('Response','step-up,\nsafe lock')]
for i,(a,b) in enumerate(st):
    x=0.1+i*1.8
    ax.add_patch(FancyBboxPatch((x,1.0),1.5,1.6,boxstyle='round,pad=0.02,rounding_size=0.1',fc='white',ec=C[0] if i<3 else (C[2] if i<6 else C[1]),lw=1.3))
    ax.text(x+0.75,2.25,a,ha='center',fontsize=8.5,fontweight='bold',color=INK); ax.text(x+0.75,1.55,b,ha='center',va='center',fontsize=7,color=MUT)
    if i<7: ax.annotate('',xy=(x+1.8,1.8),xytext=(x+1.5,1.8),arrowprops=dict(arrowstyle='-|>',color=MUT,lw=1))
for (x0,x1,t,c) in [(0.1,5.2,'agent (user session)',C[0]),(5.5,10.6,'service: learning',C[2]),(10.9,14.3,'service: decision',C[1])]:
    ax.plot([x0,x1],[0.7,0.7],color=c,lw=2); ax.text((x0+x1)/2,0.3,t,ha='center',fontsize=7.5,color=c)
save('fig_pipeline.png')

# 4 trust bands and response
fig,ax=plt.subplots(figsize=(7.2,2.6)); ax.axis('off'); ax.set_xlim(0,100); ax.set_ylim(0,10)
bands=[(0,25,C[7],'0–24  Lock + strike\n(only if protection is ON\nand the safety gate allows)'),(25,50,C[3],'25–49  Step-up\nWindows Hello / Touch ID'),(50,80,C[0],'50–79  Watch\n2 s windows'),(80,100,C[2],'80–100  Invisible\nlearning allowed')]
for a,b,c,t in bands:
    ax.add_patch(Rectangle((a,5.2),b-a,2.2,fc=c,ec='white',lw=2,alpha=0.9))
    ax.text((a+b)/2,3.6,t,ha='center',va='center',fontsize=7.6,color=INK)
for v in (0,25,50,80,100): ax.text(v,7.7,str(v),ha='center',fontsize=8,color=MUT)
ax.text(50,9.2,'Trust score T (EWMA of owner similarity)',ha='center',fontsize=9,fontweight='bold')
ax.text(50,0.6,'Strikes: 1 → 2 min cooldown · 2 → 5 min · 3 → 15 min + alert  |  v0.3 gate: ≤ 3 locks / 30 min, 120 s unlock grace, ≤ 2 re-locks',ha='center',fontsize=7.3,color=MUT,style='italic')
save('fig_trust.png')

# 5 circadian weights
h=np.linspace(0,24,481)
def w(hour):
    out=[]
    for i in range(8):
        c=i*3+1.5; d=abs(hour-c); d=24-d if d>12 else d; out.append(math.exp(-0.5*(d/1.5)**2))
    s=sum(out); return [o/s for o in out]
W=np.array([w(x) for x in h])
fig,ax=plt.subplots(figsize=(7.2,2.6))
for i in range(8): ax.plot(h,W[:,i],color=C[i],lw=2,label=f'S{i} ({i*3:02d}–{i*3+3:02d} h)')
ax.set_xlim(0,24); ax.set_xticks(range(0,25,3)); ax.set_xlabel('Hour of day'); ax.set_ylabel('Slot weight $w_i(h)$'); ax.set_ylim(0,1)
ax.legend(ncol=4,fontsize=7,frameon=False,loc='upper center',bbox_to_anchor=(0.5,1.28))
save('fig_circadian.png')

# 6 EER vs windows aggregated
ks=['1','3','5']; z=[R['zone_keystroke'][k][0]*100 for k in ks]; kl=[R['key_level_baseline'][k][0]*100 for k in ks]
zm=[R['zone_keystroke'][k][1]*100 for k in ks]; km_=[R['key_level_baseline'][k][1]*100 for k in ks]
fig,ax=plt.subplots(figsize=(6.4,3.0)); x=np.arange(3); bw=0.36
b1=ax.bar(x-bw/2-0.01,z,bw,color=C[0],label='8-zone features (Cadence Guard, privacy-preserving)')
b2=ax.bar(x+bw/2+0.01,kl,bw,color=C[1],label='Key-level baseline (records key identity)')
for b,v in list(zip(b1,z))+list(zip(b2,kl)): ax.text(b.get_x()+b.get_width()/2,v+0.8,f'{v:.1f}%',ha='center',fontsize=8,color=INK)
ax.set_xticks(x,['1 window\n(≈35 keys)','3 windows\n(≈105 keys)','5 windows\n(≈175 keys)']); ax.set_ylabel('Mean EER (%)'); ax.set_ylim(0,50); ax.grid(axis='x',visible=False)
ax.legend(fontsize=8,frameon=False,loc='upper right')
save('fig_eer_k.png')

# 7 per-subject EER distribution
fig,ax=plt.subplots(figsize=(6.4,2.8)); bins=np.linspace(0,60,31)
ax.hist(np.array(P['zone_keystroke']['1'])*100,bins,color=C[0],alpha=0.85,label='8-zone, 1 window',edgecolor='white')
ax.hist(np.array(P['zone_keystroke']['5'])*100,bins,color=C[2],alpha=0.75,label='8-zone, 5 windows',edgecolor='white')
ax.set_xlabel('Per-subject EER (%)'); ax.set_ylabel('Number of subjects'); ax.legend(frameon=False,fontsize=8)
save('fig_eer_hist.png')

# 8 ablation
groups=[('zone_dwell_only','Dwell (8)'),('zone_flight_only','Flight (10)'),('zone_keystroke','All keystroke (22)'),('zone_keystroke+error','Keystroke + error (35)')]
fig,ax=plt.subplots(figsize=(6.4,2.9)); x=np.arange(len(groups)); bw=0.26
for j,k in enumerate(ks):
    vals=[R[g][k][0]*100 for g,_ in groups]
    bars=ax.bar(x+(j-1)*(bw+0.02),vals,bw,color=C[j],label=f'{k} window' + ('s' if k!='1' else ''))
    for b,v in zip(bars,vals): ax.text(b.get_x()+b.get_width()/2,v+0.6,f'{v:.1f}',ha='center',fontsize=6.8,color=INK)
ax.set_xticks(x,[l for _,l in groups]); ax.set_ylabel('Mean EER (%)'); ax.set_ylim(0,42); ax.grid(axis='x',visible=False); ax.legend(frameon=False,fontsize=8,ncol=3)
save('fig_ablation.png')

# 9 entropy
E=R['entropy_bits']
fig,ax=plt.subplots(figsize=(6.0,2.2))
vals=[E['H_key'],E['H_zone'],E['H_key_given_zone']]; labs=['H(key) — what a keylogger sees','H(zone) — what Cadence Guard keeps','H(key | zone) — hidden from Cadence Guard']
bars=ax.barh(range(3),vals,color=[C[7],C[0],C[2]],height=0.55)
for b,v in zip(bars,vals): ax.text(v+0.05,b.get_y()+b.get_height()/2,f'{v:.2f} bits',va='center',fontsize=8)
ax.set_yticks(range(3),labs,fontsize=8); ax.invert_yaxis(); ax.set_xlabel('Entropy per keystroke (bits), 426,814 real keystrokes'); ax.set_xlim(0,5.3); ax.grid(axis='y',visible=False)
save('fig_entropy.png')

# 10 gantt
tasks=[('Literature review & requirements',1,3,0),('Threat model & architecture',3,2,0),('Capture layer & zone mapping',4,3,1),('Feature, context & ML engine',5,4,1),('Trust, strike engine & vault',7,3,1),('IPC, service & dashboard',8,3,1),('Packaging (Windows / macOS / CI)',10,2,2),('Field trial v0.2 & incident analysis',11,1,3),('Safety redesign v0.3',12,1,2),('Real-data evaluation (Aalto)',12,1,3),('Report, slides & viva',13,2,0)]
fig,ax=plt.subplots(figsize=(7.2,3.4))
for i,(t,s,d,c) in enumerate(tasks): ax.barh(i,d,left=s,color=C[c],height=0.6)
ax.set_yticks(range(len(tasks)),[t for t,*_ in tasks],fontsize=8); ax.invert_yaxis(); ax.set_xlim(1,15); ax.set_xticks(range(1,16)); ax.set_xlabel('Trimester week'); ax.grid(axis='y',visible=False)
from matplotlib.patches import Patch
ax.legend(handles=[Patch(color=C[0],label='Research & documentation'),Patch(color=C[1],label='Implementation'),Patch(color=C[2],label='Release engineering'),Patch(color=C[3],label='Testing & evaluation')],fontsize=7.5,frameon=False,loc='upper center',bbox_to_anchor=(0.4,-0.18),ncol=4)
save('fig_gantt.png')

# 11 safety gate flow
fig,ax=plt.subplots(figsize=(7.2,3.6)); ax.set_xlim(0,12); ax.set_ylim(0,7); ax.axis('off')
box(ax,0.0,5.6,2.9,0.9,'Lock request\n(trust, strike, tamper, CLI)',fs=7.5)
q=[('Protection ON and\nbiometric step-up works?',5.6),('Owner unlocked\n< 120 s ago?',4.0),('≥ 3 locks in\nlast 30 min?',2.4)]
for i,(t,y) in enumerate(q): box(ax,3.4,y,2.8,0.9,t,fc='#f3f7fd',ec=C[0],fs=7.5)
arrow(ax,(2.9,6.05),(3.4,6.05))
arrow(ax,(4.8,5.6),(4.8,4.9),'yes',(0.25,-0.1)); arrow(ax,(4.8,4.0),(4.8,3.3),'no',(0.25,-0.1))
box(ax,3.4,0.6,2.8,0.9,'LOCK session\nrecord strike + audit',fc='#fdecec',ec=C[7],fs=7.5,bold=True)
arrow(ax,(4.8,2.4),(4.8,1.5),'no',(0.25,-0.1))
box(ax,7.6,4.8,4.0,1.4,'Do NOT lock\nlog "would_lock" in audit\n(monitor-only keeps learning)',fc='#eefaf4',ec=C[2],fs=7.5)
box(ax,7.6,2.2,4.0,1.2,'Switch protection OFF\ncritical alert to owner',fc='#fff7e6',ec=C[3],fs=7.5)
arrow(ax,(6.2,6.05),(7.6,5.7),'no',(0,0.02)); arrow(ax,(6.2,4.45),(7.6,5.2),'yes',(0,-0.3)); arrow(ax,(6.2,2.85),(7.6,2.8),'yes',(0,0.02))
arrow(ax,(9.6,3.4),(9.6,4.8))
save('fig_gate.png')
print('ok')
