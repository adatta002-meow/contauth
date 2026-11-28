import os, matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
plt.rcParams.update({'mathtext.fontset':'stix','font.family':'STIXGeneral'})
E={
 'eq31': r'$w_i(h)=\dfrac{\exp\!\left(-d_i(h)^2/2\sigma^2\right)}{\sum_{j=0}^{7}\exp\!\left(-d_j(h)^2/2\sigma^2\right)},\qquad \sigma=1.5\ \mathrm{h}$',
 'eq32': r'$T_t=\alpha_t\cdot 100\,S_t+(1-\alpha_t)\,T_{t-1}$',
 'eq33': r'$\alpha_t=\max\!\left(0.11,\ 0.45\cdot\min\!\left(1,\ \dfrac{k_t}{35}+\dfrac{m_t}{150}\right)\right)$',
 'eq34': r'$s(x)=\dfrac{1}{|J|}\sum_{j\in J}\dfrac{|x_j-\mu_j|}{\sigma_j}$',
}
for k,v in E.items():
    fig=plt.figure(figsize=(0.01,0.01)); fig.text(0,0,v,fontsize=15)
    fig.savefig(os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),'report','figures',f'{k}.png'),dpi=300,bbox_inches='tight',pad_inches=0.04,transparent=False,facecolor='white'); plt.close()
print('ok')
