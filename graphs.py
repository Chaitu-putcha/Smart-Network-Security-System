"""Build evidence-backed charts from the actual training results."""
import json
from pathlib import Path
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
from core import ROOT
r=json.loads((ROOT/'results/metrics.json').read_text());a=r['aggregates'];names=list(a);mode=r['data_mode'];dest=ROOT/'results/graphs';dest.mkdir(exist_ok=True)
def setup(t,y):
    fig,ax=plt.subplots(figsize=(8.5,4.5));ax.set_title(t+'\n'+mode,fontsize=13,weight='bold');ax.set_ylabel(y);ax.grid(axis='y',alpha=.2);ax.set_axisbelow(True);ax.spines[['top','right']].set_visible(False);return fig,ax
def save(fig,n):fig.tight_layout();fig.savefig(dest/n,dpi=160);plt.close(fig)
def bars(key,title,unit,n,scale=1):
    fig,ax=setup(title,unit);vals=[a[k][key]['mean']*scale for k in names];sd=[(a[k][key]['sd'] or 0)*scale for k in names];b=ax.bar(names,vals,yerr=sd,capsize=4,color=['#315b7d','#159a8b','#7392ab','#b9a162']);ax.bar_label(b,fmt='%.3g',padding=4);ax.tick_params(axis='x',rotation=14);save(fig,n)
bars('accuracy','Accuracy: mean ± SD','Accuracy (%)','01_accuracy.png',100)
fig,ax=setup('Macro precision, recall and F1','Score (0–1)');x=np.arange(len(names))
for i,k in enumerate(['macro_precision','macro_recall','macro_f1']):ax.bar(x+(i-1)*.24,[a[n][k]['mean'] for n in names],.23,label=k,yerr=[a[n][k]['sd'] or 0 for n in names],capsize=2)
ax.set_xticks(x,names,rotation=14);ax.legend();save(fig,'02_macro_metrics.png')
bars('benign_fpr','Benign false-positive rate','FPR (%)','03_false_positive_rate.png',100)
bars('fit_seconds','Training time','Seconds','04_training_time.png')
bars('batch_inference_ms_per_row','Batch inference mean per record','ms / flow','05_batch_inference.png')
fig,ax=plt.subplots(figsize=(7,5));m=np.array(r['chosen_metrics']['confusion_matrix']);im=ax.imshow(m,cmap='Blues');ax.set_xticks(range(len(r['labels'])),r['labels'],rotation=25);ax.set_yticks(range(len(r['labels'])),r['labels']);ax.set_xlabel('Predicted');ax.set_ylabel('Actual');ax.set_title('Held-out confusion matrix\n'+r['chosen_model'])
for i in range(m.shape[0]):
 for j in range(m.shape[1]):ax.text(j,i,str(m[i,j]),ha='center',va='center',color='white' if m[i,j]>m.max()/2 else 'black',weight='bold')
fig.colorbar(im,ax=ax);save(fig,'06_confusion_matrix.png')
bars('attack_recall','Binary attack recall','Recall (%)','07_attack_recall.png',100)
fig,ax=setup('Clean sampled class support','Unique records');b=ax.bar(r['class_counts'].keys(),r['class_counts'].values(),color='#159a8b');ax.bar_label(b);save(fig,'08_class_support.png')
fig,ax=setup('RF balanced vs unweighted relative change','Improvement (%)');keys=['accuracy','macro_f1','attack_recall','benign_fpr'];v=[];k2=[]
for k in keys:
 base=a['RF unweighted'][k]['mean'];prop=a['RF balanced'][k]['mean']
 if base: v.append((base-prop if k=='benign_fpr' else prop-base)/base*100);k2.append(k)
ax.bar(k2,v,color=['#159a8b' if z>=0 else '#c45760' for z in v]);ax.axhline(0,color='black',lw=.7);save(fig,'09_rf_relative_change.png')
print('Generated 9 plots from measured values:',dest)
