"""Train and evaluate, recording provenance. Never silently substitutes synthetic data."""
import argparse, json, time, csv, hashlib
from pathlib import Path
import numpy as np
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.metrics import accuracy_score,precision_recall_fscore_support,classification_report,confusion_matrix
from core import ROOT,FEATURES,filehash,label_norm,digest

def synthetic(n=6000):
    rng=np.random.default_rng(4806)
    labels=rng.choice(['BENIGN','DEMO_DDOS','DEMO_SCAN','DEMO_BRUTE_FORCE'],n,p=[.65,.16,.12,.07])
    # deliberately overlapping log-normal synthetic profiles (not actual network observations)
    means={'BENIGN':[7.5,2.3,1.9,5.4,5.3,4.1,4.2,5.5,5.1,5.2,5.0,4.2],
           'DEMO_DDOS':[5.6,4.0,0.7,6.4,3.0,3.4,2.9,3.0,3.0,3.1,2.7,3.6],
           'DEMO_SCAN':[4.0,.8,.3,3.9,2.8,3.6,2.9,3.1,2.0,2.5,1.9,3.3],
           'DEMO_BRUTE_FORCE':[7.6,3.1,2.7,5.8,5.1,3.9,3.9,4.7,4.3,4.6,4.3,3.9]}
    out=np.exp(np.array([means[x] for x in labels])+rng.normal(0,1.25,(n,len(FEATURES))))
    df=pd.DataFrame(out.round(4),columns=FEATURES);df['Label']=labels
    return df
def read_real(paths,cap):
    all_rows=[];manifest=[]
    for path in paths:
        selected=[]
        # bounded memory, sample within every chunk; use only listed columns after trimming
        for i,chunk in enumerate(pd.read_csv(path,encoding='latin1',chunksize=25000,low_memory=False)):
            chunk.columns=chunk.columns.str.strip()
            if not set(FEATURES+['Label']).issubset(chunk.columns):raise ValueError('Missing CIC feature or Label in '+str(path))
            x=chunk[FEATURES+['Label']].copy()
            for k in FEATURES:x[k]=pd.to_numeric(x[k],errors='coerce')
            x['Label']=x['Label'].map(label_norm)
            x=x.replace([np.inf,-np.inf],np.nan).dropna()
            x=x[(x[FEATURES]>=0).all(axis=1)]
            # sample per class per chunk, then per source; not representative prevalence
            for _,g in x.groupby('Label'): selected.append(g.sample(min(len(g),cap),random_state=4806+i))
        if not selected:raise ValueError('No valid rows: '+str(path))
        source=pd.concat(selected,ignore_index=True)
        source=pd.concat([g.sample(min(len(g),cap),random_state=4806) for _,g in source.groupby('Label')],ignore_index=True)
        manifest.append({'file':path.name,'sha256':filehash(path),'sampled_rows':len(source),'class_cap':cap})
        all_rows.append(source)
    return pd.concat(all_rows,ignore_index=True),manifest
def clean(df):
    # exact feature duplicates grouped; conflicting feature-label duplicates removed
    before=len(df)
    dup=df.groupby(FEATURES,sort=False)['Label'].transform('nunique')
    df=df[dup==1].drop_duplicates(FEATURES).reset_index(drop=True)
    counts=df.Label.value_counts(); excluded=counts[counts<30].to_dict()
    df=df[df.Label.isin(counts[counts>=30].index)].reset_index(drop=True)
    if 'BENIGN' not in set(df.Label) or df.Label.nunique()<2:raise ValueError('Need BENIGN and at least one attack class with >=30 unique examples')
    return df,{'rows_before_cleaning':before,'rows_after_cleaning':len(df),'excluded_small_classes':excluded}
def measure(y,pred,labels):
    a,p,r,f=accuracy_score(y,pred),*precision_recall_fscore_support(y,pred,average='macro',zero_division=0)[:3]
    y,pred=np.asarray(y),np.asarray(pred)
    benign=y=='BENIGN';attack=~benign
    return {'accuracy':float(a),'macro_precision':float(p),'macro_recall':float(r),'macro_f1':float(f),
        'attack_recall':float(np.mean(pred[attack]!='BENIGN')),'benign_fpr':float(np.mean(pred[benign]!='BENIGN')),
        'confusion_matrix':confusion_matrix(y,pred,labels=labels).tolist(),
        'per_class':classification_report(y,pred,labels=labels,output_dict=True,zero_division=0)}
def run(args):
    ROOT.joinpath('models').mkdir(exist_ok=True);ROOT.joinpath('results').mkdir(exist_ok=True);ROOT.joinpath('data').mkdir(exist_ok=True)
    mode='synthetic-demo' if args.demo else 'CIC-IDS2017 CSV subset' if args.source_note.startswith('CIC-IDS2017') else 'User-supplied labeled CSV subset'
    if args.demo: df,manifest=synthetic(),[{'generator':'train.synthetic','seed':4806,'rows':6000}]
    else: df,manifest=read_real([Path(x) for x in args.csv],args.cap)
    df,cleaning=clean(df); labels=sorted(df.Label.unique())
    df.to_csv(ROOT/'data/training_subset.csv',index=False)
    ids=np.arange(len(df)); trainval,test=train_test_split(ids,test_size=.2,stratify=df.Label,random_state=4806)
    train,val=train_test_split(trainval,test_size=.25,stratify=df.Label.iloc[trainval],random_state=4806)
    X,y=df[FEATURES],df.Label
    config=[('RF unweighted','RF',None),('RF balanced','RF','balanced'),('DT unweighted','DT',None),('DT balanced','DT','balanced')]
    records=[]; models={};best_by_val=(-1,None,None);split={'train':len(train),'validation':len(val),'test':len(test)}
    for seed in range(4806,4806+args.runs):
        for name,kind,weight in config:
            model=RandomForestClassifier(n_estimators=60,max_depth=16,min_samples_leaf=2,n_jobs=2,random_state=seed,class_weight=weight) if kind=='RF' else DecisionTreeClassifier(max_depth=16,min_samples_leaf=2,random_state=seed,class_weight=weight)
            t=time.perf_counter();model.fit(X.iloc[train],y.iloc[train]);fit=time.perf_counter()-t
            vp=model.predict(X.iloc[val]); v=measure(y.iloc[val],vp,labels)
            t=time.perf_counter();tp=model.predict(X.iloc[test]);ms=(time.perf_counter()-t)*1000/len(test)
            metrics=measure(y.iloc[test],tp,labels)
            records.append({'model':name,'seed':seed,'fit_seconds':fit,'batch_inference_ms_per_row':ms,'validation_macro_f1':v['macro_f1'],**metrics})
            if v['macro_f1']>best_by_val[0]:best_by_val=(v['macro_f1'],name,seed);best=model;best_record=records[-1]
            print(name,seed,'validation F1',round(v['macro_f1'],4),'test F1',round(metrics['macro_f1'],4),flush=True)
    splitdf=pd.DataFrame({'row_id':ids,'split':'unused'});splitdf.loc[train,'split']='train';splitdf.loc[val,'split']='validation';splitdf.loc[test,'split']='test'
    splitdf['feature_sha256']=[digest(json.dumps(list(z),separators=(',',':')).encode()) for z in X.to_numpy().tolist()]
    splitdf.to_csv(ROOT/'results/split_manifest.csv',index=False)
    preds=best.predict(X.iloc[test]);pd.DataFrame({'row_id':test,'actual':y.iloc[test].values,'predicted':preds}).to_csv(ROOT/'results/predictions.csv',index=False)
    pd.DataFrame([{k:v for k,v in z.items() if k not in ('per_class','confusion_matrix')} for z in records]).to_csv(ROOT/'results/trials.csv',index=False)
    aggregates={}
    for name,_,_ in config:
        trials=[r for r in records if r['model']==name];aggregates[name]={}
        for k in ('accuracy','macro_precision','macro_recall','macro_f1','attack_recall','benign_fpr','fit_seconds','batch_inference_ms_per_row'):
            vs=[r[k] for r in trials];aggregates[name][k]={'mean':float(np.mean(vs)),'sd':float(np.std(vs,ddof=1)) if len(vs)>1 else None}
    med=X.iloc[train].median();iqr=X.iloc[train].quantile(.75)-X.iloc[train].quantile(.25)
    model_path=ROOT/'models/model.joblib'
    joblib.dump({'model':best,'features':FEATURES,'median':med.tolist(),'iqr':iqr.tolist(),'mode':mode,'model_name':best_by_val[1],'version':f'{best_by_val[1]} / seed {best_by_val[2]}'},model_path,compress=3)
    replay=df.iloc[test].sample(min(300,len(test)),random_state=4806).reset_index(drop=True)
    # Replay file stripped of labels; predictions and evaluation labels stay separate.
    replay[FEATURES].to_csv(ROOT/'data/replay.csv',index=False)
    report={'data_mode':mode,'source_note':args.source_note,'manifest':manifest,'cleaning':cleaning,'split':split,'class_counts':df.Label.value_counts().to_dict(),'labels':labels,
            'features':FEATURES,'selection':'Highest validation macro F1; same fixed disjoint split for all predefined configurations/seeds; test never used for selection. Sampling is class-capped, not representative prevalence.',
            'chosen_model':best_by_val[1],'chosen_seed':best_by_val[2],'chosen_metrics':best_record,'aggregates':aggregates,'trial_count':len(records),'model_sha256':filehash(model_path)}
    (ROOT/'results/metrics.json').write_text(json.dumps(report,indent=2,allow_nan=False))
    print('Selected',best_by_val,'test accuracy',best_record['accuracy'],'test macro F1',best_record['macro_f1'])
if __name__=='__main__':
    p=argparse.ArgumentParser();g=p.add_mutually_exclusive_group(required=True);g.add_argument('--demo',action='store_true');g.add_argument('--csv',nargs='+')
    p.add_argument('--cap',type=int,default=5000);p.add_argument('--runs',type=int,default=5,choices=range(1,11));p.add_argument('--source-note',default='Offline synthetic demo; no real-world conclusions.')
    a=p.parse_args()
    if a.csv and a.source_note.startswith('Offline synthetic'):a.source_note='User-provided dataset; verify source and permissions.'
    run(a)
