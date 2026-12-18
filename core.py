"""Offline network-flow IDS: explicit data provenance and local audit."""
from contextlib import closing
import csv, hashlib, json, math, sqlite3, time, uuid, threading, os
from pathlib import Path
from datetime import datetime, timezone
import numpy as np
import pandas as pd
import joblib
ROOT=Path(__file__).resolve().parent
FEATURES=['Flow Duration','Total Fwd Packets','Total Backward Packets','Total Length of Fwd Packets','Total Length of Bwd Packets','Fwd Packet Length Mean','Bwd Packet Length Mean','Flow IAT Mean','Flow IAT Std','Fwd IAT Mean','Bwd IAT Mean','Average Packet Size']
GENESIS='0'*64
def now(): return datetime.now(timezone.utc).isoformat()
def canonical(d): return json.dumps(d,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False)
def digest(b): return hashlib.sha256(b).hexdigest()
def filehash(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
    return h.hexdigest()
def parse_row(row):
    row={str(k).strip():v for k,v in row.items() if k is not None}
    vals=[]
    for name in FEATURES:
        try: v=float(row[name])
        except (KeyError,TypeError,ValueError): raise ValueError('Missing or invalid feature: '+name)
        if not math.isfinite(v) or v<0: raise ValueError('Non-finite or negative feature: '+name)
        vals.append(v)
    return vals
def label_norm(value):
    s=str(value).strip()
    if not s or s.lower() in ('nan','none','null'): return None
    return 'BENIGN' if s.casefold()=='benign' else s
def load_bundle(path=ROOT/'models/model.joblib'):
    bundle=joblib.load(path) # local generated artifact only
    if bundle['features']!=FEATURES:raise ValueError('Incompatible feature schema')
    return bundle
def predict(bundle,values):
    X=pd.DataFrame([values],columns=FEATURES)
    model=bundle['model']
    prob=model.predict_proba(X)[0]
    i=int(np.argmax(prob))
    pred=str(model.classes_[i])
    # RF / DT global feature importance times deviation from training median:
    # diagnostic heuristic, not SHAP/local attribution or causal evidence.
    imp=np.asarray(model.feature_importances_)
    med=np.array(bundle['median']); scale=np.maximum(np.array(bundle['iqr']),1.)
    deviation=np.abs((np.array(values)-med)/scale)
    rank=imp*np.minimum(deviation,50)
    inds=np.argsort(rank)[::-1][:3]
    features=[{'feature':FEATURES[j],'value':float(values[j]),'global_importance':round(float(imp[j]),5),'deviation_iqr':round(float(deviation[j]),3)} for j in inds]
    return pred,float(prob[i]),features

class Audit:
    def __init__(self,db,checkpoint):
        self.db=Path(db);self.checkpoint=Path(checkpoint);self.lock=threading.RLock()
        self.db.parent.mkdir(parents=True,exist_ok=True);self.checkpoint.parent.mkdir(parents=True,exist_ok=True)
        with closing(self.connect()) as c, c:
            c.execute('CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, payload TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL)')
    def connect(self): return sqlite3.connect(self.db, timeout=10)
    def _head(self,c):
        row=c.execute('SELECT seq,hash FROM events ORDER BY seq DESC LIMIT 1').fetchone()
        return row if row else (0,GENESIS)
    def append(self,event):
        with self.lock:
            check=self.verify()
            if not check['ok']: raise ValueError('Audit integrity failed: '+check['message'])
            with closing(self.connect()) as c, c:
                c.execute('BEGIN IMMEDIATE')
                seq,prev=self._head(c);seq+=1
                payload=canonical({'seq':seq,'event':event})
                head=digest(bytes.fromhex(prev)+payload.encode())
                c.execute('INSERT INTO events VALUES(?,?,?,?)',(seq,payload,prev,head))
            # checkpoint separate file, atomic replace. A failure leaves unverified suffix, explicitly reported.
            tmp=self.checkpoint.with_suffix('.tmp')
            tmp.write_text(canonical({'seq':seq,'head':head}),encoding='utf-8')
            for attempt in range(20):
                try:
                    os.replace(tmp,self.checkpoint)
                    break
                except PermissionError:
                    if attempt == 19:
                        raise
                    time.sleep(0.1)
            return seq,head
    def verify(self):
        with self.lock:
            try:
                with closing(self.connect()) as c, c: rows=c.execute('SELECT seq,payload,prev,hash FROM events ORDER BY seq').fetchall()
                head=GENESIS; at={0:GENESIS}
                for expected,(seq,payload,prev,h) in enumerate(rows,1):
                    decoded=json.loads(payload)
                    if seq!=expected or decoded.get('seq')!=seq or prev!=head or digest(bytes.fromhex(prev)+payload.encode())!=h:
                        return {'ok':False,'message':'Chain mismatch at sequence '+str(seq),'verified':expected-1,'total':len(rows)}
                    head=h;at[seq]=head
                if not self.checkpoint.exists():
                    return {'ok':not rows,'message':'Empty log' if not rows else 'Checkpoint missing; history not trusted','verified':0,'total':len(rows)}
                cp=json.loads(self.checkpoint.read_text(encoding='utf-8'))
                n=cp['seq']
                if n not in at or at[n]!=cp['head']:
                    return {'ok':False,'message':'Trusted checkpoint mismatch or missing records','verified':0,'total':len(rows)}
                suffix=len(rows)-n
                return {'ok':suffix==0,'message':'Checkpoint verified' if not suffix else 'Unverified suffix after checkpoint','verified':n,'total':len(rows)}
            except (ValueError,KeyError,TypeError,sqlite3.Error,OSError) as e:
                return {'ok':False,'message':'Verification error: '+str(e),'verified':0,'total':0}
    def recent(self,limit=100):
        with closing(self.connect()) as c, c: rows=c.execute('SELECT seq,payload,hash FROM events ORDER BY seq DESC LIMIT ?',(limit,)).fetchall()
        return [dict(json.loads(payload)['event'],sequence=seq,hash=h) for seq,payload,h in rows]
