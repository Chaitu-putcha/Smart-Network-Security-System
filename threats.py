"""Bounded local indicators. All example records are in memory only."""
from collections import deque, Counter
from core import now
import ipaddress, csv, io, datetime

class Rules:
    def __init__(self):
        self.events=deque(maxlen=200)
        self.window=deque(maxlen=4096)
        self.cool={}
        self.pairs=Counter();self.ports=Counter();self.sources=Counter();self.totals=Counter()
    def emit(self,t,kind,level,peer,port,reason,proto='TCP',stamp=None):
        key=(kind,peer,port)
        if t-self.cool.get(key,-1e20)<30:return
        if len(self.cool)>=512:self.cool.pop(next(iter(self.cool)))
        self.cool[key]=t
        self.events.appendleft(dict(time=stamp or now(),kind=kind,level=level,peer=peer,port=port,reason=reason,proto=proto))
    def syn(self,t,peer,port):
        q=self.window
        while q and (q[0][0]<=t-10 or len(q)==q.maxlen):
            _,addr,p=q.popleft()
            self.pairs[addr,p]-=1
            if not self.pairs[addr,p]:
                del self.pairs[addr,p]
                self.ports[addr]-=1
                self.sources[p]-=1
                if not self.ports[addr]:del self.ports[addr]
                if not self.sources[p]:del self.sources[p]
            self.totals[p]-=1
            if not self.totals[p]:del self.totals[p]
        q.append((t,peer,port))
        if not self.pairs[peer,port]:
            self.ports[peer]+=1
            self.sources[port]+=1
        self.pairs[peer,port]+=1
        self.totals[port]+=1
        same=self.pairs[peer,port];total=self.totals[port]
        if self.ports[peer]>=12:self.emit(t,'Possible port scan','Medium',peer,'multiple','12+ distinct destination ports in 10 s')
        if same>=60:self.emit(t,'Possible DoS','High',peer,port,'60+ connection starts to one port in 10 s')
        if total>=120 and self.sources[port]>=10:self.emit(t,'Possible DDoS','Critical','Multiple',port,'120+ starts from 10+ addresses in 10 s')

def failures(text):
    """Read minimal, authorized offline login logs. Only failed outcomes count."""
    rows=csv.DictReader(io.StringIO(text.lstrip('\ufeff')))
    if rows.fieldnames!=['timestamp','source_ip','outcome']:raise ValueError('Expected timestamp,source_ip,outcome')
    data=[]
    for i,row in enumerate(rows,2):
        if i>10001:raise ValueError('Maximum 10,000 rows')
        try:
            dt=datetime.datetime.fromisoformat(row['timestamp'])
            ip=str(ipaddress.IPv4Address(row['source_ip']))
            if dt.tzinfo is None or row['outcome'] not in ('failure','success') or None in row:raise ValueError()
            if row['outcome']=='failure':data.append((dt.timestamp(),ip,dt.isoformat()))
        except (TypeError,ValueError,OverflowError):raise ValueError(f'Invalid login record on line {i}')
    counts={};r=Rules()
    for t,ip,stamp in sorted(data):
        q=counts.setdefault(ip,deque(maxlen=5));q.append(t)
        if len(q)==5 and t-q[0]<=60:r.emit(t,'Possible brute force','High',ip,'—','5 failed logins within 60 s','Auth log',stamp)
    return list(r.events)

def demo():
    r=Rules()
    for i in range(12):r.syn(i/10,'192.0.2.8',1000+i)
    for i in range(60):r.syn(20+i/10,'192.0.2.9',443)
    for i in range(120):r.syn(40+i/20,'198.51.100.'+str(i%12+1),443)
    base=datetime.datetime.now(datetime.timezone.utc)
    log='timestamp,source_ip,outcome\n'+''.join(f'{(base-datetime.timedelta(seconds=i)).isoformat()},203.0.113.4,failure\n' for i in range(5))
    return list(r.events)+failures(log)

def metrics(pairs):
    pairs=list(pairs)
    if not pairs or any(a not in ('BENIGN','DDoS') or p not in ('BENIGN','DDoS') for a,p in pairs):
        raise ValueError('Use independently labelled BENIGN or DDoS records')
    c=Counter(pairs)
    tp=c['DDoS','DDoS'];fp=c['BENIGN','DDoS'];fn=c['DDoS','BENIGN'];tn=c['BENIGN','BENIGN']
    def div(a,b):return a/b if b else None
    return dict(n=len(pairs),accuracy=div(tp+tn,len(pairs)),precision=div(tp,tp+fp),recall=div(tp,tp+fn),f1=div(2*tp,2*tp+fp+fn),fpr=div(fp,fp+tn),tp=tp,fp=fp,fn=fn,tn=tn)
