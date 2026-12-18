"""Loopback-only dashboard server. Not a production monitoring service."""
from threats import demo, failures, metrics as evaluate
import argparse,csv,io,json,threading,time,uuid,os
from pathlib import Path
from collections import Counter
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import urlparse
import numpy as np
import psutil
from core import ROOT, Audit, load_bundle, parse_row, predict, now
from live_monitor import LiveMonitor, interface_list
from packet_monitor import PacketMonitor

class Replay:
    def __init__(self,bundle,audit):
        self.bundle=bundle;self.audit=audit;self.lock=threading.RLock();self.stop_flag=threading.Event()
        self.worker=None; self.rows=[]; self.state={}; self.reset_state()
    def reset_state(self):
        self.state={'status':'Idle','run_id':None,'offered':0,'processed':0,'rejected':0,'benign':0,'threats':0,'audit_errors':0,'class_counts':{},'latencies':[],'inference_ms':[],'start':None,'elapsed':0,'peak_rss_mib':0,'error':None,'source':'Bundled holdout replay'}
    def start(self,rows,rate,source):
        with self.lock:
            if self.worker and self.worker.is_alive(): raise ValueError('A replay is already active')
            if not rows:raise ValueError('CSV contains no flow records')
            if not self.audit.verify()['ok']:raise ValueError('Audit integrity not verified; use a clean isolated demo log')
            self.reset_state();self.rows=rows;self.stop_flag.clear();self.state.update(status='Running',run_id=uuid.uuid4().hex[:10],start=time.monotonic(),source=source,offered=len(rows))
            self.worker=threading.Thread(target=self._run,args=(rate,),daemon=True);self.worker.start()
            return self.state['run_id']
    def _run(self,rate):
        proc=psutil.Process()
        try:
            for n,row in enumerate(self.rows):
                if self.stop_flag.is_set():break
                t0=time.perf_counter(); start=t0
                try:values=parse_row(row)
                except ValueError:
                    with self.lock:self.state['rejected']+=1
                else:
                    ti=time.perf_counter();label,score,detail=predict(self.bundle,values);infer=(time.perf_counter()-ti)*1000
                    alert_at=now(); latency=(time.perf_counter()-t0)*1000
                    alert=label!='BENIGN'
                    with self.lock:
                        s=self.state;s['processed']+=1;s['class_counts'][label]=s['class_counts'].get(label,0)+1;s['inference_ms'].append(infer)
                        if alert:s['threats']+=1;s['latencies'].append(latency)
                        else:s['benign']+=1
                    if alert:
                        ev={'event_id':uuid.uuid4().hex[:12],'run_id':self.state['run_id'],'flow_id':f'flow-{n+1:05}','timestamp':alert_at,'predicted_class':label,'score':round(score,6),'latency_ms':round(latency,4),'model_version':self.bundle['version'],'explanation':detail,'data_mode':self.bundle['mode']}
                        try:self.audit.append(ev)
                        except Exception as e:
                            with self.lock:self.state['audit_errors']+=1;self.state['error']=str(e)
                            self.stop_flag.set();break
                with self.lock:self.state['peak_rss_mib']=max(self.state['peak_rss_mib'],proc.memory_info().rss/1024**2)
                if rate:self.stop_flag.wait(max(0,1/rate-(time.perf_counter()-start)))
        except Exception as e:
            with self.lock:self.state['error']=str(e)
        finally:
            with self.lock:
                s=self.state;s['elapsed']=time.monotonic()-s['start'];s['status']='Failed' if s['error'] else ('Stopped' if self.stop_flag.is_set() else 'Completed')
    def snapshot(self):
        with self.lock:
            s=self.state.copy();s['class_counts']=dict(s['class_counts']);lat=s.pop('latencies');inf=s.pop('inference_ms')
            elapsed=time.monotonic()-s['start'] if s['status']=='Running' else s['elapsed']
            s.pop('start');s['elapsed']=round(elapsed,3);s['unfinished']=max(0,s['offered']-s['processed']-s['rejected'])
            s['throughput']=round(s['processed']/elapsed,2) if elapsed else None
            s['median_alert_ms']=round(float(np.median(lat)),4) if lat else None
            s['p95_alert_ms']=round(float(np.percentile(lat,95)),4) if lat else None
            s['mean_inference_ms']=round(float(np.mean(inf)),4) if inf else None
            s['peak_rss_mib']=round(s['peak_rss_mib'],2)
        return s

def parse_csv(text):
    reader=csv.DictReader(io.StringIO(text.lstrip('\ufeff')))
    if not reader.fieldnames:raise ValueError('CSV header is missing')
    from core import FEATURES
    if not set(FEATURES).issubset({x.strip() for x in reader.fieldnames}):raise ValueError('CSV lacks required training features. See README.')
    rows=[]
    for row in reader:
        if len(rows)>=10000:raise ValueError('Replay limited to 10,000 rows')
        rows.append(row)
    return rows

def create_server(port,storage=None):
    storage=Path(storage or ROOT/'runtime');storage.mkdir(parents=True,exist_ok=True)
    if not (ROOT/'models/model.joblib').exists():raise RuntimeError('Train first: python train.py --demo')
    bundle=load_bundle();audit=Audit(storage/'alerts.sqlite3',storage/'checkpoint/checkpoint.json');replay=Replay(bundle,audit)
    live=LiveMonitor();packets=PacketMonitor(bundle)
    metrics=json.loads((ROOT/'results/metrics.json').read_text())
    class Handler(BaseHTTPRequestHandler):
        def respond(self,code,body,ctype='application/json; charset=utf-8'):
            if isinstance(body,dict) or isinstance(body,list):body=json.dumps(body,allow_nan=False).encode()
            elif isinstance(body,str):body=body.encode()
            self.send_response(code);self.send_header('Content-Type',ctype);self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('X-Frame-Options','DENY');self.end_headers();self.wfile.write(body)
        def safe_host(self):
            host=self.headers.get('Host','').split(':')[0]
            return host in ('127.0.0.1','localhost')
        def do_GET(self):
            if not self.safe_host():return self.respond(403,{'error':'Local host only'})
            path=urlparse(self.path).path
            try:
                if path=='/':return self.respond(200,(ROOT/'web/index.html').read_bytes(),'text/html; charset=utf-8')
                if path=='/favicon.ico':return self.respond(204,b'')
                if path=='/api/review':
                    return self.respond(200,{'events':packets.snapshot()['indicators'],'rates':live.snapshot()['alerts']})
                if path=='/api/example':return self.respond(200,demo())
                if path=='/api/holdout':
                    with (ROOT/'results/predictions.csv').open() as f:
                        return self.respond(200,evaluate((r['actual'],r['predicted']) for r in csv.DictReader(f)))
                if path=='/api/status':return self.respond(200,{'run':replay.snapshot(),'mode':bundle['mode'],'model':bundle['model_name'],'audit':audit.verify(),'alerts':audit.recent(50)})
                if path=='/api/packets/interfaces':
                    try:return self.respond(200,packets.interfaces())
                    except ImportError:return self.respond(503,{'error':'Scapy unavailable. Reopen START_WINDOWS.bat with internet access.'})
                if path=='/api/packets/status':return self.respond(200,packets.snapshot())
                if path=='/api/live/interfaces':return self.respond(200,interface_list())
                if path=='/api/live/status':return self.respond(200,live.snapshot())
                if path=='/api/metrics':return self.respond(200,metrics)
                if path=='/api/audit':return self.respond(200,audit.verify())
                if path=='/api/export':return self.respond(200,{'events':audit.recent(10000),'verification':audit.verify()})
                return self.respond(404,{'error':'Not found'})
            except Exception as e:return self.respond(500,{'error':str(e)})
        def do_POST(self):
            if not self.safe_host():return self.respond(403,{'error':'Local host only'})
            origin=self.headers.get('Origin')
            if origin and origin not in (f'http://127.0.0.1:{self.server.server_port}',f'http://localhost:{self.server.server_port}'):return self.respond(403,{'error':'Invalid origin'})
            try:
                n=int(self.headers.get('Content-Length',0))
                if n<0 or n>8_000_000:return self.respond(413,{'error':'Payload too large'})
                if 'application/json' not in self.headers.get('Content-Type',''):return self.respond(415,{'error':'JSON required'})
                data=json.loads(self.rfile.read(n) or b'{}')
                if self.path=='/api/log-review':return self.respond(200,failures(data['csv']))
                if self.path=='/api/validate':
                    labels=data['labels']
                    recent={r['timestamp']:r['prediction'] for r in packets.snapshot()['recent'] if r['prediction']}
                    if not isinstance(labels,dict) or not labels or any(k not in recent for k in labels):raise ValueError('Select retained scored flows with verified labels')
                    return self.respond(200,evaluate((v,recent[k]) for k,v in labels.items()))
                if self.path=='/api/packets/start':
                    if data.get('authorized') is not True:raise ValueError('Confirm capture permission on your own device')
                    packets.start(data['interface'],data.get('experimental',False));return self.respond(200,{'ok':True})
                if self.path=='/api/packets/stop':packets.stop();return self.respond(200,{'ok':True})
                if self.path=='/api/live/start':
                    live.start(data['interface'],data['threshold_pps']);return self.respond(200,{'ok':True})
                if self.path=='/api/live/stop':live.stop();return self.respond(200,{'ok':True})
                if self.path=='/api/start':
                    rate=int(data.get('rate',10))
                    if rate not in (0,1,5,10,20,50):raise ValueError('Unsupported replay rate')
                    if data.get('csv'):
                        rows=parse_csv(data['csv']);source='User-supplied authorized CSV'
                    else:
                        rows=parse_csv((ROOT/'data/replay.csv').read_text());source='Bundled holdout replay'
                    return self.respond(200,{'run_id':replay.start(rows,rate,source)})
                if self.path=='/api/stop':replay.stop_flag.set();return self.respond(200,{'ok':True})
                return self.respond(404,{'error':'Not found'})
            except (ValueError,TypeError,KeyError,AttributeError) as e:return self.respond(400,{'error':str(e)})
            except Exception as e:return self.respond(500,{'error':str(e)})
        def log_message(self,fmt,*args): pass
    server=ThreadingHTTPServer(('127.0.0.1',port),Handler);server.replay=replay;server.audit=audit;server.live=live;server.packets=packets;return server

if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('--port',type=int,default=8502);a.add_argument('--storage');a.add_argument('--open-browser',action='store_true');args=a.parse_args()
    server=create_server(args.port,args.storage)
    url='http://127.0.0.1:'+str(server.server_port)
    print('Smart Network Security dashboard: '+url,flush=True)
    if args.open_browser:
        import webbrowser
        threading.Timer(1,lambda:webbrowser.open(url)).start()
    try:server.serve_forever()
    except KeyboardInterrupt:pass
    finally:server.replay.stop_flag.set();server.live.stop();server.packets.stop();server.server_close()
