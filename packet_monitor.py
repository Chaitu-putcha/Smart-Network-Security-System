"""Opt-in local IPv4 TCP/UDP metadata capture. No payload or PCAP retention.
Experimental RF predictions on heuristic completed TCP flows, not validated live IDS.
"""
import ipaddress, math, statistics, threading, time
from collections import deque
from dataclasses import dataclass,field
from threats import Rules
from core import now,predict

@dataclass
class Stats:
    n:int=0
    mean:float=0.
    m2:float=0.
    total:float=0.
    def add(self,x):
        self.n+=1;self.total+=x
        d=x-self.mean;self.mean+=d/self.n
        self.m2+=d*(x-self.mean)
    @property
    def std(self):return math.sqrt(max(0,self.m2/(self.n-1))) if self.n>1 else 0.

@dataclass
class Flow:
    src:tuple
    dst:tuple
    proto:str
    first_us:float
    start_mon:float
    last_mon:float
    first_len:int
    syn_start:bool=False
    last_us:float|None=None
    times:dict=field(default_factory=dict)
    sizes:list=field(default_factory=lambda:[Stats(),Stats()])
    iats:list=field(default_factory=lambda:[Stats(),Stats()])
    all_iat:Stats=field(default_factory=Stats)
    fins:set=field(default_factory=set)
    def add(self,src,t_us,payload_len,flags,mon):
        direction=0 if src==self.src else 1
        if self.last_us is not None:
            self.all_iat.add(max(0.,t_us-self.last_us))
        if direction in self.times:self.iats[direction].add(max(0.,t_us-self.times[direction]))
        self.times[direction]=t_us;self.last_us=t_us;self.last_mon=mon
        self.sizes[direction].add(payload_len)
        if "F" in flags:self.fins.add(direction)
        return self.proto=="TCP" and ("R" in flags or len(self.fins)==2)
    @property
    def count(self):return sum(s.n for s in self.sizes)
    def features(self):
        f,b=self.sizes
        duration=max(0.,(self.last_us if self.last_us is not None else self.first_us)-self.first_us)
        # Dataset-era CICFlowMeter double-counted first payload in aggregate packet-size statistics.
        # Approximate that historical behavior; parity with the actual 2017 generator remains unverified.
        avg=(f.total+b.total+self.first_len)/max(1,self.count)
        return [duration,f.n,b.n,f.total,b.total,f.mean,b.mean,self.all_iat.mean,self.all_iat.std,self.iats[0].mean,self.iats[1].mean,avg]
    def result(self,reason,bundle,enabled):
        vals=self.features()
        r={"timestamp":now(),"src_ip":self.src[0],"src_port":self.src[1],"dst_ip":self.dst[0],"dst_port":self.dst[1],"protocol":self.proto,"packets":self.count,"payload_bytes":int(self.sizes[0].total+self.sizes[1].total),"duration_ms":round(vals[0]/1000,2),"end_reason":reason,"prediction":None,"score":None,"review":"Not scored"}
        # Do not score incomplete windows, UDP, midstream starts or one-way traffic.
        if enabled and self.proto=="TCP" and self.syn_start and reason=="TCP close" and all(s.n for s in self.sizes):
            label,prob,_=predict(bundle,vals)
            r.update(prediction=label,score=round(prob,6),review="Experimental ML review" if label!="BENIGN" else "Experimental benign prediction")
        return r

def available_interfaces():
    from scapy.all import conf
    result={}
    for iface in conf.ifaces.values():
        id=str(iface.network_name)
        ipv4=set()
        ips=getattr(iface,"ips",{}) or {}
        for ip in list(ips.get(4,[]))+[getattr(iface,"ip",None)]:
            try:
                a=ipaddress.IPv4Address(ip)
                if not a.is_unspecified:ipv4.add(str(a))
            except (ValueError,TypeError):pass
        if ipv4:result[id]=(iface,sorted(ipv4))
    return result

def packet_metadata(packet,addresses):
    from scapy.all import IP,TCP,UDP
    if IP not in packet:return None
    ip=packet[IP]
    if ip.src not in addresses and ip.dst not in addresses:return None
    # Ignore fragmentation; do not reconstruct payloads.
    if int(ip.frag)!=0 or bool(int(ip.flags)&1):return None
    if isinstance(ip.payload,TCP) and int(ip.proto)==6:
        l4=ip.payload;proto="TCP";header=int(l4.dataofs)*4;flags=str(l4.flags)
    elif isinstance(ip.payload,UDP) and int(ip.proto)==17:
        l4=ip.payload;proto="UDP";header=8;flags=""
    else:return None
    size=int(ip.len)-int(ip.ihl)*4-header
    if size<0:return None
    return ((str(ip.src),int(l4.sport)),(str(ip.dst),int(l4.dport)),proto,float(packet.time)*1_000_000,size,flags)

class PacketMonitor:
    def __init__(self,bundle):
        self.rules=Rules();self.addresses=set();self.bundle=bundle;self.lock=threading.RLock();self.stop_event=threading.Event()
        self.worker=None;self.active={};self.pending=deque();self.recent=deque(maxlen=200)
        self.state={"status":"Idle","interface":None,"experimental":False,"packets":0,"flows":0,"scored":0,"reviews":0,"dropped":0,"error":None}
    def interfaces(self):
        return [{"id":id,"name":str(i.name),"addresses":ips} for id,(i,ips) in available_interfaces().items()]
    def start(self,interface,experimental=False):
        choices=available_interfaces()
        if interface not in choices:raise ValueError("Select an available capture interface with local IPv4 address")
        if not isinstance(experimental,bool):raise ValueError("Invalid experimental option")
        iface,ips=choices[interface]
        with self.lock:
            if self.worker and self.worker.is_alive():raise ValueError("Stop previous packet capture first")
            self.rules=Rules();self.addresses=set(ips);self.active.clear();self.pending.clear();self.recent.clear();self.stop_event.clear()
            self.state={"status":"Starting","interface":str(iface.name),"experimental":experimental,"packets":0,"flows":0,"scored":0,"reviews":0,"dropped":0,"error":None}
            self.worker=threading.Thread(target=self.run,args=(iface,set(ips)),daemon=True);self.worker.start()
    def ingest(self,record,mon=None):
        if record is None:return
        src,dst,proto,t_us,size,flags=record
        if not math.isfinite(t_us) or size<0:return
        mon=time.monotonic() if mon is None else mon
        key=(proto,*sorted((src,dst)))
        with self.lock:
            self.state["packets"]+=1
            f=self.active.get(key)
            if f is not None and (mon-f.last_mon>=15 or mon-f.start_mon>=60):
                self.finish(key,"Idle timeout" if mon-f.last_mon>=15 else "Time window")
                f=None
            if f is None:
                if len(self.active)>=2000:
                    self.state["dropped"]+=1;return
                if proto=="TCP" and "S" in flags and "A" not in flags and dst[0] in self.addresses and src[0] not in self.addresses:
                    self.rules.syn(mon,src[0],dst[1])
                f=Flow(src,dst,proto,t_us,mon,mon,size,proto=="TCP" and "S" in flags and "A" not in flags)
                self.active[key]=f
            if f.add(src,t_us,size,flags,mon):self.finish(key,"TCP close")
    def finish(self,key,reason):
        flow=self.active.pop(key)
        if len(self.pending)>=2000:self.state["dropped"]+=flow.count;return
        self.pending.append((flow,reason))
    def drain(self):
        with self.lock:
            mon=time.monotonic()
            for k,f in list(self.active.items()):
                if mon-f.last_mon>=15 or mon-f.start_mon>=60:self.finish(k,"Idle timeout" if mon-f.last_mon>=15 else "Time window")
            batch=[self.pending.popleft() for _ in range(min(50,len(self.pending)))]
        for f,reason in batch:
            result=f.result(reason,self.bundle,self.state["experimental"])
            with self.lock:
                self.recent.appendleft(result);self.state["flows"]+=1
                if result["prediction"] is not None:
                    self.state["scored"]+=1
                    if result["prediction"]!="BENIGN":
                        self.state["reviews"]+=1
                        peer=f.dst if f.src[0] in self.addresses else f.src
                        self.rules.emit(time.monotonic(),"DDoS model flag","Low",peer[0],peer[1],"Experimental flow score %.1f%%. Peer identity is unverified." % (100*result["score"]))
    def run(self,iface,addresses):
        # This worker owns the socket, including startup and cleanup.
        # An OS permission prompt can take longer than seven seconds.
        from contextlib import closing
        phase = "opening the adapter"
        try:
            from scapy.all import conf
            with closing(conf.L2listen(iface=str(iface.name), promisc=False)) as sock:
                if self.stop_event.is_set():
                    return
                phase = "reading local traffic"
                with self.lock:
                    self.state["status"] = "Running"
                next_drain = time.monotonic() + 0.25
                while not self.stop_event.is_set():
                    if sock.select([sock], 0.1):
                        packet = sock.recv()
                        if packet is not None:
                            try:
                                self.ingest(packet_metadata(packet, addresses))
                            except (ValueError, TypeError, AttributeError, OverflowError):
                                with self.lock:
                                    self.state["dropped"] += 1
                            finally:
                                del packet
                    if time.monotonic() >= next_drain:
                        self.drain()
                        next_drain = time.monotonic() + 0.25
        except Exception as exc:
            detail = str(exc).strip()[:240] if phase == "opening the adapter" else "Check the selected interface."
            message = f"Capture failed while {phase} ({type(exc).__name__}) {detail}"
            with self.lock:
                self.state.update(status="Failed", error=message)
        finally:
            with self.lock:
                for k in list(self.active):self.finish(k,"Manual stop")
            try:
                while self.pending:self.drain()
            except Exception as exc:
                with self.lock:self.state.update(status="Failed",error=str(exc))
            with self.lock:
                if self.state["status"]!="Failed":self.state["status"]="Stopped"
    def stop(self):self.stop_event.set()
    def snapshot(self):
        with self.lock:return {**self.state,"active":len(self.active),"recent":list(self.recent),"indicators":list(self.rules.events)}
