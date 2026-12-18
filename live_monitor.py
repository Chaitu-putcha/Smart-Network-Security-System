"""Local interface telemetry and threshold alerts, not an ML packet classifier."""
import math, time, threading
from collections import deque
import psutil
from core import now

def rates(previous, current, seconds):
    if seconds <= 0:
        raise ValueError("Sampling duration must be positive")
    fields=("bytes_recv","bytes_sent","packets_recv","packets_sent")
    delta={k:getattr(current,k)-getattr(previous,k) for k in fields}
    if any(v<0 for v in delta.values()):
        raise ValueError("Interface counters reset; resampling")
    return {"download_mbps":delta["bytes_recv"]*8/seconds/1e6,
            "upload_mbps":delta["bytes_sent"]*8/seconds/1e6,
            "rx_pps":delta["packets_recv"]/seconds,
            "tx_pps":delta["packets_sent"]/seconds,
            "rx_bytes":delta["bytes_recv"], "tx_bytes":delta["bytes_sent"]}

def interface_list():
    stats=psutil.net_if_stats()
    return [{"name":name,"up":bool(stats[name].isup) if name in stats else None}
            for name in psutil.net_io_counters(pernic=True)]

class LiveMonitor:
    def __init__(self):
        self.lock=threading.RLock()
        self.stop_event=threading.Event()
        self.worker=None
        self.state={"status":"Idle","interface":None,"threshold_pps":None,"samples":0,"error":None}
        self.history=deque(maxlen=120)
        self.alerts=deque(maxlen=100)
    def start(self,interface,threshold):
        threshold=float(threshold)
        if not math.isfinite(threshold) or not 1<=threshold<=10_000_000:
            raise ValueError("Threshold must be 1–10,000,000 packets/s")
        if interface not in [x["name"] for x in interface_list()]:
            raise ValueError("Select an available network interface")
        with self.lock:
            if self.worker and self.worker.is_alive():
                raise ValueError("Monitoring already running; stop it first")
            self.history.clear();self.alerts.clear();self.stop_event.clear()
            self.state={"status":"Running","interface":interface,"threshold_pps":threshold,"samples":0,"error":None}
            self.worker=threading.Thread(target=self.run,args=(interface,threshold),daemon=True)
            self.worker.start()
    def stop(self):
        self.stop_event.set()
    def run(self,interface,threshold):
        streak={"rx_pps":0,"tx_pps":0}
        active={"rx_pps":False,"tx_pps":False}
        try:
            last=psutil.net_io_counters(pernic=True)[interface];t=time.monotonic()
            while not self.stop_event.wait(1):
                current=psutil.net_io_counters(pernic=True)[interface];nt=time.monotonic()
                try: sample=rates(last,current,nt-t)
                except ValueError:
                    last=current;t=nt;streak=dict.fromkeys(streak,0);active=dict.fromkeys(active,False)
                    continue
                last=current;t=nt
                sample["timestamp"]=now()
                with self.lock:
                    self.history.append(sample);self.state["samples"]+=1
                    for key,direction in (("rx_pps","Inbound"),("tx_pps","Outbound")):
                        if sample[key]>=threshold:
                            streak[key]+=1
                            if streak[key]>=3 and not active[key]:
                                self.alerts.appendleft({"timestamp":sample["timestamp"],"direction":direction,"rate_pps":round(sample[key],2),"threshold_pps":threshold,"message":"Sustained packet-rate threshold exceeded; investigate context. Not a confirmed attack."})
                                active[key]=True
                        else:
                            streak[key]=0;active[key]=False
        except (OSError,KeyError,ValueError,psutil.Error) as exc:
            with self.lock:
                self.state.update(status="Failed",error=str(exc))
        finally:
            with self.lock:
                if self.state["status"]!="Failed":self.state["status"]="Stopped"
    def snapshot(self):
        with self.lock:
            return {**self.state,"history":list(self.history),"alerts":list(self.alerts),
                    "latest":self.history[-1] if self.history else None}
