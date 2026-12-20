function score(row){
 let total=0;
 for(const tree of forest){
  let n=tree[0];
  while(Array.isArray(n))n=tree[Math.fround(row[n[0]])<=n[1]?n[2]:n[3]];
  total+=n
 }
 return total/forest.length
}
const el=id=>document.getElementById(id), buttons=document.querySelectorAll('nav button');
buttons.forEach((b,i)=>b.onclick=()=>{
 buttons.forEach(x=>x.classList.toggle('active',x===b));
 document.querySelectorAll('section').forEach((s,j)=>s.hidden=i!==j);
 el('title').textContent=b.textContent
});
let timer=null,results=[],bad=0;
const heights=flows.map(f=>Math.log1p(f[0]/1000)),peak=Math.max(...heights);
el('chart').innerHTML=heights.map((h,i)=>'<rect x="'+3*i+'" y="'+(155-3-150*h/peak)+'" width="2.25" height="'+(3+150*h/peak)+'" fill="#385474"/>').join('');
function paint(){
 if(!el("flags").closest("section").hidden)renderFlags(); el("verification").textContent=results.length?"Ready to check "+results.length+" records":"Run a replay first.";el("exportLog").disabled=!results.length;
 const count=results.length;
 el('status').textContent=count===300?'Completed':timer?'Running':count?'Paused':'Ready';
 el('play').textContent=timer?'Pause':count===300?'Replay again':count?'Resume':'Start replay';
 el('save').disabled=!count;
 el('cards').innerHTML=['Processed','Benign','DDoS flags','Remaining'].map((s,i)=>'<div class="card"><div class="muted">'+s+'</div><div class="value '+['','green','red',''][i]+'">'+[count,count-bad,bad,300-count][i]+'</div></div>').join('');
 el('good').style.width=(count-bad)/3+'%';el('bad').style.width=bad/3+'%';
 el('rows').innerHTML=results.slice(-8).reverse().map(r=>'<tr>'+r.map(v=>'<td>'+v+'</td>').join('')+'</tr>').join('')||'<tr><td colspan="5" class="muted">Start replay to classify the 300 recorded flows.</td></tr>'
}
function stop(){clearInterval(timer);timer=null}
function reset(){stop();results=[];bad=0;for(const rect of el('chart').children)rect.setAttribute('fill','#385474');paint()}
function start(){
 if(results.length===300)reset();
 timer=setInterval(()=>{
 const i=results.length,f=flows[i],p=score(f),flag=p>.5;
 bad+=Number(flag);
 results.push([i+1,f[1]+f[2],(f[0]/1000).toFixed(3),flag?'DDoS':'BENIGN',(100*Math.max(p,1-p)).toFixed(2)+'%']);
 el('chart').children[i].setAttribute('fill',flag?'#ff808a':'#38d9b1');
 if(results.length===300)stop();paint()
 },1000/Number(el('speed').value))
}
el('play').onclick=()=>{timer?stop():start();paint()};
el('speed').onchange=()=>{if(timer){stop();start()}};
el('reset').onclick=reset;
el('simulate').onclick=()=>{el('events').innerHTML=patterns.map(([l,k,r])=>'<div class="panel"><div class="top"><h2>'+k+'</h2><b class="red">'+l+'</b></div><p>'+r+'</p></div>').join('')};
el('save').onclick=()=>{const a=document.createElement('a');a.href=URL.createObjectURL(new Blob(['flow,packets,duration_ms,prediction,score\n'+results.map(r=>r.join(',')).join('\n')],{type:'text/csv'}));a.download='replay.csv';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000)};
paint()

el('setup').onclick=()=>buttons[3].click();
function renderFlags(){
 const flagged=results.filter(r=>r[3]==='DDoS');
 el('total').textContent=flagged.length+' flagged out of '+results.length+' processed';
 el('flags').innerHTML=flagged.map(r=>'<tr>'+r.map(x=>'<td>'+x+'</td>').join('')+'</tr>').join('');
}
buttons[5].addEventListener('click',renderFlags);
el('verify').onclick=()=>{
 const ok=results.every(([num,n,d,label,pct],i)=>{
 const f=flows[i],p=score(f);
 return num===i+1&&n===f[1]+f[2]&&d===(f[0]/1000).toFixed(3)&&label===(p>.5?'DDoS':'BENIGN')&&pct===(100*Math.max(p,1-p)).toFixed(2)+'%'
 });
 el('verification').textContent=results.length?(ok?results.length+' records matched at '+new Date().toLocaleTimeString():'Mismatch found'):'Start a replay first.';
};
el('exportLog').onclick=()=>{
 const a=document.createElement('a');
 a.href=URL.createObjectURL(new Blob([JSON.stringify({source:'CIC-IDS2017 replay',columns:['flow','packets','duration_ms','prediction','score'],results})],{type:'application/json'}));
 a.download='sentinelflow-replay.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000)
};
