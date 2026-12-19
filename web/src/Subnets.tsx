import {text,when} from './api';
import {type Item} from './model';
import {inCidr,prefixOf} from './NetworkTree';

// Live subnet overview for Networks & IPAM, computed from what discovery and
// the network tree already know: which devices sit in each subnet, the gateway
// device, the routers / switches / access points inside it, how full it is and
// how many devices have a known "Connected to" link.

const GEAR:Record<string,'router'|'switch'|'ap'>={Router:'router',Firewall:'router',Switch:'switch','Network device':'switch','Access point':'ap'};
const PLURAL:Record<string,string>={'Phone / tablet':'phones & tablets','TV / media device':'TVs & media','IoT device':'IoT devices','Network endpoint':'unidentified','Virtual machine':'VMs','Access point':'access points'};

export function SubnetOverview({records,onOpen,onTree}:{records:Item[];onOpen:(id:string)=>void;onTree:()=>void}){
 const networks=records.filter(r=>r.type==='networks'&&text(r.cidr).includes('/')).sort((a,b)=>prefixOf(text(b.cidr))-prefixOf(text(a.cidr)));
 if(!networks.length)return null;
 const assets=records.filter(r=>r.type==='assets'&&!r.internetNode&&text(r.ip));
 // Each device belongs to the most specific subnet that contains it.
 const members=new Map<string,Item[]>();
 for(const a of assets){const n=networks.find(n=>n.orgId===a.orgId&&inCidr(text(a.ip),text(n.cidr)));if(n)members.set(n.id,[...(members.get(n.id)||[]),a])}
 const cards=[...networks].sort((a,b)=>(members.get(b.id)?.length||0)-(members.get(a.id)?.length||0));
 return <div className="subnet-grid">{cards.map(n=>{
  const list=members.get(n.id)||[],bits=prefixOf(text(n.cidr)),usable=Math.max(1,2**(32-bits)-(bits>=31?0:2));
  const used=list.length,pct=Math.min(100,Math.round(used/usable*1000)/10),pending=list.filter(a=>a.approvalStatus==='Pending').length;
  const gateway=list.find(a=>text(a.ip)===text(n.gateway))||assets.find(a=>text(a.ip)===text(n.gateway));
  const gear=list.filter(a=>GEAR[text(a.category)]).sort((a,b)=>text(a.category).localeCompare(text(b.category))||a.name.localeCompare(b.name));
  const linked=list.filter(a=>a.uplinkAssetId).length,wifi=list.filter(a=>a.uplinkKind==='wireless').length;
  const types=new Map<string,number>();for(const a of list)if(!GEAR[text(a.category)]){const c=text(a.category)||'Unknown';types.set(c,(types.get(c)||0)+1)}
  const breakdown=[...types].sort((a,b)=>b[1]-a[1]).slice(0,5).map(([c,k])=>`${k} ${PLURAL[c]||c.toLowerCase()+(k>1&&!c.endsWith('s')?'s':'')}`);
  const hostOnly=used<=1&&!gateway;
  return <section className={'subnet-card'+(hostOnly?' quiet':'')} key={n.id}>
   <header><button className="text-button subnet-title" onClick={()=>onOpen(n.id)}>{text(n.cidr)}</button>{n.name!==n.cidr&&<span className="muted">{n.name}</span>}{n.vlan?<span className="pill">VLAN {text(n.vlan)}</span>:null}{n.autoDiscovered?<span className="pill">Auto-discovered</span>:null}</header>
   {hostOnly?<p className="subnet-note">{used?<>Only one device seen (<button className="text-button" onClick={()=>onOpen(list[0].id)}>{list[0].name}</button>) and no gateway. </>:'No devices seen. '}This is usually a virtual network on the collector PC (Hyper-V, WSL or Docker) and can be ignored or deleted.</p>:<>
   <div className="subnet-stats">
    <div><small>Gateway</small>{gateway?<button className="text-button" onClick={()=>onOpen(gateway.id)}>{gateway.name}</button>:<strong>{text(n.gateway)||'Not recorded'}</strong>}{gateway&&gateway.name!==text(gateway.ip)&&<small>{text(gateway.ip)}</small>}</div>
    <div><small>Devices</small><strong>{used}</strong>{pending>0&&<small>{pending} awaiting approval</small>}</div>
    <div><small>Connected to a network device</small><strong>{linked} of {used}</strong>{wifi>0&&<small>{wifi} on Wi-Fi</small>}</div>
   </div>
   <div className="subnet-usage" title={`${used} of ${usable} usable addresses`}><span style={{width:Math.max(pct,used?1:0)+'%'}}/></div>
   <small className="muted">{used} of {usable.toLocaleString()} addresses in use ({pct}%){n.lastSeen?` · last seen ${when(text(n.lastSeen))}`:''}</small>
   {gear.length>0&&<div className="subnet-gear">{gear.map(g=><button key={g.id} className={'gear-chip gear-'+GEAR[text(g.category)]} onClick={()=>onOpen(g.id)} title={[text(g.category),text(g.ip),text(g.manufacturer)].filter(Boolean).join(' · ')}>{g.name}<small>{records.filter(x=>x.uplinkAssetId===g.id).length||''}</small></button>)}</div>}
   {breakdown.length>0&&<p className="subnet-types">{breakdown.join(' · ')}</p>}
   <button className="subnet-tree" onClick={onTree}>Show in network tree</button>
   </>}
  </section>;
 })}</div>;
}
