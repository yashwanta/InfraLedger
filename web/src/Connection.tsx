import {text} from './api';
import {type Item} from './model';

// "Connected to": the network device (switch, router, access point or mesh
// satellite) a device is attached to, from the SNMP switch sweep, a router /
// Wi-Fi controller client list, or set by hand (uplinkSource "Manual").

export interface Connection {up:Item;port:string;wireless:boolean;source:string;signal:string;manual:boolean}

export function connectionOf(r:Item,records:Item[]):Connection|undefined{
 const id=text(r.uplinkAssetId);if(!id)return undefined;
 const up=records.find(x=>x.id===id);if(!up)return undefined;
 return {up,port:text(r.uplinkPort),wireless:r.uplinkKind==='wireless'||/^Wi-?Fi/i.test(text(r.uplinkPort)),source:text(r.uplinkSource),signal:text(r.uplinkSignal),manual:r.uplinkSource==='Manual'};
}

/** Compact "Connected to" cell: device name, then port or Wi-Fi band/SSID. */
export function ConnectedTo({record,records,empty='Not linked'}:{record:Item;records:Item[];empty?:string}){
 const c=connectionOf(record,records);
 if(!c)return <span className="conn conn-none">{empty}</span>;
 const how=[c.port,c.signal].filter(Boolean).join(' · ');
 return <span className="conn" title={[c.up.name,how,c.source?'Source: '+c.source:''].filter(Boolean).join('\n')}>
  <span className={'conn-dot '+(c.wireless?'wifi':'wired')} aria-label={c.wireless?'Wi-Fi':'Wired'}/>
  <span><strong>{c.up.name}</strong>{how&&<small>{how}</small>}</span>
 </span>;
}
