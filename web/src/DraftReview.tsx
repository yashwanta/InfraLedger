import {useState} from 'react';
import {api,text,when} from './api';
import {Badge,Panel} from './ui';
import type {Entity,Item} from './model';

// Drafts uploaded with a docs writer API token (ADR-0003) wait here until a
// person approves (publishes) or rejects (moves to Trash) them.
export function DraftReview({type,records,canApprove,onOpen,onReload,onError}:{type:Entity;records:Item[];canApprove:boolean;onOpen:(id:string)=>void;onReload:()=>Promise<void>|void;onError:(message:string)=>void}){
 const [busy,setBusy]=useState('');
 const drafts=records.filter(r=>r.type===type&&r.docReview==='Pending');
 if(!drafts.length)return null;
 async function act(r:Item,approve:boolean){
  setBusy(r.id);
  try{await api(approve?`/records/${r.id}/approve`:`/records/${r.id}`,approve?'POST':'DELETE',{});await onReload()}
  catch(e){onError((e as Error).message)}
  finally{setBusy('')}
 }
 return <Panel title={`Pending review (${drafts.length})`}>
  <div className="notice">These drafts were uploaded by an automated docs writer. AI drafts can contain mistakes: open and check each one before approving. <strong>Approve</strong> publishes it; <strong>Reject</strong> moves it to Trash.</div>
  <div className="table-scroll"><table><thead><tr><th>Name</th><th>Source</th><th>From</th><th>Updated</th><th>Review</th>{canApprove&&<th/>}</tr></thead><tbody>
   {drafts.map(r=><tr key={r.id}>
    <td><button className="text-button" onClick={()=>onOpen(r.id)}>{r.name}</button></td>
    <td><small>{text(r.docSource)||'—'}</small></td>
    <td>{text(r.draftedBy)||'—'}</td>
    <td>{when(r.updated)}</td>
    <td><Badge value="Pending review"/></td>
    {canApprove&&<td className="draft-actions"><button className="primary" disabled={busy===r.id} onClick={()=>act(r,true)}>Approve</button><button disabled={busy===r.id} onClick={()=>act(r,false)}>Reject</button></td>}
   </tr>)}
  </tbody></table></div>
 </Panel>
}
