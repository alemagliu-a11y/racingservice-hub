import {serviceToken,verifyActor,decodeMember} from './firebaseAdmin.mjs';
const prefix='projects/racingservice-hub/databases/(default)/documents';
const root='https://firestore.googleapis.com/v1/'+prefix;
const archive='artifacts/racingservice-hub/public/data/hub_state/main';
const collection='deleted_reports';
const reply=(data,status=200)=>Response.json(data,{status,headers:{'Cache-Control':'no-store'}});
const norm=v=>typeof v==='string'?v.trim().replace(/\s+/g,' ').toLowerCase():'';
const size=v=>new TextEncoder().encode(v).length;
export function canDeleteReport(data,actor,trip){
 const profile=data.operators.find(o=>o.id===actor.operatorId);
 if(!profile||!trip)return false;
 if(actor.role==='admin')return true;
 const me=norm(profile.name);
 return actor.role==='operator'&&!!me&&data.operators.filter(o=>norm(o.name)===me).length===1&&trip.hasBeenClosed===false&&trip.isClosed===false&&!trip.closedAt&&[trip.operatorName,trip.secondOperatorName].some(n=>norm(n)===me);
}
export function removeReport(data,id){
 const trip=data.trips.find(t=>t.id===id);
 if(!trip||data.trips.filter(t=>t.id===id).length!==1)throw Error('Report non univoco');
 const chats={...(data.rallyChats||{})};
 const backup={trip,chat:chats[id]??null,comments:(data.reportComments||[]).filter(c=>c.tripId===id)};
 delete chats[id];
 return {backup,next:{...data,trips:data.trips.filter(t=>t.id!==id),rallyChats:chats,reportComments:(data.reportComments||[]).filter(c=>c.tripId!==id)}};
}
export function restoreReport(data,b){
 const id=b.trip.id;
 if(data.trips.some(t=>t.id===id)||Object.hasOwn(data.rallyChats||{},id)||(data.reportComments||[]).some(c=>c.tripId===id))throw Error('Identificativo o dati associati già presenti');
 return {...data,trips:[...data.trips,{...b.trip,hasBeenClosed:true}],rallyChats:{...(data.rallyChats||{}),...(b.chat===null?{}:{[id]:b.chat})},reportComments:[...(data.reportComments||[]),...b.comments]};
}
export async function reportRoutes(request,env,deps={serviceToken,verifyActor,fetcher:(...a)=>globalThis.fetch(...a)}){
 const action=new URL(request.url).pathname.split('/').pop();
 if(!['list','delete','restore'].includes(action)||request.method!=='POST'||request.headers.get('Origin')!==new URL(request.url).origin)return reply({error:'Richiesta non consentita'},403);
 if(env.ENABLE_ACCOUNT_WRITE!=='true')return reply({error:'Operazioni non abilitate'},503);
 try{
 const uid=await deps.verifyActor(request,env);
 const headers={Authorization:'Bearer '+await deps.serviceToken(env),'Content-Type':'application/json'};
 const get=async path=>{const r=await deps.fetcher(root+'/'+path,{headers});if(!r.ok)throw Error('Documento non disponibile');return r.json();};
 const member=await get('hub_users/'+encodeURIComponent(uid)),actor=decodeMember(member);
 if(!member.updateTime||actor.active!==true||actor.deleted||actor.pendingApproval||actor.mustChangePassword!==false||!['admin','operator'].includes(actor.role))return reply({error:'Accesso negato'},403);
 const raw=await request.text();if(size(raw)>1100000)return reply({error:'Richiesta troppo grande'},413);
 const body=JSON.parse(raw);
 const doc=await get(archive),latest=doc.fields?.payload?.stringValue,data=JSON.parse(latest);
 if(!doc.updateTime||!data.operators.some(o=>o.id===actor.operatorId))return reply({error:'Accesso negato'},403);
 if(action!=='delete'&&actor.role!=='admin')return reply({error:'Accesso negato'},403);
 if(action==='list'){
 const url=root+'/'+collection+'?pageSize=20&mask.fieldPaths=metadata'+(body.pageToken?'&pageToken='+encodeURIComponent(body.pageToken):'');
 const r=await deps.fetcher(url,{headers});if(!r.ok)throw Error('Elenco non disponibile');const list=await r.json();
 return reply({items:(list.documents||[]).map(d=>({id:d.name.split('/').pop(),...JSON.parse(d.fields.metadata.stringValue)})),nextPageToken:list.nextPageToken||''});
 }
 if(body.base!==latest)return reply({error:'Archivio cambiato: aggiornare e riprovare'},409);
 if(typeof body.id!=='string'||!/^[-\w]{1,150}$/.test(body.id))return reply({error:'ID non valido'},400);
 const writes=[{verify:prefix+'/hub_users/'+uid,currentDocument:{updateTime:member.updateTime}}];let next;
 if(action==='delete'){
 if(body.confirmation!=='ELIMINA'||!canDeleteReport(data,actor,data.trips.find(t=>t.id===body.id)))return reply({error:'Eliminazione non autorizzata'},403);
 const removed=removeReport(data,body.id);next=removed.next;
 const backup=JSON.stringify(removed.backup),metadata=JSON.stringify({tripId:body.id,title:removed.backup.trip.rally||removed.backup.trip.testLocation||body.id,deletedAt:new Date().toISOString(),deletedBy:actor.name||uid,deletedByUid:uid});
 if(size(backup)+size(metadata)>1000000)return reply({error:'Backup troppo grande: nessun report eliminato'},413);
 writes.push({update:{name:prefix+'/'+collection+'/'+crypto.randomUUID(),fields:{backup:{stringValue:backup},metadata:{stringValue:metadata}}},currentDocument:{exists:false}});
 }else{
 if(body.confirmation!=='RIPRISTINA')return reply({error:'Conferma mancante'},400);
 const b=await get(collection+'/'+body.id);next=restoreReport(data,JSON.parse(b.fields.backup.stringValue));
 writes.push({delete:b.name,currentDocument:{updateTime:b.updateTime}});
 }
 const payload=JSON.stringify(next);if(size(payload)>1000000)return reply({error:'Archivio troppo grande'},413);
 writes.push({update:{name:prefix+'/'+archive,fields:{payload:{stringValue:payload}}},updateMask:{fieldPaths:['payload']},currentDocument:{updateTime:doc.updateTime}});
 const r=await deps.fetcher(root+':commit',{method:'POST',headers,body:JSON.stringify({writes})});
 if(!r.ok)return reply({error:'Operazione non confermata: aggiornare e verificare'},409);
 return reply({payload});
 }catch(e){return reply({error:'Operazione non confermata: '+e.message},409);}
}
