import {serviceToken,verifyActor,decodeMember} from './firebaseAdmin.mjs';
import {prepareOperationalWrite} from './archiveValidation.mjs';
const prefix='projects/racingservice-hub/databases/(default)/documents';
const root='https://firestore.googleapis.com/v1/'+prefix;
const archive='artifacts/racingservice-hub/public/data/hub_state/main';
const reply=(data,status=200)=>Response.json(data,{status,headers:{'Cache-Control':'no-store'}});
export async function operationalRoutes(request,env,deps={serviceToken,verifyActor,fetcher:(...a)=>globalThis.fetch(...a)}) {
 if(request.method!=='POST'||request.headers.get('Origin')!==new URL(request.url).origin)return reply({error:'Richiesta non consentita'},403);
 if(env.ENABLE_ACCOUNT_WRITE!=='true')return reply({error:'Scritture non abilitate'},503);
 try {
  const uid=await deps.verifyActor(request,env);
  const headers={Authorization:'Bearer '+await deps.serviceToken(env),'Content-Type':'application/json'};
  const get=async path=>{const r=await deps.fetcher(root+'/'+path,{headers});if(!r.ok)throw Error('Documento non disponibile');return r.json();};
  const member=await get('hub_users/'+encodeURIComponent(uid));const actor=decodeMember(member);
  if(actor.active!==true||actor.deleted||actor.pendingApproval||actor.mustChangePassword!==false||!['admin','operator'].includes(actor.role)||!actor.operatorId||!member.updateTime)return reply({error:'Accesso negato'},403);
  const raw=await request.text();if(new TextEncoder().encode(raw).length>4000000)return reply({error:'Richiesta troppo grande'},413);
  const {base,clean,draft}=JSON.parse(raw);
  const doc=await get(archive);const latest=doc.fields?.payload?.stringValue;
  if(!doc.updateTime||typeof latest!=='string')throw Error('Archivio non disponibile');
  if(!JSON.parse(latest).operators.some(o=>o.id===actor.operatorId))return reply({error:'Operatore non associato'},403);
  let payload;try{payload=prepareOperationalWrite(base,latest,clean,draft,actor);}catch(e){return reply({error:e.message},409);}
  if(payload===latest)return reply({payload});
  const writes=[{verify:prefix+'/hub_users/'+uid,currentDocument:{updateTime:member.updateTime}},{update:{name:prefix+'/'+archive,fields:{payload:{stringValue:payload}}},updateMask:{fieldPaths:['payload']},currentDocument:{updateTime:doc.updateTime}}];
  const r=await deps.fetcher(root+':commit',{method:'POST',headers,body:JSON.stringify({writes})});
  if(!r.ok)return reply({error:'Archivio o autorizzazioni modificati: salvataggio non confermato'},409);
  return reply({payload});
 }catch{return reply({error:'Salvataggio non disponibile o accesso negato'},403);}
}
