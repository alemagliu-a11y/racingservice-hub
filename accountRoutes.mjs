import {prepareAccountDeletion} from './archiveDeletion.mjs';
import {hasArchiveMember,associateArchiveMember} from './archiveMembership.mjs';
import {serviceToken,decodeMember,verifyActor} from './firebaseAdmin.mjs';
import {canManage,validateAccountChange,validPassword} from './accountPolicy.mjs';
const root='https://firestore.googleapis.com/v1/projects/racingservice-hub/databases/(default)/documents/hub_users';
const reply=(data,status=200)=>Response.json(data,{status,headers:{'Cache-Control':'no-store'}});
export async function accountRoutes(request,env,deps={serviceToken,verifyActor,fetcher:(...args)=>globalThis.fetch(...args)}) {
 const path=new URL(request.url).pathname;
 if(!['/api/admin/accounts','/api/admin/account-status','/api/admin/create','/api/admin/reset','/api/admin/edit','/api/admin/approve','/api/admin/delete'].includes(path)) return reply({error:'Operazione non disponibile'},404);
 if((request.method !== 'GET' || request.headers.has('Origin')) && request.headers.get('Origin')!==new URL(request.url).origin) return reply({error:'Origine non consentita'},403);
 try {
  const uid=await deps.verifyActor(request,env);
  const token=await deps.serviceToken(env);
  const headers={Authorization:'Bearer '+token,'Content-Type':'application/json'};
  const get=async id=>{const r=await deps.fetcher(root+'/'+encodeURIComponent(id),{headers});if(!r.ok)throw Error('Account non disponibile');return decodeMember(await r.json());};
  const actor=await get(uid);
  if(!canManage(actor))return reply({error:'Accesso negato'},403);
  if(path==='/api/admin/accounts' && request.method==='GET') {
   const members=[];let page='';
   do {const r=await deps.fetcher(root+'?pageSize=100'+(page?'&pageToken='+encodeURIComponent(page):''),{headers});if(!r.ok)throw Error('Elenco non disponibile');const d=await r.json();members.push(...(d.documents||[]).map(decodeMember));page=d.nextPageToken;}while(page);
   return reply({members:members.filter(m=>!m.deleted)});
  }
  const authRoot='https://identitytoolkit.googleapis.com/v1/projects/racingservice-hub/accounts';
  const post=async (url,body)=>{const r=await deps.fetcher(url,{method:'POST',headers,body:JSON.stringify(body)});if(!r.ok)throw Error('Operazione Firebase non riuscita');return r.json();};
  const patch=async (id,fields,query)=>{const r=await deps.fetcher(root+'/'+encodeURIComponent(id)+'?'+query,{method:'PATCH',headers,body:JSON.stringify({fields})});if(!r.ok)throw Error('Aggiornamento profilo non riuscito');};
  if(path==='/api/admin/create' && request.method==='POST') {
   const {name,email,password,confirmation,role='operator',roleTitle}=await request.json();
   if(role!=='operator'||typeof roleTitle!=='string'||!roleTitle.trim()||roleTitle.length>120)return reply({error:'Inserisci una qualifica valida; la creazione è riservata agli operatori'},400);
   if(typeof name!=='string'||!name.trim()||name.length>120||typeof email!=='string'||email.length>254||!/^\S+@\S+\.\S+$/.test(email)||!validPassword(password,confirmation))return reply({error:'Dati non validi'},400);
   const created=await post(authRoot,{email:email.trim(),password,disabled:true});
   if(!created.localId)throw Error('Identificativo mancante');
   const uid=created.localId;
   try {await patch(uid,{name:{stringValue:name.trim()},email:{stringValue:email.trim()},role:{stringValue:'operator'},roleTitle:{stringValue:roleTitle.trim()},operatorId:{stringValue:'USR-'+crypto.randomUUID()},active:{booleanValue:false},pendingApproval:{booleanValue:true},mustChangePassword:{booleanValue:true}},'currentDocument.exists=false');}
   catch {return reply({error:'Account creato ma disabilitato; profilo da riconciliare',uid},409);}
   return reply({ok:true,uid,active:false},201);
  }
  if(path==='/api/admin/reset' && request.method==='POST') {
   const {uid:targetId,password,confirmation}=await request.json();
   if(typeof targetId!=='string'||targetId===uid||!validPassword(password,confirmation))return reply({error:'Dati non validi'},400);
   const target=await get(targetId);validateAccountChange(actor,target,'reset');
   await patch(targetId,{mustChangePassword:{booleanValue:true}},'updateMask.fieldPaths=mustChangePassword&currentDocument.exists=true');
   await post(authRoot+':update',{localId:targetId,password,validSince:String(Math.floor(Date.now()/1000))});
   return reply({ok:true});
  }
  if(path==='/api/admin/approve' && request.method==='POST') {
   if(env.ENABLE_ACCOUNT_APPROVAL!=='true')return reply({error:'Approvazione non abilitata'},503);
   const {uid:targetId}=await request.json();
   if(typeof targetId!=='string'||!targetId||targetId===uid)return reply({error:'Richiesta non valida'},400);
   const target=await get(targetId);
   if(target.deleted||target.active!==false||target.role!=='operator')return reply({error:'Profilo non approvabile'},409);
   const archiveUrl='https://firestore.googleapis.com/v1/projects/racingservice-hub/databases/(default)/documents/artifacts/racingservice-hub/public/data/hub_state/main';
   const r=await deps.fetcher(archiveUrl,{headers});
   if(!r.ok)return reply({error:'Archivio non disponibile'},409);
   const doc=await r.json();
   const previous=doc.fields?.payload?.stringValue;
   if(!doc.updateTime||typeof previous!=='string')return reply({error:'Versione archivio non disponibile'},409);
   const payload=associateArchiveMember(previous,target);
   if(payload!==previous){
    const saved=await deps.fetcher(archiveUrl+'?updateMask.fieldPaths=payload&currentDocument.updateTime='+encodeURIComponent(doc.updateTime),{method:'PATCH',headers,body:JSON.stringify({fields:{payload:{stringValue:payload}}})});
    if(!saved.ok)return reply({error:'Archivio modificato o non disponibile: riprovare'},409);
   }
   await post(authRoot+':update',{localId:targetId,disableUser:false});
   await patch(targetId,{active:{booleanValue:true},pendingApproval:{booleanValue:false}},'updateMask.fieldPaths=active&updateMask.fieldPaths=pendingApproval&currentDocument.exists=true');
   return reply({ok:true});
  }
  if(path==='/api/admin/delete' && request.method==='POST') {
   const {uid:targetId}=await request.json();
   if(typeof targetId!=='string'||!targetId||targetId===uid)return reply({error:'Richiesta non valida'},400);
   const profileResponse=await deps.fetcher(root+'/'+encodeURIComponent(targetId),{headers});
   if(!profileResponse.ok)return reply({error:'Profilo non verificabile'},409);
   const profile=await profileResponse.json(),target=decodeMember(profile);
   if(target.active!==false||target.deleted||target.role!=='operator'||!target.operatorId||!target.name||!profile.updateTime)return reply({error:'Eliminazione consentita solo per operatori inattivi verificabili'},409);
   const archiveUrl='https://firestore.googleapis.com/v1/projects/racingservice-hub/databases/(default)/documents/artifacts/racingservice-hub/public/data/hub_state/main';
   const archive=await deps.fetcher(archiveUrl,{headers});
   if(!archive.ok)return reply({error:'Archivio non verificabile'},409);
   const doc=await archive.json();
   if(!doc.updateTime)return reply({error:'Versione archivio non verificabile'},409);
   let payload;
   try {payload=prepareAccountDeletion(doc.fields?.payload?.stringValue,target);}catch(e){return reply({error:e.message},409);}
   validateAccountChange(actor,{...target,hasReports:false},'delete');
   const prefix='projects/racingservice-hub/databases/(default)/documents/';
   const writes=[{update:{name:prefix+'artifacts/racingservice-hub/public/data/hub_state/main',fields:{payload:{stringValue:payload}}},updateMask:{fieldPaths:['payload']},currentDocument:{updateTime:doc.updateTime}},{update:{name:prefix+'hub_users/'+targetId,fields:{pendingApproval:{booleanValue:false},deleted:{booleanValue:true}}},updateMask:{fieldPaths:['pendingApproval','deleted']},currentDocument:{updateTime:profile.updateTime}}];
   const committed=await deps.fetcher('https://firestore.googleapis.com/v1/projects/racingservice-hub/databases/(default)/documents:commit',{method:'POST',headers,body:JSON.stringify({writes})});
   if(!committed.ok)return reply({error:'Archivio o profilo modificato: eliminazione annullata, riprovare'},409);
   try {await post(authRoot+':delete',{localId:targetId});}catch{return reply({error:'Profilo bloccato; eliminazione credenziali non confermata. Contattare amministratore.'},409);}
   return reply({ok:true,deleted:true});
  }
  if(path==='/api/admin/edit' && request.method==='POST') {
   const {uid:targetId,name,role}=await request.json();
   if(typeof targetId!=='string'||typeof name!=='string'||!name.trim()||name.length>120||!['admin','operator'].includes(role))return reply({error:'Dati non validi'},400);
   const target=await get(targetId);validateAccountChange(actor,target,role==='operator'?'demote':'rename');
   await patch(targetId,{name:{stringValue:name.trim()},role:{stringValue:role}},'updateMask.fieldPaths=name&updateMask.fieldPaths=role&currentDocument.exists=true');
   return reply({ok:true});
  }
  if(path==='/api/admin/account-status' && request.method==='POST') {
   const {uid:targetId,action}=await request.json();
   if(typeof targetId!=='string'||!['deactivate','reactivate'].includes(action))return reply({error:'Richiesta non valida'},400);
   const target=await get(targetId);validateAccountChange(actor,target,action);
   if(action==='reactivate' && (target.pendingApproval===true||target.deleted))return reply({error:'Registrazione in attesa: associazione archivio necessaria'},409);
   if(action==='reactivate') {
    const archive=await deps.fetcher('https://firestore.googleapis.com/v1/projects/racingservice-hub/databases/(default)/documents/artifacts/racingservice-hub/public/data/hub_state/main',{headers});
    if(!archive.ok||!hasArchiveMember((await archive.json()).fields?.payload?.stringValue,target))return reply({error:'Profilo archivio assente o ambiguo'},409);
    await post(authRoot+':update',{localId:targetId,disableUser:false});
   }
   const r=await deps.fetcher(root+'/'+encodeURIComponent(targetId)+'?updateMask.fieldPaths=active&currentDocument.exists=true',{method:'PATCH',headers,body:JSON.stringify({fields:{active:{booleanValue:action==='reactivate'}}})});
   if(!r.ok)throw Error('Aggiornamento non riuscito');
   if(action==='deactivate') await post(authRoot+':update',{localId:targetId,disableUser:true,validSince:String(Math.floor(Date.now()/1000))});
   return reply({ok:true});
  }
  return reply({error:'Metodo non consentito'},405);
 }catch{return reply({error:'Operazione non autorizzata o non riuscita'},403);}
}
