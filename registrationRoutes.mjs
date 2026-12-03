import {serviceToken} from './firebaseAdmin.mjs';
import {validPassword} from './accountPolicy.mjs';
const reply=(data,status)=>Response.json(data,{status,headers:{'Cache-Control':'no-store'}});
export async function registrationRoutes(request,env,deps={serviceToken,fetcher:(...args)=>globalThis.fetch(...args)}) {
 if(request.method!=='POST'||request.headers.get('Origin')!==new URL(request.url).origin)return reply({error:'Richiesta non consentita'},403);
 if(env.ENABLE_REGISTRATION!=='true')return reply({error:'Registrazione non ancora abilitata'},503);
 try {
 const {name,email,roleTitle,password,confirmation}=await request.json();
 if(typeof name!=='string'||!name.trim()||name.length>120)return reply({error:'Inserisci nome e cognome validi'},400);
 if(typeof roleTitle!=='string'||!roleTitle.trim()||roleTitle.length>120)return reply({error:'Inserisci la qualifica professionale'},400);
 if(typeof email!=='string'||email.length>254||!/^\S+@\S+\.\S+$/.test(email))return reply({error:'Inserisci un indirizzo email valido'},400);
 if(password!==confirmation)return reply({error:'Le password non coincidono'},400);
 if(!validPassword(password,confirmation))return reply({error:'Password non conforme: minimo 8 caratteri, maiuscola, minuscola, numero e simbolo'},400);
 const token=await deps.serviceToken(env),headers={Authorization:'Bearer '+token,'Content-Type':'application/json'};
 const auth='https://identitytoolkit.googleapis.com/v1/projects/racingservice-hub/accounts';
 const r=await deps.fetcher(auth,{method:'POST',headers,body:JSON.stringify({email:email.trim(),password,disabled:true})});
 if(!r.ok)return reply({error:'Registrazione non riuscita'},400);
 const {localId:uid}=await r.json();if(!uid)throw Error();
 const fields={name:{stringValue:name.trim()},email:{stringValue:email.trim()},roleTitle:{stringValue:roleTitle.trim()},role:{stringValue:'operator'},operatorId:{stringValue:'USR-'+crypto.randomUUID()},active:{booleanValue:false},mustChangePassword:{booleanValue:false},pendingApproval:{booleanValue:true}};
 const saved=await deps.fetcher('https://firestore.googleapis.com/v1/projects/racingservice-hub/databases/(default)/documents/hub_users/'+encodeURIComponent(uid)+'?currentDocument.exists=false',{method:'PATCH',headers,body:JSON.stringify({fields})});
 if(!saved.ok)return reply({error:'Richiesta incompleta: contatta amministratore'},409);
 return reply({ok:true,pendingApproval:true},201);
 }catch{return reply({error:'Registrazione non disponibile'},503);}
}
