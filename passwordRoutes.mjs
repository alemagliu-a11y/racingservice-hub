import {serviceToken,verifyActor,decodeMember} from './firebaseAdmin.mjs';
import {validPassword} from './accountPolicy.mjs';
const reply=(data,status=200)=>Response.json(data,{status,headers:{'Cache-Control':'no-store'}});
export async function passwordRoutes(request,env,deps={serviceToken,verifyActor,fetcher:(...args)=>globalThis.fetch(...args)}) {
 if(request.method!=='POST'||request.headers.get('Origin')!==new URL(request.url).origin)return reply({error:'Richiesta non consentita'},403);
 try {
  const {password,confirmation}=await request.json();
  if(!validPassword(password,confirmation))return reply({error:'Password non valida'},400);
  const uid=await deps.verifyActor(request,env);
  const token=await deps.serviceToken(env);
  const headers={Authorization:'Bearer '+token,'Content-Type':'application/json'};
  const url='https://firestore.googleapis.com/v1/projects/racingservice-hub/databases/(default)/documents/hub_users/'+encodeURIComponent(uid);
  const r=await deps.fetcher(url,{headers});if(!r.ok)throw Error();
  const doc=await r.json(),member=decodeMember(doc);
  if(member.uid!==uid||member.active!==true||member.mustChangePassword!==true||!doc.updateTime)return reply({error:'Cambio non autorizzato'},403);
  const idToken=request.headers.get('Authorization').slice(7);
  const changed=await deps.fetcher('https://identitytoolkit.googleapis.com/v1/accounts:update?key='+encodeURIComponent(env.FIREBASE_API_KEY),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({idToken,password,returnSecureToken:false})});
  if(!changed.ok||(await changed.json()).localId!==uid)throw Error();
  const saved=await deps.fetcher(url+'?updateMask.fieldPaths=mustChangePassword&currentDocument.updateTime='+encodeURIComponent(doc.updateTime),{method:'PATCH',headers,body:JSON.stringify({fields:{mustChangePassword:{booleanValue:false}}})});
  if(!saved.ok)return reply({error:'Password cambiata; stato non aggiornato. Accedi nuovamente.'},409);
  return reply({ok:true});
 }catch{return reply({error:'Cambio non riuscito'},403);}
}
