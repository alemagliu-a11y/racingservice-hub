import {serviceToken,decodeMember} from './firebaseAdmin.mjs';
const root='https://firestore.googleapis.com/v1/projects/racingservice-hub/databases/(default)/documents/hub_users';
const reply=(data,status=200)=>Response.json(data,{status,headers:{'Cache-Control':'no-store'}});
const eligible=m=>m.active===true && m.deleted!==true && m.pendingApproval!==true && ['admin','operator'].includes(m.role) && typeof m.name==='string' && !!m.name.trim() && typeof m.uid==='string' && !!m.uid;
export async function loginRoutes(request,env,deps={serviceToken,fetcher:(...args)=>globalThis.fetch(...args)}) {
 const url=new URL(request.url); const directory=url.pathname==='/api/operators';
 if(request.method!==(directory?'GET':'POST'))return reply({error:'Metodo non consentito'},405);
 if((!directory||request.headers.has('Origin'))&&request.headers.get('Origin')!==url.origin)return reply({error:'Origine non consentita'},403);
 try {
  const token=await deps.serviceToken(env); const headers={Authorization:'Bearer '+token};
  if(directory){const members=[];let page='';do{const r=await deps.fetcher(root+'?pageSize=100'+(page?'&pageToken='+encodeURIComponent(page):''),{headers});if(!r.ok)throw Error();const d=await r.json();members.push(...(d.documents||[]).map(decodeMember));page=d.nextPageToken;}while(page);return reply({operators:members.filter(eligible).map(m=>({id:m.uid,name:m.name})).sort((a,b)=>a.name.localeCompare(b.name,'it'))});}
  const {uid,password}=await request.json();
  if(typeof uid!=='string'||! /^[A-Za-z0-9_-]{1,128}$/.test(uid)||typeof password!=='string'||!password||password.length>4096)return reply({error:'Accesso non riuscito'},401);
  const r=await deps.fetcher(root+'/'+encodeURIComponent(uid),{headers});if(!r.ok)return reply({error:'Accesso non riuscito'},401);
  const member=decodeMember(await r.json());if(!eligible(member)||member.uid!==uid||!member.email)return reply({error:'Accesso non riuscito'},401);
  const result=await deps.fetcher('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key='+encodeURIComponent(env.FIREBASE_API_KEY),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:member.email,password,returnSecureToken:true})});
  if(!result.ok||(await result.json()).localId!==uid)return reply({error:'Accesso non riuscito'},401);
  return reply({email:member.email});
 }catch{return reply({error:'Servizio non disponibile'},503);}
}
