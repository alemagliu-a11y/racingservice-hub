// Server-only Google OAuth service account authentication.
const enc = new TextEncoder();
const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_');
const json64 = obj => b64(enc.encode(JSON.stringify(obj)));
export async function serviceToken(env, fetcher=(...args)=>globalThis.fetch(...args)) {
 const account = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT);
 if(account.project_id !== 'racingservice-hub') throw Error('Progetto non autorizzato');
 const now = Math.floor(Date.now()/1000);
 const claim = json64({alg:'RS256',typ:'JWT'})+'.'+json64({iss:account.client_email,scope:'https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/identitytoolkit',aud:'https://oauth2.googleapis.com/token',iat:now,exp:now+300});
 const pem = account.private_key.replace(/-----[^-]+-----|\s/g,'');
 const key = await crypto.subtle.importKey('pkcs8',Uint8Array.from(atob(pem),c=>c.charCodeAt(0)),{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
 const assertion = claim+'.'+b64(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',key,enc.encode(claim)));
 const r = await fetcher('https://oauth2.googleapis.com/token',{method:'POST',body:new URLSearchParams({grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer',assertion})});
 if(!r.ok) throw Error('Autorizzazione server non disponibile');
 const data=await r.json(); if(!data.access_token) throw Error('Token mancante'); return data.access_token;
}
export function decodeMember(doc) {
 const f=doc.fields||{}; const uid=doc.name?.split('/').pop();
 return {uid,deleted:f.deleted?.booleanValue,pendingApproval:f.pendingApproval?.booleanValue,roleTitle:f.roleTitle?.stringValue,name:f.name?.stringValue,role:f.role?.stringValue,active:f.active?.booleanValue,mustChangePassword:f.mustChangePassword?.booleanValue,operatorId:f.operatorId?.stringValue,email:f.email?.stringValue};
}
export async function verifyActor(request,env,fetcher=(...args)=>globalThis.fetch(...args)) {
 const token=request.headers.get('Authorization')?.match(/^Bearer (\S+)$/)?.[1];
 if(!token) throw Error('Accesso negato');
 const r=await fetcher('https://identitytoolkit.googleapis.com/v1/accounts:lookup?key='+encodeURIComponent(env.FIREBASE_API_KEY),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({idToken:token})});
 if(!r.ok) throw Error('Accesso negato');
 const user=(await r.json()).users?.[0]; if(!user?.localId || user.disabled) throw Error('Accesso negato');
 return user.localId;
}
