import {reportRoutes} from './reportRoutes.mjs';
import {operationalRoutes} from './operationalRoutes.mjs';
import {registrationRoutes} from './registrationRoutes.mjs';
import {passwordRoutes} from './passwordRoutes.mjs';
import {accountRoutes} from './accountRoutes.mjs';
import {loginRoutes} from './loginRoutes.mjs';
export default {async fetch(request,env){
 const path=new URL(request.url).pathname;
 if(path.startsWith('/api/reports/'))return reportRoutes(request,env);
 if(path==='/api/archive/save')return operationalRoutes(request,env);
 if(path==='/api/register')return registrationRoutes(request,env);
 if(path==='/api/password/first'){
  if(env.ENABLE_ACCOUNT_WRITE!=='true')return Response.json({error:'Cambio password non abilitato in questo collaudo'},{status:503});
  return passwordRoutes(request,env);
 }
 if(path.startsWith('/api/admin/')){
  if(request.method!=='GET' && env.ENABLE_ACCOUNT_WRITE!=='true')return Response.json({error:'Modifiche amministrative non abilitate'},{status:503});
  return accountRoutes(request,env);
 }
 if(['/api/login','/api/operators'].includes(path))return loginRoutes(request,env);
 if(path.startsWith('/api/'))return new Response(null,{status:404});
 return env.ASSETS.fetch(request);
}};
