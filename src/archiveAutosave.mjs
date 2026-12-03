export async function saveOperational(client,ref,base,clean,draft){
 const user=client.auth.currentUser;if(!user)throw Error('Accesso richiesto');
 const token=await user.getIdToken();
 const response=await fetch('/api/archive/save',{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify({base,clean,draft})});
 const result=await response.json();if(!response.ok||typeof result.payload!=='string')throw Error(result.error||'Salvataggio non confermato');return result.payload;
}
