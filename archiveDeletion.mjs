// TEST: exclude only the unique matching directory record; scan all other data.
export function prepareAccountDeletion(raw, target) {
 const norm = s => s.normalize('NFKC').trim().replace(/\s+/g,' ').toLowerCase();
 if(typeof raw!=='string'||![target.uid,target.operatorId,target.name].every(x=>typeof x==='string'&&x.trim())) throw Error('Archivio o identità non verificabile');
 const data=JSON.parse(raw);
 if(!Array.isArray(data?.operators)||!Array.isArray(data?.trips)||data.operators.some(o=>!o||typeof o.id!=='string'||typeof o.name!=='string')||data.trips.some(t=>!t||typeof t.id!=='string'||typeof t.operatorName!=='string')) throw Error('Archivio non verificabile');
 const matches=data.operators.filter(o=>o.id===target.operatorId);
 if(matches.length>1)throw Error('Identità duplicata');
 const names=[target.name,...matches.map(o=>o.name)].map(norm);
 const ids=[target.uid,target.operatorId].map(norm);
 const contains=v=>typeof v==='string'?[...names,...ids].some(s=>s&&norm(v).includes(s)):Array.isArray(v)?v.some(contains):v&&typeof v==='object'?Object.entries(v).some(([k,x])=>contains(k)||contains(x)):false;
 const next={...data,operators:data.operators.filter(o=>o.id!==target.operatorId)};
 if(contains(next))throw Error('Operatore presente nello storico o identità ambigua: eliminazione bloccata');
 return matches.length?JSON.stringify(next):raw;
}
