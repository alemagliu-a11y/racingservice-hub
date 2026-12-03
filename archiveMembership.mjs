// Fail closed: never activate a profile without a unique archive identity.
export function hasArchiveMember(payload, member) {
 if(typeof payload!=='string'||typeof member?.operatorId!=='string'||!member.operatorId)return false;
 try {const archive=JSON.parse(payload);return Array.isArray(archive.operators)&&archive.operators.filter(o=>o?.id===member.operatorId).length===1;}catch{return false;}
}

// Preserve all existing fields and never replace an existing identity.
export function associateArchiveMember(payload, member) {
 const archive=JSON.parse(payload);
 if(!Array.isArray(archive.operators)||!Array.isArray(archive.trips)||!member?.operatorId||!member?.name?.trim())throw Error('Archivio o profilo non valido');
 const matches=archive.operators.filter(o=>o?.id===member.operatorId);
 if(matches.length>1)throw Error('Identificativo duplicato');
 if(matches.length===1){if(matches[0].name!==member.name)throw Error('Identità in conflitto');return payload;}
 if(archive.operators.some(o=>o?.name?.trim().toLowerCase()===member.name.trim().toLowerCase()))throw Error('Nome già presente: riconciliazione manuale necessaria');
 archive.operators.push({id:member.operatorId,name:member.name,role:member.roleTitle||'Operatore Assistenza',extraDocuments:[]});
 const result=JSON.stringify(archive);
 if(new TextEncoder().encode(result).length>950000)throw Error('Archivio troppo grande');
 return result;
}
