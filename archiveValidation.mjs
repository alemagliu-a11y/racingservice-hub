// Production. Compare exact server payload before applying changed operational fields.
const fields = ['rallies','testLocations','championships','teams','crews','cars','defectTypes','outcomes','catalog','trips','generalChat','reportComments','rallyChats'];
const eq = (a,b) => JSON.stringify(a) === JSON.stringify(b);
// Validate changed reports only; leave untouched legacy records intact.
const object = v => v !== null && typeof v === 'object' && !Array.isArray(v);
function validateTrip(t) {
  const fail = field => { throw Error('Report non valido: '+field); };
  const strings = (v, keys) => { for (const k of keys) if (k in v && typeof v[k] !== 'string') fail(k); };
  const records = (v,k,fn) => { if (!Array.isArray(v[k]) || !v[k].every(object)) fail(k); v[k].forEach(fn); };
  const optionalRecords = (v,k,fn) => { if (k in v) records(v,k,fn); };
  const photo = p => strings(p,['id','name','dataUrl']);
  const material = m => strings(m,['id','code','name','description']);
  if (!object(t) || typeof t.operatorName !== 'string' || !t.operatorName.trim()) fail('operatorName');
  strings(t,['secondOperatorName','dateFrom','dateTo','rally','testLocation','championship','closedAt']);
  if (!['race','test'].includes(t.eventType)) fail('eventType');
  if (typeof t.isClosed !== 'boolean') fail('isClosed');
  records(t,'teamBlocks',b=>{
    strings(b,['id','team','crew','car']);
    records(b,'interventions',i=>{
      strings(i,['id','target','defectType','problem','action','outcome','notes']);
      optionalRecords(i,'materials',material); optionalRecords(i,'photos',photo);
    });
  });
  if (!object(t.testData)) fail('testData');
  records(t.testData,'runs',r=>{strings(r,['id','description']);optionalRecords(r,'photos',photo);});
  optionalRecords(t.testData,'changedParts',material);
}
export function prepareOperationalWrite(basePayload, latestPayload, clean, draft, actor) {
  if (typeof basePayload !== 'string' || basePayload !== latestPayload) throw Error('CONFLICT: archivio modificato da un altro operatore');
  const base = JSON.parse(basePayload);
  if (!eq(clean.operators,draft.operators)) throw Error('Modifiche profilo sospese: richiedono un salvataggio protetto separato');
  const name = v => typeof v === 'string' ? v.trim().replace(/\s+/g, ' ').toLowerCase() : '';
  const profile = base.operators.find(o => o.id === actor?.operatorId);
  const me = name(profile?.name);
  if (!me || base.operators.filter(o => name(o.name) === me).length !== 1) throw Error('Identità operatore non univoca');
  const assigned = t => [t.operatorName,t.secondOperatorName].some(n => name(n) === me);
  const next = {...base};
  for (const k of fields) {
    if (eq(clean[k],draft[k])) continue;
    if (k === 'rallyChats' ? (!draft[k] || typeof draft[k] !== 'object' || Array.isArray(draft[k])) : !Array.isArray(draft[k])) throw Error('Dati non validi: '+k);
    next[k] = draft[k];
  }
  const unique = a => Array.isArray(a) && a.every(x=>x && typeof x.id==='string' && x.id) && new Set(a.map(x=>x.id)).size===a.length;
  if (!unique(base.trips)||!unique(next.trips)||!unique(base.operators)) throw Error('Identificativi non validi');
  if (base.trips.some(t=>!next.trips.some(x=>x.id===t.id))) throw Error('Eliminazione report bloccata');
  next.trips = next.trips.map(t => {
    const previous = base.trips.find(x=>x.id===t.id);
    if (eq(previous,t)) return t;
    const hasBeenClosed = Boolean(t.isClosed || t.closedAt || t.hasBeenClosed === true || (previous && (previous.hasBeenClosed !== false || previous.isClosed || previous.closedAt)));
    return {...t, hasBeenClosed};
  });
  for (const t of next.trips) {
    const previous = base.trips.find(x=>x.id===t.id);
    if (eq(previous,t)) continue;
    if (previous ? !assigned(previous) : name(t.operatorName) !== me) throw Error('Report non autorizzato: operatore non assegnato');
    if (previous?.isClosed) {
      const reopened = {...previous,isClosed:false,closedAt:'',hasBeenClosed:true};
      if (!eq(reopened,t)) throw Error('Riaprire il report prima di modificarlo');
    }
    validateTrip(t);
  }
  const payload = JSON.stringify(next);
  if (new TextEncoder().encode(payload).length>1000000) throw Error('Archivio troppo grande');
  return payload;
}
