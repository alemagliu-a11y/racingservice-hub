// A conservative archive write policy. Never overwrite a newer cloud snapshot.
export function prepareArchiveWrite(basePayload, latestPayload, draft, {includeCommunications = false} = {}) {
  if (typeof basePayload !== 'string' || basePayload !== latestPayload) throw new Error('CONFLICT: archivio aggiornato da un altro operatore');
  const base = JSON.parse(basePayload);
  if (!Array.isArray(base.trips) || !Array.isArray(draft.trips) || !Array.isArray(base.operators) || !Array.isArray(draft.operators)) throw new Error('Archivio non valido');
  const unique = (items) => items.every(x => x && typeof x.id === 'string' && x.id) && new Set(items.map(x => x.id)).size === items.length;
  if (![base.trips,draft.trips,base.operators,draft.operators].every(unique)) throw new Error('Identificativi mancanti o duplicati');
  if (base.trips.some(t => !draft.trips.some(x => x.id === t.id))) throw new Error('Eliminazione report bloccata');
  // In this stage only trips may change. Preserve all other data byte-for-byte in meaning.
  const next = {...base, trips: draft.trips};
  if (includeCommunications) {
    for (const key of ['generalChat', 'reportComments']) {
      if (!Array.isArray(draft[key])) throw new Error('Comunicazioni non valide: ' + key);
      next[key] = draft[key];
    }
    if (!draft.rallyChats || typeof draft.rallyChats !== 'object' || Array.isArray(draft.rallyChats)) throw new Error('Chat rally non valide');
    next.rallyChats = draft.rallyChats;
  }
  const payload = JSON.stringify(next);
  if (new TextEncoder().encode(payload).length > 1000000) throw new Error("Archivio troppo grande");
  return payload;
}
