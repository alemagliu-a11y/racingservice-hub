import {prepareArchiveWrite} from './archiveSafety.mjs';

// The caller must retain the exact payload received from the server at login.
// Firestore retries the callback if another client modifies the document.
export async function saveTripsTransaction(client, ref, basePayload, draft, options) {
  return client.runTransaction(client.db, async tx => {
    const snapshot = await tx.get(ref);
    if (!snapshot.exists()) throw new Error('Archivio non trovato: salvataggio annullato');
    const payload = prepareArchiveWrite(basePayload, snapshot.data().payload, draft, options);
    tx.update(ref, {payload});
    return payload;
  });
}
