export function validPassword(value, confirmation) {
  return typeof value === 'string' && value === confirmation && value.length >= 8 && value.length <= 128 && /[a-z]/.test(value) && /[A-Z]/.test(value) && /[0-9]/.test(value) && /[^a-zA-Z0-9\s]/.test(value);
}
export function canManage(actor) {
  return actor?.active === true && actor.deleted !== true && actor.pendingApproval !== true && actor.role === 'admin' && actor.mustChangePassword === false;
}
export function validateAccountChange(actor, target, action) {
  if (!canManage(actor)) throw new Error('Accesso amministrativo negato');
  if (!target?.uid || !actor.uid) throw new Error('Identificativo mancante');
  if (target.uid === actor.uid && ['deactivate','delete','demote'].includes(action)) throw new Error('Non puoi rimuovere il tuo accesso amministrativo');
  if (!['deactivate','reactivate','reset','rename','delete','demote'].includes(action)) throw new Error('Operazione sconosciuta');
  if (action === 'delete' && target.hasReports !== false) throw new Error('Presenza di report non esclusa');
  return true;
}
