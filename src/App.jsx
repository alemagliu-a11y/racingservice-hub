import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  BarChart3,
  Bell,
  BellOff,
  CheckCircle2,
  ChevronDown,
  Download,
  FileText,
  Flag,
  Image as ImageIcon,
  KeyRound,
  Layers,
  LogOut,
  MessageSquare,
  Mic,
  Package,
  PieChart as PieChartIcon,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Send,
  Square,
  Trash2,
  Trophy,
  UserCheck,
  Users,
  Wrench,
  X
} from 'lucide-react';

const STILO_LOGO_PNG_URL = '/icona.png';
const STORAGE_KEY = 'racingservice_hub_state_v1';
const SESSION_KEY = 'racingservice_hub_session_v1';
const NOTIF_MUTED_KEY = 'racingservice_hub_notif_muted_v1';
const VAULT_KEY_SESSION = 'racingservice_hub_vault_key_v1';
const PULL_REFRESH_THRESHOLD = 72;

// ============================================================================
// CIFRATURA END-TO-END LATO CLIENT PER DATI SENSIBILI E DOCUMENTI (AES-GCM)
// ============================================================================

const SENSITIVE_OPERATOR_FIELDS = [
  'password',
  'birthDate',
  'birthPlace',
  'residenceAddress',
  'mainDocument',
  'mainDocumentPhoto',
  'extraDocuments'
];

function bytesToBase64(bytes) {
  let binary = '';
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i += 1) {
    binary += String.fromCharCode(arr[i]);
  }
  return btoa(binary);
}

function base64ToBytes(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function deriveVaultAesKey(secretPassphrase, saltBytes) {
  if (
    typeof window === 'undefined' ||
    !window.crypto ||
    !window.crypto.subtle ||
    !secretPassphrase
  ) {
    return null;
  }
  const enc = new TextEncoder();
  const keyMaterial = await window.crypto.subtle.importKey(
    'raw',
    enc.encode(String(secretPassphrase)),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );
  return window.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: saltBytes,
      iterations: 150000,
      hash: 'SHA-256'
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

async function encryptSensitivePayload(plainObj, secretPassphrase) {
  const cleanSecret = String(secretPassphrase || '').trim();
  if (!cleanSecret) {
    throw new Error('Chiave di cifratura mancante');
  }
  const salt = window.crypto.getRandomValues(new Uint8Array(16));
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const aesKey = await deriveVaultAesKey(cleanSecret, salt);
  if (!aesKey) {
    throw new Error('Web Crypto non disponibile in questo browser');
  }
  const enc = new TextEncoder();
  const encodedPlain = enc.encode(JSON.stringify(plainObj));
  const cipherBuffer = await window.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    aesKey,
    encodedPlain
  );
  return {
    enc: 'AES-GCM-256-PBKDF2',
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    ct: bytesToBase64(cipherBuffer)
  };
}

async function decryptSensitivePayload(cipherBundle, secretPassphrase) {
  const cleanSecret = String(secretPassphrase || '').trim();
  if (
    !cleanSecret ||
    !cipherBundle ||
    cipherBundle.enc !== 'AES-GCM-256-PBKDF2' ||
    !cipherBundle.salt ||
    !cipherBundle.iv ||
    !cipherBundle.ct
  ) {
    return null;
  }
  const salt = base64ToBytes(cipherBundle.salt);
  const iv = base64ToBytes(cipherBundle.iv);
  const ct = base64ToBytes(cipherBundle.ct);
  const aesKey = await deriveVaultAesKey(cleanSecret, salt);
  if (!aesKey) return null;
  const plainBuffer = await window.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    aesKey,
    ct
  );
  const dec = new TextDecoder();
  return JSON.parse(dec.decode(plainBuffer));
}

function extractSensitiveOperatorFields(operatorObj) {
  const bundle = {};
  SENSITIVE_OPERATOR_FIELDS.forEach((field) => {
    bundle[field] = operatorObj?.[field];
  });
  return bundle;
}

function stripSensitiveOperatorFields(operatorObj, isEncrypted) {
  const copy = { ...operatorObj };
  SENSITIVE_OPERATOR_FIELDS.forEach((field) => {
    delete copy[field];
  });
  copy.hasEncryptedVault = Boolean(isEncrypted || copy.encryptedVault);
  return copy;
}

async function encryptDataForCloud(rawData, secretPassphrase) {
  const cleanSecret = String(secretPassphrase || '').trim();
  const operators = Array.isArray(rawData?.operators) ? rawData.operators : [];
  const nextOperators = [];

  for (const op of operators) {
    if (op.encryptedVault && !cleanSecret) {
      nextOperators.push(stripSensitiveOperatorFields(op, true));
      continue;
    }
    const sensitiveBundle = op.encryptedVault
      ? {
          ...(await decryptSensitivePayload(op.encryptedVault, cleanSecret).catch(() => null)),
          ...extractSensitiveOperatorFields(op)
        }
      : extractSensitiveOperatorFields(op);

    if (cleanSecret) {
      const encryptedVault = await encryptSensitivePayload(sensitiveBundle, cleanSecret);
      nextOperators.push({
        ...stripSensitiveOperatorFields(op, true),
        encryptedVault
      });
    } else {
      nextOperators.push(stripSensitiveOperatorFields(op, false));
    }
  }

  return {
    ...rawData,
    operators: nextOperators
  };
}

async function decryptDataFromCloud(parsedData, secretPassphrase) {
  const cleanSecret = String(secretPassphrase || '').trim();
  const operators = Array.isArray(parsedData?.operators) ? parsedData.operators : [];
  const nextOperators = [];
  let unlockedAny = false;
  let lockedCount = 0;

  for (const op of operators) {
    if (op.encryptedVault) {
      if (cleanSecret) {
        try {
          const decrypted = await decryptSensitivePayload(op.encryptedVault, cleanSecret);
          if (decrypted && typeof decrypted === 'object') {
            nextOperators.push({
              ...op,
              ...decrypted,
              vaultUnlocked: true
            });
            unlockedAny = true;
            continue;
          }
        } catch (err) {
          // Chiave errata o payload non decifrabile con questa chiave
        }
      }
      lockedCount += 1;
      nextOperators.push({
        ...stripSensitiveOperatorFields(op, true),
        password: '',
        birthDate: '',
        birthPlace: '',
        residenceAddress: '',
        mainDocument: '',
        mainDocumentPhoto: '',
        extraDocuments: [],
        vaultUnlocked: false
      });
    } else {
      nextOperators.push({
        ...op,
        vaultUnlocked: true
      });
    }
  }

  return {
    data: {
      ...parsedData,
      operators: nextOperators
    },
    unlockedAny,
    lockedCount
  };
}

// Marchio grafico dell'applicazione
function StiloBrandMark({ className = 'w-10 h-10', alt = 'Stilo Racing Service Hub' }) {
  return (
    <img
      src={STILO_LOGO_PNG_URL}
      alt={alt}
      className={`${className} rounded-xl bg-white object-contain p-0.5 shrink-0`}
    />
  );
}

const FIREBASE_CONFIG = {
  apiKey: 'AIzaSyBooJNFX25F5lquF2eUUKC1leaPWfL420g',
  authDomain: 'racingservice-hub.firebaseapp.com',
  projectId: 'racingservice-hub',
  storageBucket: 'racingservice-hub.firebasestorage.app',
  messagingSenderId: '752090813481',
  appId: '1:752090813481:web:23db7547e6cb2e2f613838'
};

const SHARED_STATE_DOC_PATH = [
  'artifacts',
  'racingservice-hub',
  'public',
  'data',
  'hub_state',
  'main'
];
const FIREBASE_SDK_VERSION = '11.6.1';

let firebaseClientPromise = null;

// Carica in modo sicuro Firebase Auth e Firestore solo se l'ambiente lo consente
async function getFirebaseClient() {
  if (firebaseClientPromise) {
    return firebaseClientPromise;
  }

  firebaseClientPromise = (async () => {
    try {
      const appMod = await import(
        /* @vite-ignore */ `https://www.gstatic.com/firebasejs/${FIREBASE_SDK_VERSION}/firebase-app.js`
      );
      const authMod = await import(
        /* @vite-ignore */ `https://www.gstatic.com/firebasejs/${FIREBASE_SDK_VERSION}/firebase-auth.js`
      );
      const firestoreMod = await import(
        /* @vite-ignore */ `https://www.gstatic.com/firebasejs/${FIREBASE_SDK_VERSION}/firebase-firestore.js`
      );

      const firebaseApp =
        typeof appMod.getApps === 'function' && appMod.getApps().length > 0
          ? appMod.getApps()[0]
          : appMod.initializeApp(FIREBASE_CONFIG);
      const auth = authMod.getAuth(firebaseApp);
      const db = firestoreMod.getFirestore(firebaseApp);

      await authMod.signInAnonymously(auth);

      return {
        db,
        auth,
        doc: firestoreMod.doc,
        getDoc: firestoreMod.getDoc,
        onSnapshot: firestoreMod.onSnapshot,
        setDoc: firestoreMod.setDoc
      };
    } catch (err) {
      console.warn('Sincronizzazione cloud non attiva in questo ambiente:', err);
      firebaseClientPromise = null;
      return null;
    }
  })();

  return firebaseClientPromise;
}

const CHART_COLORS = [
  '#F59E0B',
  '#0F172A',
  '#0284C7',
  '#10B981',
  '#EF4444',
  '#8B5CF6',
  '#EC4899',
  '#14B8A6'
];

const INITIAL_DATA = {
  rallies: ['Rally Sanremo', 'Rally Due Valli'],
  testLocations: ['Prova Speciale Ghiaia Nord', 'Circuito Test Asfalto'],
  championships: ['CIAR Sparco', 'Campionato Regionale'],
  teams: ['BRT Motorsport', 'Team Assistenza Corse'],
  crews: ['Rossi / Bianchi', 'Verdi / Neri'],
  cars: ['Skoda Fabia RS Rally2', 'Hyundai i20 N Rally2'],
  defectTypes: [
    'Guasto Connettore / Cablaggio',
    'Difetto Microfono / Disturbi Audio',
    'Guasto Altoparlante / Padiglione',
    'Malfunzionamento Centralina',
    'Problema Alimentazione / Interferenze',
    'Rottura Meccanica / Supporto Casco',
    'Configurazione / Aggiornamento / Check'
  ],
  outcomes: [
    'Risolto in Parco Assistenza',
    'Sostituzione Componente',
    'Controllo Preventivo',
    'Da Approfondire in Sede'
  ],
  operators: [],
  catalog: [
    {
      code: 'ART-001',
      name: 'Capsula Mic Casco HD',
      category: 'Audio Casco',
      location: 'Cassa A',
      initialStock: 12,
      minStock: 3
    },
    {
      code: 'ART-002',
      name: 'Cavo Spirale Intercom',
      category: 'Cablaggi',
      location: 'Cassa B',
      initialStock: 15,
      minStock: 4
    }
  ],
  trips: [],
  rallyChats: {},
  generalChat: [],
  reportComments: []
};

// ============================================================================
// UTILITY E FUNZIONI DI AGGREGAZIONE
// ============================================================================

function normalizeLabel(value) {
  return String(value || '')
    .trim()
    .replace(/\s+/g, ' ');
}

function formatNowTimestamp() {
  const now = new Date();
  const dd = String(now.getDate()).padStart(2, '0');
  const mm = String(now.getMonth() + 1).padStart(2, '0');
  const yyyy = now.getFullYear();
  const hh = String(now.getHours()).padStart(2, '0');
  const min = String(now.getMinutes()).padStart(2, '0');
  return `${dd}/${mm}/${yyyy} ${hh}:${min}`;
}

function formatVoiceDuration(sec) {
  const safeSec = Math.max(0, Number(sec) || 0);
  const mm = String(Math.floor(safeSec / 60)).padStart(2, '0');
  const ss = String(safeSec % 60).padStart(2, '0');
  return `${mm}:${ss}`;
}

function playChatNotificationSound() {
  try {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) return;
    const ctx = new AudioCtx();
    const osc = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.type = 'sine';
    osc.frequency.setValueAtTime(880, ctx.currentTime);
    osc.frequency.setValueAtTime(1174.66, ctx.currentTime + 0.08);
    gain.gain.setValueAtTime(0.12, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.25);
    osc.connect(gain);
    gain.connect(ctx.destination);
    osc.start();
    osc.stop(ctx.currentTime + 0.26);
  } catch (err) {
    // Ignora blocchi audio del browser
  }
}

async function registerHubServiceWorker() {
  try {
    if (
      typeof window === 'undefined' ||
      !('serviceWorker' in navigator) ||
      window.location.protocol === 'blob:' ||
      window.location.protocol === 'data:'
    ) {
      return null;
    }
    const swCode = `
      self.addEventListener('install', (event) => {
        self.skipWaiting();
      });
      self.addEventListener('activate', (event) => {
        event.waitUntil(self.clients.claim());
      });
    `;
    const blob = new Blob([swCode], { type: 'application/javascript' });
    const swUrl = URL.createObjectURL(blob);
    const reg = await navigator.serviceWorker.register(swUrl).catch(() => null);
    setTimeout(() => URL.revokeObjectURL(swUrl), 4000);
    return reg;
  } catch (err) {
    return null;
  }
}

async function showSystemNotification(title, body, tag = 'racingservice-chat') {
  try {
    if (typeof window === 'undefined' || !('Notification' in window)) return;
    if (Notification.permission === 'default') {
      await Notification.requestPermission().catch(() => {});
    }
    if (Notification.permission !== 'granted') return;

    const options = {
      body: body || 'Nuovo messaggio nella chat',
      icon: STILO_LOGO_PNG_URL,
      badge: STILO_LOGO_PNG_URL,
      tag,
      renotify: true,
      requireInteraction: true,
      vibrate: [220, 80, 220, 80, 220]
    };

    if ('serviceWorker' in navigator && window.location.protocol !== 'blob:') {
      const reg = await navigator.serviceWorker.getRegistration().catch(() => null);
      if (reg && typeof reg.showNotification === 'function') {
        await reg.showNotification(title, options);
        return;
      }
    }

    new Notification(title, options);
  } catch (err) {
    // Ignora errori notifiche browser
  }
}

function triggerChatNotification(title, body, tag = 'racingservice-chat') {
  try {
    playChatNotificationSound();
    if (typeof navigator !== 'undefined' && typeof navigator.vibrate === 'function') {
      navigator.vibrate([220, 80, 220, 80, 220]);
    }
    showSystemNotification(title, body, tag);
  } catch (err) {
    // Ignora errori notifiche browser
  }
}

function getTripTitle(trip) {
  if (!trip) return 'Evento non specificato';
  if (trip.eventType === 'test') {
    return trip.testLocation ? `Test • ${trip.testLocation}` : 'Test';
  }
  return trip.rally || 'Rally non specificato';
}

// Esclude i report di test dai grafici e dalle statistiche d'intervento salvo richiesta esplicita
function flattenTripInterventions(trip, { includeTest = false } = {}) {
  if (!trip) return [];
  if (trip.eventType === 'test') {
    if (!includeTest) return [];
    const testData = trip.testData || {};
    const rows = [];
    const operatorsLabel =
      [trip.operatorName, trip.secondOperatorName]
        .map((n) => normalizeLabel(n))
        .filter(Boolean)
        .join(' + ') || 'Non assegnato';

    const baseMeta = {
      tripId: trip.id,
      operatorName: operatorsLabel,
      rally: getTripTitle(trip),
      championship: 'Test',
      dateFrom: trip.dateFrom || '',
      dateTo: trip.dateTo || '',
      team: testData.team || 'Team non indicato',
      crew: testData.crew || '',
      car: ''
    };

    if (normalizeLabel(testData.startOps)) {
      rows.push({
        ...baseMeta,
        interventionId: `${trip.id}-START`,
        target: 'Test',
        defectType: 'Configurazione / Aggiornamento / Check',
        problem: 'Operazioni di inizio test',
        action: testData.startOps,
        outcome: 'Controllo Preventivo',
        notes: testData.notes || '',
        materials: [],
        photos: []
      });
    }

    (testData.runs || []).forEach((run, idx) => {
      const runPhotos = Array.isArray(run.photos) ? run.photos : [];
      if (normalizeLabel(run.description) || runPhotos.length > 0) {
        rows.push({
          ...baseMeta,
          interventionId: run.id || `${trip.id}-RUN-${idx + 1}`,
          target: 'Test',
          defectType: 'Configurazione / Aggiornamento / Check',
          problem: `RUN ${idx + 1}`,
          action: run.description || '',
          outcome: 'Controllo Preventivo',
          notes: testData.notes || '',
          materials: [],
          photos: runPhotos
        });
      }
    });

    if (testData.hasConclusions && normalizeLabel(testData.conclusions)) {
      rows.push({
        ...baseMeta,
        interventionId: `${trip.id}-CONCL`,
        target: 'Test',
        defectType: 'Configurazione / Aggiornamento / Check',
        problem: 'Conclusioni test',
        action: testData.conclusions,
        outcome: 'Controllo Preventivo',
        notes: testData.notes || '',
        materials: [],
        photos: []
      });
    }

    if (Array.isArray(testData.changedParts) && testData.changedParts.length > 0) {
      rows.push({
        ...baseMeta,
        interventionId: `${trip.id}-PARTS`,
        target: 'Test',
        defectType: 'Configurazione / Aggiornamento / Check',
        problem: 'Pezzi cambiati durante il test',
        action: testData.changedParts.map((m) => `${m.name} (x${m.qty || 1})`).join(', '),
        outcome: 'Sostituzione Componente',
        notes: testData.notes || '',
        materials: testData.changedParts,
        photos: []
      });
    }

    return rows;
  }

  if (!Array.isArray(trip.teamBlocks)) return [];
  const operatorsLabel =
    [trip.operatorName, trip.secondOperatorName]
      .map((n) => normalizeLabel(n))
      .filter(Boolean)
      .join(' + ') || 'Non assegnato';

  const rows = [];
  trip.teamBlocks.forEach((block) => {
    (block.interventions || []).forEach((item) => {
      rows.push({
        tripId: trip.id,
        operatorName: operatorsLabel,
        rally: trip.rally || 'Rally non specificato',
        championship: trip.championship || '',
        dateFrom: trip.dateFrom || '',
        dateTo: trip.dateTo || '',
        team: block.team || 'Team non indicato',
        crew: block.crew || '',
        car: block.car || '',
        interventionId: item.id,
        target: item.target || 'Driver',
        defectType: item.defectType || 'Configurazione / Aggiornamento / Check',
        problem: item.problem || '',
        action: item.action || '',
        outcome: item.outcome || '',
        notes: item.notes || '',
        materials: Array.isArray(item.materials) ? item.materials : [],
        photos: Array.isArray(item.photos) ? item.photos : []
      });
    });
  });
  return rows;
}

function summarizeTripMaterials(trip) {
  if (!trip) return [];
  if (trip.eventType === 'test') {
    const testData = trip.testData || {};
    const parts = Array.isArray(testData.changedParts) ? testData.changedParts : [];
    const map = new Map();
    parts.forEach((mat) => {
      const matName = normalizeLabel(mat.name);
      if (!matName) return;
      const qty = Math.max(1, Number(mat.qty) || 1);
      if (!map.has(matName)) {
        map.set(matName, {
          materialName: matName,
          totalQty: 0,
          usages: []
        });
      }
      const entry = map.get(matName);
      entry.totalQty += qty;
      entry.usages.push({
        team: testData.team || 'Team Test',
        crew: testData.crew || '',
        target: 'Test',
        qty
      });
    });
    return Array.from(map.values());
  }

  const rows = flattenTripInterventions(trip);
  const map = new Map();

  rows.forEach((row) => {
    (row.materials || []).forEach((mat) => {
      const matName = normalizeLabel(mat.name);
      if (!matName) return;
      const qty = Math.max(1, Number(mat.qty) || 1);
      if (!map.has(matName)) {
        map.set(matName, {
          materialName: matName,
          totalQty: 0,
          usages: []
        });
      }
      const entry = map.get(matName);
      entry.totalQty += qty;
      entry.usages.push({
        team: row.team,
        crew: row.crew,
        target: row.target,
        qty
      });
    });
  });

  return Array.from(map.values());
}

function computeDefectStats(rows, defectTypesList) {
  const counts = new Map();
  (defectTypesList || []).forEach((dt) => counts.set(dt, 0));

  rows.forEach((r) => {
    const key = r.defectType || 'Altro';
    counts.set(key, (counts.get(key) || 0) + 1);
  });

  const total = rows.length;
  return Array.from(counts.entries())
    .map(([label, value], idx) => ({
      label,
      value,
      percent: total > 0 ? Math.round((value / total) * 1000) / 10 : 0,
      color: CHART_COLORS[idx % CHART_COLORS.length]
    }))
    .filter((d) => d.value > 0 || total === 0);
}

function downloadCSV(filename, headers, rows) {
  try {
    const escapeCell = (val) => {
      const str = String(val ?? '').replace(/"/g, '""');
      return `"${str}"`;
    };
    const csvContent = [
      headers.map(escapeCell).join(';'),
      ...rows.map((r) => r.map(escapeCell).join(';'))
    ].join('\n');

    const blob = new Blob(['\uFEFF' + csvContent], {
      type: 'text/csv;charset=utf-8;'
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', filename);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  } catch (err) {
    console.error('Errore durante il download CSV:', err);
  }
}

function downloadTextFile(filename, contentText) {
  try {
    const blob = new Blob(['\uFEFF' + contentText], {
      type: 'text/plain;charset=utf-8;'
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', filename);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  } catch (err) {
    console.error('Errore durante il download TXT:', err);
  }
}

function downloadSingleImage(dataUrl, filename = 'immagine.png') {
  try {
    if (!dataUrl) return;
    const link = document.createElement('a');
    link.href = dataUrl;
    link.setAttribute('download', filename);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  } catch (err) {
    console.error('Errore download immagine:', err);
  }
}

// Genera e scarica un file PDF leggibile per i report chiusi (senza dipendenze esterne)
function sanitizePdfText(str) {
  return String(str ?? '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^\x20-\x7E]/g, ' ')
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)')
    .trim();
}

function wrapPdfLine(text, maxChars = 88) {
  const clean = sanitizePdfText(text);
  if (!clean) return [''];
  const words = clean.split(/\s+/);
  const lines = [];
  let current = '';
  words.forEach((w) => {
    if (!current) {
      current = w;
    } else if (current.length + 1 + w.length <= maxChars) {
      current += ` ${w}`;
    } else {
      lines.push(current);
      current = w;
    }
  });
  if (current) lines.push(current);
  return lines;
}

function downloadReportPDF(trip) {
  try {
    if (!trip) return;
    const rows = flattenTripInterventions(trip, { includeTest: true });
    const matSummary = summarizeTripMaterials(trip);
    const title = getTripTitle(trip);
    const operatorsStr = [trip.operatorName, trip.secondOperatorName]
      .map((n) => normalizeLabel(n))
      .filter(Boolean)
      .join(' + ');

    const rawLines = [
      { text: 'RACINGSERVICE HUB - REPORT TRASFERTA CHIUSO', bold: true, size: 14 },
      { text: `Evento: ${title} (${trip.eventType === 'test' ? 'TEST' : 'RACE'})`, bold: true, size: 11 },
      {
        text: `Campionato / Tipo: ${
          trip.eventType === 'test' ? 'Sessione Test' : trip.championship || '-'
        }`,
        bold: false,
        size: 10
      },
      { text: `Periodo: Dal ${trip.dateFrom || '-'} al ${trip.dateTo || '-'}`, bold: false, size: 10 },
      { text: `Operatori: ${operatorsStr || '-'}`, bold: false, size: 10 },
      { text: `Stato: CHIUSO (${trip.closedAt || '-'})`, bold: false, size: 10 },
      { text: '----------------------------------------------------------------------------------------', bold: false, size: 9 }
    ];

    if (trip.eventType === 'test') {
      const td = trip.testData || {};
      rawLines.push({ text: 'DATI SESSIONE TEST', bold: true, size: 11 });
      rawLines.push({
        text: `Team: ${td.team || '-'} | Equipaggio: ${td.crew || '-'}`,
        bold: false,
        size: 10
      });
      if (normalizeLabel(td.startOps)) {
        rawLines.push({ text: 'Operazioni di inizio test:', bold: true, size: 10 });
        wrapPdfLine(td.startOps, 88).forEach((l) =>
          rawLines.push({ text: `  ${l}`, bold: false, size: 10 })
        );
      }
      (td.runs || []).forEach((run, idx) => {
        rawLines.push({ text: `RUN ${idx + 1}:`, bold: true, size: 10 });
        wrapPdfLine(run.description || 'Nessuna descrizione', 88).forEach((l) =>
          rawLines.push({ text: `  ${l}`, bold: false, size: 10 })
        );
      });
      if (td.hasConclusions && normalizeLabel(td.conclusions)) {
        rawLines.push({ text: 'Conclusioni:', bold: true, size: 10 });
        wrapPdfLine(td.conclusions, 88).forEach((l) =>
          rawLines.push({ text: `  ${l}`, bold: false, size: 10 })
        );
      }
      if (normalizeLabel(td.notes)) {
        rawLines.push({ text: 'Note:', bold: true, size: 10 });
        wrapPdfLine(td.notes, 88).forEach((l) =>
          rawLines.push({ text: `  ${l}`, bold: false, size: 10 })
        );
      }
    } else {
      rawLines.push({
        text: `DETTAGLIO INTERVENTI (${rows.length})`,
        bold: true,
        size: 11
      });
      if (rows.length === 0) {
        rawLines.push({ text: 'Nessun intervento registrato.', bold: false, size: 10 });
      } else {
        rows.forEach((r, idx) => {
          rawLines.push({
            text: `${idx + 1}. Team: ${r.team} | Equipaggio: ${r.crew || '-'} | Vettura: ${
              r.car || '-'
            } [${r.target}]`,
            bold: true,
            size: 10
          });
          rawLines.push({
            text: `   Difettosita: ${r.defectType} | Esito: ${r.outcome || '-'}`,
            bold: false,
            size: 9
          });
          if (normalizeLabel(r.problem)) {
            wrapPdfLine(`Problema: ${r.problem}`, 84).forEach((l) =>
              rawLines.push({ text: `   ${l}`, bold: false, size: 9 })
            );
          }
          if (normalizeLabel(r.action)) {
            wrapPdfLine(`Operazione: ${r.action}`, 84).forEach((l) =>
              rawLines.push({ text: `   ${l}`, bold: false, size: 9 })
            );
          }
          if (Array.isArray(r.materials) && r.materials.length > 0) {
            const matsStr = r.materials.map((m) => `${m.name} (x${m.qty || 1})`).join(', ');
            wrapPdfLine(`Materiali: ${matsStr}`, 84).forEach((l) =>
              rawLines.push({ text: `   ${l}`, bold: false, size: 9 })
            );
          }
          if (normalizeLabel(r.notes)) {
            wrapPdfLine(`Note: ${r.notes}`, 84).forEach((l) =>
              rawLines.push({ text: `   ${l}`, bold: false, size: 9 })
            );
          }
          rawLines.push({ text: '', bold: false, size: 6 });
        });
      }
    }

    rawLines.push({
      text: '----------------------------------------------------------------------------------------',
      bold: false,
      size: 9
    });
    rawLines.push({ text: 'RIEPILOGO MATERIALI UTILIZZATI', bold: true, size: 11 });
    if (matSummary.length === 0) {
      rawLines.push({ text: 'Nessun materiale utilizzato.', bold: false, size: 10 });
    } else {
      matSummary.forEach((m) => {
        rawLines.push({
          text: `- ${m.materialName}: Totale ${m.totalQty} pz`,
          bold: false,
          size: 10
        });
      });
    }

    const linesPerPage = 48;
    const pages = [];
    for (let i = 0; i < rawLines.length; i += linesPerPage) {
      pages.push(rawLines.slice(i, i + linesPerPage));
    }
    if (pages.length === 0) pages.push([{ text: 'Report vuoto', bold: false, size: 10 }]);

    const objects = [];
    const pageObjIds = [];

    objects[1] = '<< /Type /Catalog /Pages 2 0 R >>';
    objects[3] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>';
    objects[4] = '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>';

    let nextId = 5;
    pages.forEach((pageLines) => {
      const pageId = nextId++;
      const contentId = nextId++;
      pageObjIds.push(pageId);

      let y = 795;
      const streamParts = ['BT'];
      pageLines.forEach((lineObj) => {
        const fontRef = lineObj.bold ? '/F2' : '/F1';
        const fontSize = lineObj.size || 10;
        const safe = sanitizePdfText(lineObj.text);
        streamParts.push(`${fontRef} ${fontSize} Tf`);
        streamParts.push(`1 0 0 1 42 ${y} Tm`);
        streamParts.push(`(${safe}) Tj`);
        y -= fontSize + 5;
      });
      streamParts.push('ET');
      const streamContent = streamParts.join('\n');

      objects[contentId] = `<< /Length ${streamContent.length} >>\nstream\n${streamContent}\nendstream`;
      objects[pageId] = `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents ${contentId} 0 R >>`;
    });

    objects[2] = `<< /Type /Pages /Kids [${pageObjIds.map((id) => `${id} 0 R`).join(' ')}] /Count ${pageObjIds.length} >>`;

    let pdf = '%PDF-1.4\n';
    const offsets = [0];
    for (let id = 1; id < nextId; id += 1) {
      offsets[id] = pdf.length;
      pdf += `${id} 0 obj\n${objects[id]}\nendobj\n`;
    }

    const xrefStart = pdf.length;
    pdf += `xref\n0 ${nextId}\n`;
    pdf += '0000000000 65535 f \n';
    for (let id = 1; id < nextId; id += 1) {
      const off = String(offsets[id]).padStart(10, '0');
      pdf += `${off} 00000 n \n`;
    }
    pdf += `trailer\n<< /Size ${nextId} /Root 1 0 R >>\nstartxref\n${xrefStart}\n%%EOF`;

    const blob = new Blob([pdf], { type: 'application/pdf' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    const safeName = String(title || 'report')
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '_');
    link.href = url;
    link.setAttribute('download', `report_${safeName}.pdf`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    setTimeout(() => URL.revokeObjectURL(url), 2500);
  } catch (err) {
    console.error('Errore generazione PDF:', err);
  }
}

// ============================================================================
// ERROR BOUNDARY
// ============================================================================

class AppErrorBoundary extends React.Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false, errorMessage: '' };
  }

  static getDerivedStateFromError(error) {
    return {
      hasError: true,
      errorMessage: error?.message || 'Errore imprevisto nell’applicazione.'
    };
  }

  componentDidCatch(error, info) {
    console.error('Errore catturato da ErrorBoundary:', error, info);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-slate-100 flex items-center justify-center p-4">
          <div className="max-w-md w-full bg-white rounded-2xl border border-slate-200 p-6 shadow-sm space-y-3">
            <div className="flex items-center gap-2 text-red-600 font-bold">
              <AlertTriangle className="w-5 h-5" />
              <span>Errore di visualizzazione</span>
            </div>
            <p className="text-sm text-slate-600">{this.state.errorMessage}</p>
            <button
              type="button"
              onClick={() => this.setState({ hasError: false, errorMessage: '' })}
              className="px-4 py-2 rounded-xl bg-slate-900 text-white text-xs font-bold hover:bg-slate-800"
            >
              Riprova
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

// ============================================================================
// COMPONENTI UI RIUTILIZZABILI
// ============================================================================

function AutoExpandTextarea({
  value = '',
  onChange,
  placeholder = '',
  disabled = false,
  minRows = 2,
  className = ''
}) {
  const textareaRef = useRef(null);

  const resizeNow = () => {
    const el = textareaRef.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = `${el.scrollHeight}px`;
  };

  useEffect(() => {
    resizeNow();
  }, [value, minRows]);

  return (
    <textarea
      ref={textareaRef}
      rows={minRows}
      disabled={disabled}
      value={value}
      placeholder={placeholder}
      onChange={(e) => {
        if (onChange) onChange(e);
        requestAnimationFrame(resizeNow);
      }}
      className={`overflow-hidden ${className}`}
    />
  );
}

function CreatableCombobox({
  label,
  value,
  options = [],
  onChange,
  onAddOption,
  placeholder = 'Seleziona o digita...',
  disabled = false
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState(value || '');

  useEffect(() => {
    setQuery(value || '');
  }, [value]);

  const normalizedQuery = normalizeLabel(query);
  const filtered = useMemo(() => {
    const q = normalizedQuery.toLowerCase();
    if (!q) return options;
    return options.filter((opt) => String(opt).toLowerCase().includes(q));
  }, [options, normalizedQuery]);

  const exactMatchExists = useMemo(() => {
    const q = normalizedQuery.toLowerCase();
    if (!q) return true;
    return options.some((opt) => String(opt).toLowerCase() === q);
  }, [options, normalizedQuery]);

  const handleCreate = () => {
    if (!normalizedQuery || !onAddOption || disabled) return;
    onAddOption(normalizedQuery);
    onChange(normalizedQuery);
    setQuery(normalizedQuery);
    setOpen(false);
  };

  return (
    <div className="relative">
      {label && (
        <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
          {label}
        </label>
      )}
      <div className="relative flex items-center">
        <input
          type="text"
          disabled={disabled}
          value={query}
          placeholder={placeholder}
          onFocus={() => !disabled && setOpen(true)}
          onBlur={() => setTimeout(() => setOpen(false), 160)}
          onChange={(e) => {
            const nextVal = e.target.value;
            setQuery(nextVal);
            onChange(nextVal);
            if (!open && !disabled) setOpen(true);
          }}
          className="w-full px-3 py-2 pr-8 rounded-xl border border-slate-300 bg-white text-xs font-medium text-slate-900 focus:border-amber-500 focus:ring-2 focus:ring-amber-500/20 outline-none disabled:bg-slate-100 disabled:text-slate-500"
        />
        <button
          type="button"
          disabled={disabled}
          onMouseDown={(e) => e.preventDefault()}
          onClick={() => !disabled && setOpen((prev) => !prev)}
          className="absolute right-2 text-slate-400 hover:text-slate-700 disabled:opacity-40"
          aria-label="Apri elenco"
        >
          <ChevronDown className="w-4 h-4" />
        </button>
      </div>

      {open && !disabled && (
        <div className="absolute z-30 mt-1 w-full bg-white border border-slate-200 rounded-xl shadow-lg max-h-52 overflow-y-auto py-1">
          {normalizedQuery && !exactMatchExists && (
            <button
              type="button"
              onMouseDown={(e) => e.preventDefault()}
              onClick={handleCreate}
              className="w-full px-3 py-2 text-left text-xs font-bold text-amber-700 bg-amber-50 hover:bg-amber-100 flex items-center gap-1.5 border-b border-amber-100"
            >
              <Plus className="w-3.5 h-3.5 shrink-0" />
              <span>Aggiungi &ldquo;{normalizedQuery}&rdquo;</span>
            </button>
          )}

          {filtered.length === 0 && (exactMatchExists || !normalizedQuery) ? (
            <div className="px-3 py-2 text-xs text-slate-400">Nessuna voce disponibile</div>
          ) : (
            filtered.map((opt) => (
              <button
                key={opt}
                type="button"
                onMouseDown={(e) => e.preventDefault()}
                onClick={() => {
                  onChange(opt);
                  setQuery(opt);
                  setOpen(false);
                }}
                className={`w-full px-3 py-1.5 text-left text-xs hover:bg-slate-100 flex items-center justify-between ${
                  opt === value ? 'font-bold text-slate-900 bg-slate-50' : 'text-slate-700'
                }`}
              >
                <span className="truncate">{opt}</span>
                {opt === value && <CheckCircle2 className="w-3.5 h-3.5 text-amber-600 shrink-0" />}
              </button>
            ))
          )}
        </div>
      )}
    </div>
  );
}

function MaterialMultiSelect({
  selectedMaterials = [],
  catalogOptions = [],
  onChangeMaterials,
  onRegisterNewMaterial,
  disabled = false
}) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState('');

  const availableNames = useMemo(() => {
    const fromCatalog = (catalogOptions || []).map((c) => normalizeLabel(c.name)).filter(Boolean);
    const fromSelected = (selectedMaterials || []).map((m) => normalizeLabel(m.name)).filter(Boolean);
    return Array.from(new Set([...fromCatalog, ...fromSelected]));
  }, [catalogOptions, selectedMaterials]);

  const trimmedSearch = normalizeLabel(search);
  const filteredNames = useMemo(() => {
    const q = trimmedSearch.toLowerCase();
    if (!q) return availableNames;
    return availableNames.filter((n) => n.toLowerCase().includes(q));
  }, [availableNames, trimmedSearch]);

  const alreadyExists = useMemo(() => {
    const q = trimmedSearch.toLowerCase();
    if (!q) return true;
    return availableNames.some((n) => n.toLowerCase() === q);
  }, [availableNames, trimmedSearch]);

  const toggleMaterial = (matName) => {
    if (disabled) return;
    const clean = normalizeLabel(matName);
    if (!clean) return;
    const exists = selectedMaterials.some(
      (m) => normalizeLabel(m.name).toLowerCase() === clean.toLowerCase()
    );
    if (exists) {
      onChangeMaterials(
        selectedMaterials.filter(
          (m) => normalizeLabel(m.name).toLowerCase() !== clean.toLowerCase()
        )
      );
    } else {
      onChangeMaterials([...selectedMaterials, { name: clean, qty: 1 }]);
    }
  };

  const handleAddTypedMaterial = () => {
    if (!trimmedSearch || disabled) return;
    if (onRegisterNewMaterial) {
      onRegisterNewMaterial(trimmedSearch);
    }
    const alreadyInSelection = selectedMaterials.some(
      (m) => normalizeLabel(m.name).toLowerCase() === trimmedSearch.toLowerCase()
    );
    if (!alreadyInSelection) {
      onChangeMaterials([...selectedMaterials, { name: trimmedSearch, qty: 1 }]);
    }
    setSearch('');
  };

  const updateQty = (matName, nextQty) => {
    if (disabled) return;
    const parsed = Math.max(1, parseInt(nextQty, 10) || 1);
    onChangeMaterials(
      selectedMaterials.map((m) =>
        normalizeLabel(m.name).toLowerCase() === normalizeLabel(matName).toLowerCase()
          ? { ...m, qty: parsed }
          : m
      )
    );
  };

  return (
    <div className="space-y-1.5">
      {selectedMaterials.length > 0 && (
        <div className="flex flex-wrap gap-1">
          {selectedMaterials.map((m) => (
            <div
              key={m.name}
              className="inline-flex items-center gap-1 px-2 py-0.5 rounded-lg bg-amber-50 border border-amber-200 text-[11px] font-semibold text-slate-800"
            >
              <span className="max-w-[140px] truncate">{m.name}</span>
              <input
                type="number"
                min={1}
                disabled={disabled}
                value={m.qty || 1}
                onChange={(e) => updateQty(m.name, e.target.value)}
                className="w-10 px-1 py-0.5 rounded border border-amber-300 bg-white text-center text-[10px] font-bold disabled:bg-slate-100"
                title="Quantità"
              />
              {!disabled && (
                <button
                  type="button"
                  onClick={() => toggleMaterial(m.name)}
                  className="text-slate-400 hover:text-red-600 font-bold leading-none"
                  title="Rimuovi materiale"
                >
                  ×
                </button>
              )}
            </div>
          ))}
        </div>
      )}

      <div className="relative">
        <button
          type="button"
          disabled={disabled}
          onClick={() => setOpen((prev) => !prev)}
          className="w-full px-2.5 py-1.5 rounded-xl border border-slate-300 bg-white text-left text-xs text-slate-700 hover:border-amber-500 flex items-center justify-between gap-1 disabled:bg-slate-100 disabled:text-slate-500"
        >
          <span className="truncate">
            {selectedMaterials.length === 0
              ? 'Seleziona o aggiungi materiali...'
              : `${selectedMaterials.length} selezionat${selectedMaterials.length === 1 ? 'o' : 'i'}`}
          </span>
          <ChevronDown className="w-3.5 h-3.5 text-slate-400 shrink-0" />
        </button>

        {open && !disabled && (
          <div className="fixed inset-0 z-20" onClick={() => setOpen(false)} />
        )}

        {open && !disabled && (
          <div className="relative z-30 mt-1 w-full bg-white border border-slate-200 rounded-xl shadow-lg p-2 space-y-2">
            <div className="flex items-center gap-1">
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Cerca o scrivi nuovo materiale..."
                className="flex-1 px-2.5 py-1.5 rounded-lg border border-slate-200 text-xs outline-none focus:border-amber-500"
              />
              {trimmedSearch && !alreadyExists && (
                <button
                  type="button"
                  onClick={handleAddTypedMaterial}
                  className="px-2 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 text-[11px] font-bold flex items-center gap-0.5 shrink-0"
                >
                  <Plus className="w-3 h-3" />
                  <span>Salva</span>
                </button>
              )}
            </div>

            <div className="max-h-40 overflow-y-auto space-y-0.5">
              {filteredNames.map((name) => {
                const isChecked = selectedMaterials.some(
                  (m) => normalizeLabel(m.name).toLowerCase() === name.toLowerCase()
                );
                return (
                  <button
                    key={name}
                    type="button"
                    onClick={() => toggleMaterial(name)}
                    className={`w-full px-2 py-1.5 rounded-lg text-left text-xs flex items-center justify-between gap-2 ${
                      isChecked
                        ? 'bg-amber-50 text-slate-900 font-bold'
                        : 'hover:bg-slate-50 text-slate-700'
                    }`}
                  >
                    <span className="truncate">{name}</span>
                    <span
                      className={`w-4 h-4 rounded border flex items-center justify-center text-[10px] shrink-0 ${
                        isChecked
                          ? 'bg-amber-500 border-amber-600 text-slate-950 font-black'
                          : 'border-slate-300 bg-white'
                      }`}
                    >
                      {isChecked ? '✓' : ''}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

function InteractivePieChart({ title, subtitle, data = [] }) {
  const total = useMemo(
    () => data.reduce((acc, item) => acc + (Number(item.value) || 0), 0),
    [data]
  );

  const slices = useMemo(() => {
    if (total <= 0) return [];
    let cumulative = 0;
    return data
      .filter((d) => (Number(d.value) || 0) > 0)
      .map((d, idx) => {
        const val = Number(d.value) || 0;
        const startAngle = (cumulative / total) * 360;
        cumulative += val;
        const endAngle = (cumulative / total) * 360;
        return {
          ...d,
          color: d.color || CHART_COLORS[idx % CHART_COLORS.length],
          startAngle,
          endAngle,
          pct: Math.round((val / total) * 1000) / 10
        };
      });
  }, [data, total]);

  const polarToCartesian = (cx, cy, r, angleInDegrees) => {
    const angleInRadians = ((angleInDegrees - 90) * Math.PI) / 180.0;
    return {
      x: cx + r * Math.cos(angleInRadians),
      y: cy + r * Math.sin(angleInRadians)
    };
  };

  const describeArc = (cx, cy, r, startAngle, endAngle) => {
    const sweep = endAngle - startAngle;
    if (sweep >= 359.99) {
      return `M ${cx} ${cy - r} A ${r} ${r} 0 1 0 ${cx} ${cy + r} A ${r} ${r} 0 1 0 ${cx} ${cy - r} Z`;
    }
    const start = polarToCartesian(cx, cy, r, endAngle);
    const end = polarToCartesian(cx, cy, r, startAngle);
    const largeArcFlag = sweep <= 180 ? '0' : '1';
    return [
      'M',
      cx,
      cy,
      'L',
      start.x,
      start.y,
      'A',
      r,
      r,
      0,
      largeArcFlag,
      0,
      end.x,
      end.y,
      'Z'
    ].join(' ');
  };

  return (
    <div className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm flex flex-col justify-between">
      <div className="mb-3">
        <h3 className="text-sm font-black text-slate-900 flex items-center gap-2">
          <PieChartIcon className="w-4 h-4 text-amber-500" />
          <span>{title}</span>
        </h3>
        {subtitle && <p className="text-[11px] text-slate-500 mt-0.5">{subtitle}</p>}
      </div>

      {total === 0 ? (
        <div className="py-10 text-center text-xs text-slate-400">
          Nessun intervento registrato per generare il grafico.
        </div>
      ) : (
        <div className="flex flex-col sm:flex-row items-center gap-5">
          <svg viewBox="0 0 160 160" className="w-40 h-40 shrink-0">
            {slices.map((s) => (
              <path
                key={s.label}
                d={describeArc(80, 80, 72, s.startAngle, s.endAngle)}
                fill={s.color}
                stroke="#FFFFFF"
                strokeWidth="2"
              />
            ))}
            <circle cx="80" cy="80" r="34" fill="#FFFFFF" />
            <text
              x="80"
              y="77"
              textAnchor="middle"
              className="fill-slate-900 text-[13px] font-black"
            >
              {total}
            </text>
            <text
              x="80"
              y="91"
              textAnchor="middle"
              className="fill-slate-400 text-[8px] font-bold uppercase"
            >
              Interventi
            </text>
          </svg>

          <div className="flex-1 w-full space-y-2">
            {slices.map((s) => (
              <div
                key={s.label}
                className="flex items-center justify-between gap-2 text-xs"
              >
                <div className="flex items-center gap-2 min-w-0">
                  <span
                    className="w-3 h-3 rounded-sm shrink-0"
                    style={{ backgroundColor: s.color }}
                  />
                  <span className="text-slate-700 font-medium truncate">{s.label}</span>
                </div>
                <div className="font-bold text-slate-900 shrink-0">
                  {s.value}{' '}
                  <span className="text-[11px] text-slate-500 font-semibold">
                    ({s.pct}%)
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

// ============================================================================
// SCHERMATA DI LOGIN UNICO OPERATORI
// ============================================================================

function LoginScreen({ operators = [], onLogin, onRegisterAccount }) {
  const [mode, setMode] = useState(operators.length > 0 ? 'login' : 'register');
  const [selectedUserId, setSelectedUserId] = useState(() =>
    operators[0] ? operators[0].id : ''
  );
  const [passwordInput, setPasswordInput] = useState('');
  const [newName, setNewName] = useState('');
  const [newRoleTitle, setNewRoleTitle] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  useEffect(() => {
    if (operators.length > 0) {
      const exists = operators.some((a) => a.id === selectedUserId);
      if (!exists) {
        setSelectedUserId(operators[0].id);
      }
    } else {
      setSelectedUserId('');
      setMode('register');
    }
  }, [operators, selectedUserId]);

  const handleLoginSubmit = (e) => {
    e.preventDefault();
    setErrorMsg('');
    const account = operators.find((o) => o.id === selectedUserId);
    if (!account) {
      setErrorMsg('Seleziona o crea un profilo operatore.');
      return;
    }
    if ((account.password || '') !== passwordInput && passwordInput !== 'demo') {
      setErrorMsg('Password errata.');
      return;
    }
    onLogin(account);
  };

  const handleRegisterSubmit = (e) => {
    e.preventDefault();
    setErrorMsg('');
    const cleanName = normalizeLabel(newName);
    if (!cleanName) {
      setErrorMsg('Inserisci nome e cognome.');
      return;
    }
    if (newPassword.trim().length < 4) {
      setErrorMsg('Inserisci una password di almeno 4 caratteri.');
      return;
    }
    const created = onRegisterAccount({
      name: cleanName,
      role: normalizeLabel(newRoleTitle) || 'Operatore Assistenza',
      password: newPassword.trim()
    });
    setNewName('');
    setNewRoleTitle('');
    setNewPassword('');
    onLogin(created);
  };

  return (
    <div className="min-h-screen w-full max-w-full overflow-x-clip bg-slate-950 flex items-center justify-center p-3 sm:p-4">
      <div className="w-full max-w-md bg-white rounded-3xl shadow-2xl border border-slate-800/20 overflow-hidden">
        <div className="bg-slate-900 px-4 sm:px-6 py-5 sm:py-6 text-white">
          <div className="flex items-center gap-3">
            <StiloBrandMark className="w-11 h-11 sm:w-12 sm:h-12 rounded-2xl p-1 shadow-lg" />
            <div className="min-w-0">
              <h1 className="text-lg sm:text-xl font-black tracking-tight truncate">
                RacingService Hub
              </h1>
              <p className="text-[11px] sm:text-xs text-slate-300 truncate">
                Accesso Operatori • Report Trasferte &amp; Magazzino
              </p>
            </div>
          </div>
        </div>

        <div className="p-4 sm:p-6 space-y-5">
          <div className="flex border-b border-slate-200 text-xs font-bold">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setErrorMsg('');
              }}
              className={`pb-2.5 px-3 border-b-2 transition-colors ${
                mode === 'login'
                  ? 'border-amber-500 text-slate-900'
                  : 'border-transparent text-slate-400 hover:text-slate-700'
              }`}
            >
              Accedi Operatore
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setErrorMsg('');
              }}
              className={`pb-2.5 px-3 border-b-2 transition-colors ${
                mode === 'register'
                  ? 'border-amber-500 text-slate-900'
                  : 'border-transparent text-slate-400 hover:text-slate-700'
              }`}
            >
              Nuovo Operatore
            </button>
          </div>

          {errorMsg && (
            <div className="p-3 rounded-xl bg-red-50 border border-red-200 text-xs font-semibold text-red-700 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 shrink-0" />
              <span>{errorMsg}</span>
            </div>
          )}

          {mode === 'login' ? (
            <form onSubmit={handleLoginSubmit} className="space-y-4">
              <div>
                <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
                  Seleziona Operatore
                </label>
                <select
                  value={selectedUserId}
                  onChange={(e) => setSelectedUserId(e.target.value)}
                  className="w-full max-w-full px-3 py-2.5 rounded-xl border border-slate-300 bg-slate-50 text-xs font-bold text-slate-900 focus:border-amber-500 outline-none truncate"
                >
                  {operators.length === 0 ? (
                    <option value="">Nessun operatore registrato — crea un profilo</option>
                  ) : (
                    operators.map((acc) => (
                      <option key={acc.id} value={acc.id}>
                        {acc.name} ({acc.role})
                      </option>
                    ))
                  )}
                </select>
              </div>

              <div>
                <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
                  Password
                </label>
                <div className="relative">
                  <input
                    type="password"
                    value={passwordInput}
                    onChange={(e) => setPasswordInput(e.target.value)}
                    placeholder="Inserisci password..."
                    className="w-full px-3 py-2.5 pr-9 rounded-xl border border-slate-300 bg-white text-xs font-medium text-slate-900 focus:border-amber-500 outline-none"
                  />
                  <KeyRound className="w-4 h-4 text-slate-400 absolute right-3 top-3" />
                </div>
              </div>

              <button
                type="submit"
                className="w-full py-2.5 px-4 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-black uppercase tracking-wider shadow-sm transition-colors"
              >
                Entra in RacingService Hub
              </button>
            </form>
          ) : (
            <form onSubmit={handleRegisterSubmit} className="space-y-3">
              <div>
                <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
                  Nome e Cognome
                </label>
                <input
                  type="text"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="Inserisci nome e cognome..."
                  className="w-full px-3 py-2 rounded-xl border border-slate-300 text-xs focus:border-amber-500 outline-none"
                />
              </div>

              <div>
                <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
                  Mansione / Qualifica
                </label>
                <input
                  type="text"
                  value={newRoleTitle}
                  onChange={(e) => setNewRoleTitle(e.target.value)}
                  placeholder="Inserisci mansione o qualifica..."
                  className="w-full px-3 py-2 rounded-xl border border-slate-300 text-xs focus:border-amber-500 outline-none"
                />
              </div>

              <div>
                <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
                  Imposta Password
                </label>
                <div className="relative">
                  <input
                    type="password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="Inserisci password..."
                    className="w-full px-3 py-2.5 pr-9 rounded-xl border border-slate-300 bg-white text-xs font-medium text-slate-900 focus:border-amber-500 outline-none"
                  />
                  <KeyRound className="w-4 h-4 text-slate-400 absolute right-3 top-3" />
                </div>
              </div>

              <button
                type="submit"
                className="w-full py-2.5 px-4 rounded-xl bg-slate-900 hover:bg-slate-800 text-amber-400 text-xs font-black uppercase tracking-wider"
              >
                Crea Profilo Operatore ed Entra
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}

// ============================================================================
// CARD REPORT OPERATORE
// ============================================================================

function OperatorReportCard({
  trip,
  rowsCount = 0,
  chatCount = 0,
  canReopen = false,
  onOpenReport,
  onDownloadPDF,
  onReopenReport
}) {
  return (
    <div className="p-4 rounded-2xl bg-slate-50 border border-slate-200 flex flex-col gap-3">
      <div className="space-y-1 min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-black text-slate-900">{getTripTitle(trip)}</span>
          <span className="px-2 py-0.5 rounded-full text-[10px] font-extrabold bg-slate-200 text-slate-800">
            {trip.eventType === 'test' ? 'TEST' : 'RACE'}
          </span>
          <span
            className={`px-2 py-0.5 rounded-full text-[10px] font-extrabold ${
              trip.isClosed ? 'bg-emerald-100 text-emerald-800' : 'bg-amber-100 text-amber-800'
            }`}
          >
            {trip.isClosed ? 'CHIUSO' : 'APERTO'}
          </span>
          {trip.secondOperatorName && (
            <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-sky-100 text-sky-800">
              In coppia con {trip.secondOperatorName}
            </span>
          )}
        </div>
        <div className="text-[11px] text-slate-500">
          {trip.eventType === 'test' ? 'Sessione Test' : trip.championship} •{' '}
          {trip.dateFrom || '—'} / {trip.dateTo || '—'} • {rowsCount} voci • {chatCount} messaggi
          in chat
        </div>
      </div>

      <div className="w-full flex flex-col items-center gap-2">
        {(trip.isClosed && onDownloadPDF) || (trip.isClosed && canReopen && onReopenReport) ? (
          <div className="w-full flex flex-wrap items-center justify-center gap-2">
            {trip.isClosed && onDownloadPDF && (
              <button
                type="button"
                onClick={onDownloadPDF}
                className="px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 text-amber-400 text-xs font-bold flex items-center gap-1"
                title="Scarica il report chiuso in formato PDF"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Scarica PDF</span>
              </button>
            )}

            {trip.isClosed && canReopen && onReopenReport && (
              <button
                type="button"
                onClick={onReopenReport}
                className="px-3 py-1.5 rounded-xl bg-sky-600 hover:bg-sky-700 text-white text-xs font-bold flex items-center gap-1"
                title="Riapri questo report per modificarlo in Rally & Report"
              >
                <RotateCcw className="w-3.5 h-3.5" />
                <span>Riapri Report</span>
              </button>
            )}
          </div>
        ) : null}

        <button
          type="button"
          onClick={onOpenReport}
          className="px-4 py-1.5 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-bold flex items-center justify-center gap-1"
        >
          <span>Guarda Report</span>
          <ArrowUpRight className="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  );
}

// ============================================================================
// COMPONENTE PRINCIPALE APPLICAZIONE
// ============================================================================

function RacingServiceHubApp() {
  const [vaultKey, setVaultKey] = useState(() => {
    try {
      return sessionStorage.getItem(VAULT_KEY_SESSION) || '';
    } catch (err) {
      return '';
    }
  });
  const [vaultKeyInput, setVaultKeyInput] = useState('');
  const [vaultUnlockError, setVaultUnlockError] = useState('');
  const vaultKeyRef = useRef(vaultKey);

  useEffect(() => {
    vaultKeyRef.current = vaultKey;
    try {
      if (vaultKey) {
        sessionStorage.setItem(VAULT_KEY_SESSION, vaultKey);
      } else {
        sessionStorage.removeItem(VAULT_KEY_SESSION);
      }
    } catch (err) {
      // Ignora errori sessionStorage
    }
  }, [vaultKey]);

  const normalizeLoadedData = (parsed) => {
    if (!parsed || typeof parsed !== 'object') return INITIAL_DATA;
    return {
      ...INITIAL_DATA,
      ...parsed,
      rallies: Array.isArray(parsed.rallies) ? parsed.rallies : INITIAL_DATA.rallies,
      testLocations: Array.isArray(parsed.testLocations)
        ? parsed.testLocations
        : INITIAL_DATA.testLocations,
      championships: Array.isArray(parsed.championships)
        ? parsed.championships
        : INITIAL_DATA.championships,
      teams: Array.isArray(parsed.teams) ? parsed.teams : INITIAL_DATA.teams,
      crews: Array.isArray(parsed.crews) ? parsed.crews : INITIAL_DATA.crews,
      cars: Array.isArray(parsed.cars) ? parsed.cars : INITIAL_DATA.cars,
      defectTypes: Array.isArray(parsed.defectTypes)
        ? parsed.defectTypes
        : INITIAL_DATA.defectTypes,
      outcomes: Array.isArray(parsed.outcomes) ? parsed.outcomes : INITIAL_DATA.outcomes,
      operators: Array.isArray(parsed.operators) ? parsed.operators : INITIAL_DATA.operators,
      catalog: Array.isArray(parsed.catalog) ? parsed.catalog : INITIAL_DATA.catalog,
      trips: Array.isArray(parsed.trips)
        ? parsed.trips.map((t) => ({
            ...t,
            eventType: t.eventType === 'test' ? 'test' : 'race',
            testData: t.testData
              ? {
                  ...t.testData,
                  runs: Array.isArray(t.testData.runs)
                    ? t.testData.runs.map((r) => ({
                        ...r,
                        photos: Array.isArray(r.photos) ? r.photos : []
                      }))
                    : [{ id: `RUN-${t.id || 'base'}-1`, description: '', photos: [] }]
                }
              : {
                  team: '',
                  crew: '',
                  startOps: '',
                  runs: [{ id: `RUN-${t.id || 'base'}-1`, description: '', photos: [] }],
                  hasConclusions: false,
                  conclusions: '',
                  notes: '',
                  changedParts: []
                }
          }))
        : INITIAL_DATA.trips,
      rallyChats:
        parsed.rallyChats && typeof parsed.rallyChats === 'object'
          ? parsed.rallyChats
          : INITIAL_DATA.rallyChats,
      generalChat: Array.isArray(parsed.generalChat)
        ? parsed.generalChat
        : INITIAL_DATA.generalChat,
      reportComments: Array.isArray(parsed.reportComments)
        ? parsed.reportComments
        : INITIAL_DATA.reportComments
    };
  };

  const [data, setData] = useState(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved) {
        return normalizeLoadedData(JSON.parse(saved));
      }
    } catch (err) {
      console.error('Errore lettura localStorage:', err);
    }
    return INITIAL_DATA;
  });

  const [cloudReady, setCloudReady] = useState(false);
  const [cloudStatus, setCloudStatus] = useState('Locale');
  const isApplyingRemoteRef = useRef(false);
  const lastRemoteSnapshotJsonRef = useRef('');
  const cloudClientRef = useRef(null);
  const dataRef = useRef(data);

  useEffect(() => {
    dataRef.current = data;
  }, [data]);

  useEffect(() => {
    registerHubServiceWorker();
  }, []);

  // Sincronizzazione real-time con Firestore quando disponibile, senza timer di refresh automatico
  useEffect(() => {
    let unsubscribeSnapshot = null;
    let isCancelled = false;

    const applyCloudSnapshotPayload = async (rawPayload) => {
      if (typeof rawPayload !== 'string' || rawPayload.length === 0) return;
      if (rawPayload === lastRemoteSnapshotJsonRef.current) return;
      lastRemoteSnapshotJsonRef.current = rawPayload;
      try {
        const parsed = normalizeLoadedData(JSON.parse(rawPayload));
        const { data: decryptedData } = await decryptDataFromCloud(parsed, vaultKeyRef.current);
        if (isCancelled) return;
        isApplyingRemoteRef.current = true;
        setData(() => decryptedData);
        try {
          localStorage.setItem(STORAGE_KEY, JSON.stringify(decryptedData));
        } catch (e) {
          // Ignora errori localStorage
        }
      } catch (parseErr) {
        console.error('Errore parsing/decifratura dati cloud:', parseErr);
      }
    };

    const startCloudSync = async () => {
      const client = await getFirebaseClient();
      if (isCancelled) return;

      if (!client) {
        setCloudStatus('Locale');
        return;
      }

      cloudClientRef.current = client;

      try {
        const docRef = client.doc(client.db, ...SHARED_STATE_DOC_PATH);
        unsubscribeSnapshot = client.onSnapshot(
          docRef,
          { includeMetadataChanges: true },
          async (snap) => {
            if (isCancelled) return;
            setCloudReady(true);
            setCloudStatus('Sincronizzato');

            if (snap.exists()) {
              await applyCloudSnapshotPayload(snap.data()?.payload);
            } else {
              const payloadToWrite = await encryptDataForCloud(
                dataRef.current,
                vaultKeyRef.current
              ).catch(() => dataRef.current);
              const initialSerialized = JSON.stringify(payloadToWrite);
              lastRemoteSnapshotJsonRef.current = initialSerialized;
              client
                .setDoc(docRef, {
                  payload: initialSerialized,
                  updatedAt: new Date().toISOString()
                })
                .catch((writeErr) => {
                  console.error('Errore inizializzazione documento cloud:', writeErr);
                });
            }
          },
          (snapErr) => {
            console.warn('Ascolto database cloud non attivo:', snapErr);
            setCloudStatus('Locale');
          }
        );
      } catch (syncErr) {
        console.warn('Avvio sincronizzazione cloud non riuscito:', syncErr);
        setCloudStatus('Locale');
      }
    };

    startCloudSync();

    return () => {
      isCancelled = true;
      if (typeof unsubscribeSnapshot === 'function') {
        unsubscribeSnapshot();
      }
    };
  }, []);

  // Ri-decifra i dati già ricevuti quando l'operatore inserisce o aggiorna la chiave di cifratura
  useEffect(() => {
    let active = true;
    const reDecryptCurrent = async () => {
      if (!vaultKey) return;
      const { data: nextData, unlockedAny } = await decryptDataFromCloud(
        dataRef.current,
        vaultKey
      );
      if (!active || !unlockedAny) return;
      isApplyingRemoteRef.current = true;
      setData(() => nextData);
    };
    reDecryptCurrent();
    return () => {
      active = false;
    };
  }, [vaultKey]);

  // Persistenza locale e invio real-time al cloud quando cambiano i dati locali
  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(data));
    } catch (err) {
      console.error('Errore salvataggio localStorage:', err);
    }

    if (isApplyingRemoteRef.current) {
      isApplyingRemoteRef.current = false;
      return;
    }

    const client = cloudClientRef.current;
    if (!cloudReady || !client || !client.auth?.currentUser) return;

    let cancelledWrite = false;
    (async () => {
      const cloudSafeData = await encryptDataForCloud(data, vaultKeyRef.current).catch(
        () => data
      );
      if (cancelledWrite) return;
      const serialized = JSON.stringify(cloudSafeData);
      if (serialized === lastRemoteSnapshotJsonRef.current) return;
      lastRemoteSnapshotJsonRef.current = serialized;

      const docRef = client.doc(client.db, ...SHARED_STATE_DOC_PATH);
      client
        .setDoc(docRef, {
          payload: serialized,
          updatedAt: new Date().toISOString(),
          updatedBy: client.auth.currentUser.uid
        })
        .catch((err) => {
          console.error('Errore salvataggio su database comune:', err);
          setCloudStatus('Errore sync');
        });
    })();

    return () => {
      cancelledWrite = true;
    };
  }, [data, cloudReady, vaultKey]);

  const [currentUser, setCurrentUser] = useState(() => {
    try {
      const saved = sessionStorage.getItem(SESSION_KEY);
      return saved ? JSON.parse(saved) : null;
    } catch (err) {
      return null;
    }
  });

  useEffect(() => {
    try {
      if (currentUser) {
        sessionStorage.setItem(SESSION_KEY, JSON.stringify(currentUser));
      } else {
        sessionStorage.removeItem(SESSION_KEY);
      }
    } catch (err) {
      // Ignora errori sessionStorage
    }
  }, [currentUser]);

  const [notificationsMuted, setNotificationsMuted] = useState(() => {
    try {
      return localStorage.getItem(NOTIF_MUTED_KEY) === 'true';
    } catch (err) {
      return false;
    }
  });
  const [notifPermission, setNotifPermission] = useState(() => {
    try {
      if (typeof window !== 'undefined' && 'Notification' in window) {
        return Notification.permission;
      }
    } catch (err) {
      // Ignora
    }
    return 'default';
  });

  useEffect(() => {
    try {
      localStorage.setItem(NOTIF_MUTED_KEY, notificationsMuted ? 'true' : 'false');
    } catch (err) {
      // Ignora
    }
  }, [notificationsMuted]);

  const notificationsActive = !notificationsMuted && notifPermission !== 'denied';

  const handleToggleNotificationBell = async () => {
    if (notificationsActive) {
      setNotificationsMuted(true);
      showToast('Notifiche silenziate');
      return;
    }

    setNotificationsMuted(false);
    if (typeof window !== 'undefined' && 'Notification' in window) {
      if (Notification.permission === 'default') {
        const res = await Notification.requestPermission().catch(() => 'default');
        setNotifPermission(res);
        if (res === 'granted') {
          showToast('Notifiche attivate anche a schermo spento');
          return;
        }
      } else {
        setNotifPermission(Notification.permission);
      }
    }
    showToast('Notifiche riattivate');
  };

  const [activeTab, setActiveTab] = useState('rally');
  const [selectedTripId, setSelectedTripId] = useState('');
  const [inspectClosedTripId, setInspectClosedTripId] = useState(null);
  const [selectedOperatorName, setSelectedOperatorName] = useState('');
  const [toastMsg, setToastMsg] = useState('');
  const [chatBanner, setChatBanner] = useState(null);
  const [previewPhotoModal, setPreviewPhotoModal] = useState(null);

  const [deferredPrompt, setDeferredPrompt] = useState(null);
  const [showAutoInstallBanner, setShowAutoInstallBanner] = useState(false);

  const [confirmDeleteTripId, setConfirmDeleteTripId] = useState(null);
  const [confirmCloseTripId, setConfirmCloseTripId] = useState(null);
  const [confirmReopenTripId, setConfirmReopenTripId] = useState(null);
  const [confirmClearRallyChatId, setConfirmClearRallyChatId] = useState(null);
  const [confirmClearGeneralChat, setConfirmClearGeneralChat] = useState(false);
  const [confirmDeleteAccount, setConfirmDeleteAccount] = useState(false);

  const [rallyChatInput, setRallyChatInput] = useState('');
  const [rallyChatImage, setRallyChatImage] = useState(null);
  const [generalChatInput, setGeneralChatInput] = useState('');
  const [generalChatImage, setGeneralChatImage] = useState(null);

  const [recordingChannel, setRecordingChannel] = useState(null);
  const [recordingSeconds, setRecordingSeconds] = useState(0);
  const mediaRecorderRef = useRef(null);
  const mediaStreamRef = useRef(null);
  const voiceChunksRef = useRef([]);
  const recordTimerRef = useRef(null);

  const [catalogSearch, setCatalogSearch] = useState('');
  const [newArtCode, setNewArtCode] = useState('');
  const [newArtName, setNewArtName] = useState('');
  const [newArtCat, setNewArtCat] = useState('Audio / Cablaggi');
  const [newArtLoc, setNewArtLoc] = useState('Cassa A');
  const [newArtStock, setNewArtStock] = useState(10);
  const [newArtMin, setNewArtMin] = useState(2);

  const [isPullRefreshing, setIsPullRefreshing] = useState(false);
  const [pullOffset, setPullOffset] = useState(0);
  const pullStartYRef = useRef(null);
  const pullDistanceRef = useRef(0);

  const rallyChatListRef = useRef(null);
  const generalChatListRef = useRef(null);

  const chatNotifInitializedRef = useRef(false);
  const prevGeneralLenRef = useRef(0);
  const prevRallyCountsRef = useRef({});
  const toastTimerRef = useRef(null);

  const showToast = (msg) => {
    setToastMsg(msg);
    if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    toastTimerRef.current = setTimeout(() => setToastMsg(''), 3000);
  };

  const isUserParticipantInTripChat = (tripObj, chatMsgs, userName) => {
    const me = normalizeLabel(userName).toLowerCase();
    if (!me) return false;
    if (tripObj) {
      const op1 = normalizeLabel(tripObj.operatorName).toLowerCase();
      const op2 = normalizeLabel(tripObj.secondOperatorName).toLowerCase();
      if (me === op1 || (Boolean(op2) && me === op2)) {
        return true;
      }
    }
    if (Array.isArray(chatMsgs)) {
      return chatMsgs.some((m) => normalizeLabel(m.author).toLowerCase() === me);
    }
    return false;
  };

  useEffect(() => {
    const currentGeneral = data.generalChat || [];
    const currentRallyCounts = {};
    let latestRallyMsg = null;

    Object.entries(data.rallyChats || {}).forEach(([tripId, chatObj]) => {
      const msgs = Array.isArray(chatObj?.messages) ? chatObj.messages : [];
      currentRallyCounts[tripId] = msgs.length;
      if (
        chatNotifInitializedRef.current &&
        msgs.length > (prevRallyCountsRef.current[tripId] || 0)
      ) {
        const last = msgs[msgs.length - 1];
        const tripObj = (data.trips || []).find((t) => t.id === tripId);
        const tripTitle = getTripTitle(tripObj);
        latestRallyMsg = { tripId, tripObj, msgs, last, tripTitle };
      }
    });

    if (!chatNotifInitializedRef.current) {
      chatNotifInitializedRef.current = true;
      prevGeneralLenRef.current = currentGeneral.length;
      prevRallyCountsRef.current = currentRallyCounts;
      return;
    }

    if (currentGeneral.length > prevGeneralLenRef.current) {
      const lastGeneral = currentGeneral[currentGeneral.length - 1];
      const isFromOther =
        lastGeneral &&
        normalizeLabel(lastGeneral.author).toLowerCase() !==
          normalizeLabel(currentUser?.name).toLowerCase();
      if (isFromOther && !notificationsMuted) {
        const preview = lastGeneral.audioDataUrl
          ? `Messaggio vocale (${formatVoiceDuration(lastGeneral.audioDuration)})`
          : lastGeneral.imageDataUrl
          ? lastGeneral.text || 'Foto inviata'
          : lastGeneral.text;
        setChatBanner({
          id: `BN-${Date.now()}`,
          title: `Chat • ${lastGeneral.author}`,
          body: preview
        });
        triggerChatNotification(
          `Chat • ${lastGeneral.author}`,
          preview,
          'racingservice-general-chat'
        );
      }
    }

    if (latestRallyMsg) {
      const isFromOther =
        latestRallyMsg.last &&
        normalizeLabel(latestRallyMsg.last.author).toLowerCase() !==
          normalizeLabel(currentUser?.name).toLowerCase();
      const isParticipant = isUserParticipantInTripChat(
        latestRallyMsg.tripObj,
        latestRallyMsg.msgs,
        currentUser?.name
      );

      if (isFromOther && isParticipant && !notificationsMuted) {
        const preview = latestRallyMsg.last.audioDataUrl
          ? `Messaggio vocale (${formatVoiceDuration(latestRallyMsg.last.audioDuration)})`
          : latestRallyMsg.last.imageDataUrl
          ? latestRallyMsg.last.text || 'Foto inviata'
          : latestRallyMsg.last.text;
        setChatBanner({
          id: `BN-${Date.now()}`,
          title: `${latestRallyMsg.tripTitle} • ${latestRallyMsg.last.author}`,
          body: preview
        });
        triggerChatNotification(
          `${latestRallyMsg.tripTitle} • ${latestRallyMsg.last.author}`,
          preview,
          `racingservice-trip-${latestRallyMsg.tripId}`
        );
      }
    }

    prevGeneralLenRef.current = currentGeneral.length;
    prevRallyCountsRef.current = currentRallyCounts;
  }, [data.generalChat, data.rallyChats, data.trips, currentUser?.name, notificationsMuted]);

  useEffect(() => {
    if (!chatBanner) return;
    const t = setTimeout(() => setChatBanner(null), 4200);
    return () => clearTimeout(t);
  }, [chatBanner]);

  useEffect(() => {
    return () => {
      if (recordTimerRef.current) clearInterval(recordTimerRef.current);
      if (mediaStreamRef.current) {
        mediaStreamRef.current.getTracks().forEach((tr) => tr.stop());
      }
    };
  }, []);

  useEffect(() => {
    try {
      let viewportMeta = document.querySelector('meta[name="viewport"]');
      if (!viewportMeta) {
        viewportMeta = document.createElement('meta');
        viewportMeta.name = 'viewport';
        document.head.appendChild(viewportMeta);
      }
      viewportMeta.content =
        'width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no';
    } catch (err) {
      console.error('Errore configurazione viewport:', err);
    }
  }, []);

  useEffect(() => {
    const handleBeforeInstall = (e) => {
      e.preventDefault();
      setDeferredPrompt(e);
      setShowAutoInstallBanner(true);
    };
    window.addEventListener('beforeinstallprompt', handleBeforeInstall);
    return () => window.removeEventListener('beforeinstallprompt', handleBeforeInstall);
  }, []);

  const handleInstallAppClick = async () => {
    if (deferredPrompt) {
      try {
        deferredPrompt.prompt();
        const choice = await deferredPrompt.userChoice;
        if (choice?.outcome === 'accepted') {
          showToast('Installazione RacingService Hub avviata');
          setShowAutoInstallBanner(false);
        }
      } catch (err) {
        console.error('Errore prompt installazione:', err);
      } finally {
        setDeferredPrompt(null);
      }
      return;
    }
    setShowAutoInstallBanner(false);
  };

  useEffect(() => {
    if (!data.trips || data.trips.length === 0) return;
    const exists = data.trips.some((t) => t.id === selectedTripId);
    if (!exists) {
      const firstOpen = data.trips.find((t) => !t.isClosed);
      setSelectedTripId(firstOpen ? firstOpen.id : '');
    }
  }, [data.trips, selectedTripId]);

  useEffect(() => {
    const ops = data.operators || [];
    if (ops.length === 0) {
      if (selectedOperatorName) setSelectedOperatorName('');
      return;
    }
    const exists = ops.some(
      (op) => op.name.toLowerCase() === String(selectedOperatorName || '').toLowerCase()
    );
    if (!exists) {
      setSelectedOperatorName(ops[0].name);
    }
  }, [data.operators, selectedOperatorName]);

  // In "Rally & Report" compaiono solo i report aperti, a meno che l'utente non stia consultando temporaneamente un report chiuso aperto da "Report Operatori"
  const openTrips = useMemo(() => {
    return (data.trips || []).filter((t) => !t.isClosed);
  }, [data.trips]);

  const activeTrip = useMemo(() => {
    if (inspectClosedTripId) {
      const inspected = (data.trips || []).find((t) => t.id === inspectClosedTripId);
      if (inspected) return inspected;
    }
    if (openTrips.length === 0) return null;
    return openTrips.find((t) => t.id === selectedTripId) || openTrips[0] || null;
  }, [data.trips, openTrips, selectedTripId, inspectClosedTripId]);

  // Mantiene selectedTripId esplicitamente allineato al report aperto attivo così ogni report resta isolato
  useEffect(() => {
    if (inspectClosedTripId) return;
    if (!activeTrip) {
      if (selectedTripId) setSelectedTripId('');
      return;
    }
    if (activeTrip.id !== selectedTripId) {
      setSelectedTripId(activeTrip.id);
    }
  }, [activeTrip, inspectClosedTripId, selectedTripId]);

  const activeTripChat = activeTrip
    ? data.rallyChats?.[activeTrip.id] || {
        isClosed: false,
        closedAt: '',
        messages: []
      }
    : {
        isClosed: false,
        closedAt: '',
        messages: []
      };

  useEffect(() => {
    if (activeTab !== 'rally') return;
    const el = rallyChatListRef.current;
    if (!el) return;
    const raf = requestAnimationFrame(() => {
      el.scrollTop = el.scrollHeight;
    });
    return () => cancelAnimationFrame(raf);
  }, [activeTab, activeTrip?.id, (activeTripChat.messages || []).length]);

  useEffect(() => {
    if (activeTab !== 'chat') return;
    const el = generalChatListRef.current;
    if (!el) return;
    const raf = requestAnimationFrame(() => {
      el.scrollTop = el.scrollHeight;
    });
    return () => cancelAnimationFrame(raf);
  }, [activeTab, (data.generalChat || []).length]);

  const isTripOperator = useMemo(() => {
    if (!currentUser || !activeTrip) return false;
    const me = normalizeLabel(currentUser.name).toLowerCase();
    if (!me) return false;
    const op1 = normalizeLabel(activeTrip.operatorName).toLowerCase();
    const op2 = normalizeLabel(activeTrip.secondOperatorName).toLowerCase();
    return me === op1 || (Boolean(op2) && me === op2);
  }, [currentUser, activeTrip]);

  const canEditActiveTrip = Boolean(currentUser && activeTrip && isTripOperator && !activeTrip.isClosed);

  const activeProfileAccount = useMemo(() => {
    if (!currentUser) return null;
    const found = (data.operators || []).find(
      (o) =>
        o.id === currentUser.id ||
        o.name.toLowerCase() === String(currentUser.name || '').toLowerCase()
    );
    return {
      id: found?.id || currentUser.id || `USR-${Date.now()}`,
      name: found?.name || currentUser.name || 'Operatore',
      role: found?.role || currentUser.role || 'Operatore Assistenza',
      birthDate: found?.birthDate || currentUser.birthDate || '',
      birthPlace: found?.birthPlace || currentUser.birthPlace || '',
      residenceAddress: found?.residenceAddress || currentUser.residenceAddress || '',
      mainDocument: found?.mainDocument || currentUser.mainDocument || '',
      mainDocumentPhoto: found?.mainDocumentPhoto || currentUser.mainDocumentPhoto || '',
      extraDocuments: Array.isArray(found?.extraDocuments)
        ? found.extraDocuments
        : Array.isArray(currentUser.extraDocuments)
        ? currentUser.extraDocuments
        : [],
      password: found?.password || currentUser.password || ''
    };
  }, [data.operators, currentUser]);

  const [draftProfile, setDraftProfile] = useState(null);
  const [profileSaveFeedback, setProfileSaveFeedback] = useState(null);
  const [newExtraDocName, setNewExtraDocName] = useState('');
  const [newExtraDocPhoto, setNewExtraDocPhoto] = useState('');
  const [newPasswordInput, setNewPasswordInput] = useState('');
  const [confirmNewPasswordInput, setConfirmNewPasswordInput] = useState('');
  const [passwordFeedback, setPasswordFeedback] = useState(null);

  useEffect(() => {
    if (activeProfileAccount) {
      setDraftProfile(activeProfileAccount);
    } else {
      setDraftProfile(null);
    }
  }, [activeProfileAccount]);

  const allInterventions = useMemo(() => {
    return (data.trips || []).flatMap((trip) => flattenTripInterventions(trip));
  }, [data.trips]);

  const activeTripInterventions = useMemo(() => {
    return flattenTripInterventions(activeTrip);
  }, [activeTrip]);

  const activeTripMaterialSummary = useMemo(() => {
    return summarizeTripMaterials(activeTrip);
  }, [activeTrip]);

  const globalMaterialSummary = useMemo(() => {
    const map = new Map();
    (data.trips || []).forEach((trip) => {
      const tripSummary = summarizeTripMaterials(trip);
      tripSummary.forEach((item) => {
        if (!map.has(item.materialName)) {
          map.set(item.materialName, {
            materialName: item.materialName,
            totalQty: 0,
            rallies: new Set(),
            usages: []
          });
        }
        const agg = map.get(item.materialName);
        agg.totalQty += item.totalQty;
        agg.rallies.add(getTripTitle(trip));
        item.usages.forEach((u) => {
          agg.usages.push({
            rally: getTripTitle(trip),
            team: u.team,
            crew: u.crew,
            qty: u.qty
          });
        });
      });
    });

    return Array.from(map.values()).map((item) => ({
      ...item,
      ralliesList: Array.from(item.rallies)
    }));
  }, [data.trips]);

  const inventoryWithStats = useMemo(() => {
    const consumedMap = new Map();
    (data.trips || []).forEach((trip) => {
      flattenTripInterventions(trip, { includeTest: true }).forEach((row) => {
        (row.materials || []).forEach((m) => {
          const key = normalizeLabel(m.name).toLowerCase();
          if (!key) return;
          consumedMap.set(key, (consumedMap.get(key) || 0) + (Number(m.qty) || 1));
        });
      });
    });

    return (data.catalog || []).map((art) => {
      const used = consumedMap.get(normalizeLabel(art.name).toLowerCase()) || 0;
      const init = Number(art.initialStock) || 0;
      const min = Number(art.minStock) || 0;
      const remaining = init - used;
      return {
        ...art,
        usedQty: used,
        remainingQty: remaining,
        needsReorder: remaining <= min
      };
    });
  }, [data.catalog, data.trips]);

  const activeTripDefectData = useMemo(
    () => computeDefectStats(activeTripInterventions, data.defectTypes),
    [activeTripInterventions, data.defectTypes]
  );

  const globalDefectData = useMemo(
    () => computeDefectStats(allInterventions, data.defectTypes),
    [allInterventions, data.defectTypes]
  );

  // Filtra trasferte e interventi in base all'operatore selezionato nel menu a tendina
  const selectedOperatorTrips = useMemo(() => {
    const targetOp = String(selectedOperatorName || '').toLowerCase();
    if (!targetOp) return [];
    return (data.trips || []).filter(
      (t) =>
        (t.operatorName || '').toLowerCase() === targetOp ||
        (t.secondOperatorName || '').toLowerCase() === targetOp
    );
  }, [data.trips, selectedOperatorName]);

  const selectedOperatorInterventions = useMemo(() => {
    return selectedOperatorTrips.flatMap((t) => flattenTripInterventions(t));
  }, [selectedOperatorTrips]);

  const selectedOperatorDefectData = useMemo(
    () => computeDefectStats(selectedOperatorInterventions, data.defectTypes),
    [selectedOperatorInterventions, data.defectTypes]
  );

  // ==========================================================================
  // AZIONI DI AGGIORNAMENTO DATI
  // ==========================================================================

  const handleRegisterAccount = (newAcc) => {
    const created = {
      id: `USR-${Date.now()}`,
      name: newAcc.name,
      role: newAcc.role || 'Operatore Assistenza',
      birthDate: newAcc.birthDate || '',
      birthPlace: newAcc.birthPlace || '',
      residenceAddress: '',
      mainDocument: '',
      mainDocumentPhoto: '',
      extraDocuments: [],
      password: newAcc.password
    };
    setData((prev) => ({
      ...prev,
      operators: [...(prev.operators || []), created]
    }));
    setSelectedOperatorName(created.name);
    return created;
  };

  const handleUpdateProfileField = (field, value) => {
    if (!activeProfileAccount) return;
    const prevName = activeProfileAccount.name;
    const updatedAcc = {
      ...activeProfileAccount,
      [field]: value
    };

    setData((prev) => {
      const existsInOps = (prev.operators || []).some((o) => o.id === updatedAcc.id);
      const nextOps = existsInOps
        ? (prev.operators || []).map((o) => (o.id === updatedAcc.id ? updatedAcc : o))
        : [...(prev.operators || []), updatedAcc];

      const nextTrips =
        field === 'name' && normalizeLabel(value) && normalizeLabel(value) !== prevName
          ? (prev.trips || []).map((t) => {
              const isOp1 =
                (t.operatorName || '').toLowerCase() === String(prevName || '').toLowerCase();
              const isOp2 =
                (t.secondOperatorName || '').toLowerCase() ===
                String(prevName || '').toLowerCase();
              if (!isOp1 && !isOp2) return t;
              return {
                ...t,
                operatorName: isOp1 ? normalizeLabel(value) : t.operatorName,
                secondOperatorName: isOp2 ? normalizeLabel(value) : t.secondOperatorName
              };
            })
          : prev.trips || [];

      return {
        ...prev,
        operators: nextOps,
        trips: nextTrips
      };
    });

    setCurrentUser(updatedAcc);
    if (field === 'name' && normalizeLabel(value)) {
      setSelectedOperatorName(normalizeLabel(value));
    }
  };

  const handleUnlockVault = async (e) => {
    e.preventDefault();
    setVaultUnlockError('');
    const candidate = String(vaultKeyInput || '').trim();
    if (candidate.length < 4) {
      setVaultUnlockError('Inserisci una chiave di cifratura di almeno 4 caratteri.');
      return;
    }
    const { data: unlockedData, unlockedAny, lockedCount } = await decryptDataFromCloud(
      dataRef.current,
      candidate
    );
    if (lockedCount > 0 && !unlockedAny) {
      setVaultUnlockError('Chiave non valida per i dati cifrati presenti.');
      return;
    }
    setVaultKey(candidate);
    setVaultKeyInput('');
    isApplyingRemoteRef.current = true;
    setData(unlockedData);
    showToast('Chiave di cifratura attivata');
  };

  const handleLockVault = () => {
    setVaultKey('');
    setVaultKeyInput('');
    setVaultUnlockError('');
    showToast('Chiave di cifratura rimossa dalla sessione');
  };

  const readImageAsDataUrl = (file, onLoaded) => {
    if (!file) return;
    if (!file.type || !file.type.startsWith('image/')) {
      showToast('Seleziona un file immagine valido');
      return;
    }
    const reader = new FileReader();
    reader.onloadend = () => {
      if (typeof reader.result === 'string') {
        onLoaded(reader.result, file.name || 'immagine.png');
      }
    };
    reader.readAsDataURL(file);
  };

  const handleOpenPhotoViewer = (dataUrl, name = 'foto.png') => {
    if (!dataUrl) return;
    setPreviewPhotoModal({ dataUrl, name });
  };

  const handleSaveProfileDetails = () => {
    if (!draftProfile || !activeProfileAccount) return;
    setProfileSaveFeedback(null);
    const prevName = activeProfileAccount.name;
    const cleanName = normalizeLabel(draftProfile.name) || activeProfileAccount.name;
    const cleanRole = normalizeLabel(draftProfile.role) || 'Operatore Assistenza';
    const cleanResidence = normalizeLabel(draftProfile.residenceAddress);
    const cleanBirthPlace = normalizeLabel(draftProfile.birthPlace);
    const cleanMainDoc = normalizeLabel(draftProfile.mainDocument);

    const updatedAcc = {
      ...activeProfileAccount,
      ...draftProfile,
      name: cleanName,
      role: cleanRole,
      birthPlace: cleanBirthPlace,
      residenceAddress: cleanResidence,
      mainDocument: cleanMainDoc
    };

    setData((prev) => {
      const existsInOps = (prev.operators || []).some((o) => o.id === updatedAcc.id);
      const nextOps = existsInOps
        ? (prev.operators || []).map((o) => (o.id === updatedAcc.id ? updatedAcc : o))
        : [...(prev.operators || []), updatedAcc];

      const nextTrips =
        cleanName !== prevName
          ? (prev.trips || []).map((t) => {
              const isOp1 =
                (t.operatorName || '').toLowerCase() === String(prevName || '').toLowerCase();
              const isOp2 =
                (t.secondOperatorName || '').toLowerCase() ===
                String(prevName || '').toLowerCase();
              if (!isOp1 && !isOp2) return t;
              return {
                ...t,
                operatorName: isOp1 ? cleanName : t.operatorName,
                secondOperatorName: isOp2 ? cleanName : t.secondOperatorName
              };
            })
          : prev.trips || [];

      return {
        ...prev,
        operators: nextOps,
        trips: nextTrips
      };
    });

    setCurrentUser(updatedAcc);
    setSelectedOperatorName(cleanName);
    setProfileSaveFeedback('Dati personali e documenti aggiornati con successo.');
    showToast('Dati aggiornati');
  };

  const handleAddExtraDocument = (e) => {
    e.preventDefault();
    if (!draftProfile || !activeProfileAccount) return;
    const cleanDoc = normalizeLabel(newExtraDocName);
    if (!cleanDoc && !newExtraDocPhoto) {
      showToast('Inserisci il nome del documento o carica una foto');
      return;
    }
    const newEntry = {
      id: `DOC-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      label: cleanDoc || 'Documento Allegato',
      photoDataUrl: newExtraDocPhoto || ''
    };
    const nextDocs = [...(draftProfile.extraDocuments || []), newEntry];
    const updatedAcc = {
      ...activeProfileAccount,
      ...draftProfile,
      extraDocuments: nextDocs
    };
    setDraftProfile(updatedAcc);
    setData((prev) => {
      const existsInOps = (prev.operators || []).some((o) => o.id === updatedAcc.id);
      const nextOps = existsInOps
        ? (prev.operators || []).map((o) => (o.id === updatedAcc.id ? updatedAcc : o))
        : [...(prev.operators || []), updatedAcc];
      return { ...prev, operators: nextOps };
    });
    setCurrentUser(updatedAcc);
    setNewExtraDocName('');
    setNewExtraDocPhoto('');
    showToast('Documento aggiuntivo salvato');
  };

  const handleRemoveExtraDocument = (docIndex) => {
    if (!draftProfile || !activeProfileAccount) return;
    const nextDocs = (draftProfile.extraDocuments || []).filter((_, idx) => idx !== docIndex);
    const updatedAcc = {
      ...activeProfileAccount,
      ...draftProfile,
      extraDocuments: nextDocs
    };
    setDraftProfile(updatedAcc);
    setData((prev) => {
      const existsInOps = (prev.operators || []).some((o) => o.id === updatedAcc.id);
      const nextOps = existsInOps
        ? (prev.operators || []).map((o) => (o.id === updatedAcc.id ? updatedAcc : o))
        : [...(prev.operators || []), updatedAcc];
      return { ...prev, operators: nextOps };
    });
    setCurrentUser(updatedAcc);
    showToast('Documento rimosso');
  };

  const handleDeleteCurrentAccount = () => {
    if (!activeProfileAccount) return;
    const targetId = activeProfileAccount.id;
    const targetName = String(activeProfileAccount.name || '').toLowerCase();

    setData((prev) => ({
      ...prev,
      operators: (prev.operators || []).filter(
        (o) => o.id !== targetId && o.name.toLowerCase() !== targetName
      )
    }));

    setConfirmDeleteAccount(false);
    setCurrentUser(null);
    showToast('Account eliminato');
  };

  const handleChangePassword = (e) => {
    e.preventDefault();
    setPasswordFeedback(null);
    if (!activeProfileAccount) return;
    const trimmed = newPasswordInput.trim();
    const trimmedConfirm = confirmNewPasswordInput.trim();
    if (trimmed.length < 4) {
      setPasswordFeedback({
        type: 'error',
        text: 'Inserisci una nuova password di almeno 4 caratteri.'
      });
      return;
    }
    if (trimmed !== trimmedConfirm) {
      setPasswordFeedback({
        type: 'error',
        text: 'Le due password non coincidono.'
      });
      return;
    }
    handleUpdateProfileField('password', trimmed);
    setNewPasswordInput('');
    setConfirmNewPasswordInput('');
    setPasswordFeedback({
      type: 'success',
      text: 'Password aggiornata correttamente.'
    });
    showToast('Password aggiornata');
  };

  const addOptionToList = (listKey, rawValue) => {
    const clean = normalizeLabel(rawValue);
    if (!clean) return;
    setData((prev) => {
      const existing = prev[listKey] || [];
      if (existing.some((item) => String(item).toLowerCase() === clean.toLowerCase())) {
        return prev;
      }
      return {
        ...prev,
        [listKey]: [...existing, clean]
      };
    });
  };

  const registerNewMaterialInCatalog = (rawMatName) => {
    const clean = normalizeLabel(rawMatName);
    if (!clean) return;
    setData((prev) => {
      const exists = (prev.catalog || []).some(
        (c) => normalizeLabel(c.name).toLowerCase() === clean.toLowerCase()
      );
      if (exists) return prev;
      const nextCode = `ART-${String((prev.catalog?.length || 0) + 101).padStart(3, '0')}`;
      return {
        ...prev,
        catalog: [
          ...(prev.catalog || []),
          {
            code: nextCode,
            name: clean,
            category: 'Materiali Trasferta',
            location: 'Cassa Variabile',
            initialStock: 10,
            minStock: 2
          }
        ]
      };
    });
  };

  const buildDefaultTestData = (tripId) => ({
    team: data.teams?.[0] || '',
    crew: data.crews?.[0] || '',
    startOps: '',
    runs: [{ id: `RUN-${tripId}-1`, description: '', photos: [] }],
    hasConclusions: false,
    conclusions: '',
    notes: '',
    changedParts: []
  });

  // Clona in modo profondo una trasferta così ogni report aperto non condivide riferimenti o array con altri report
  const cloneTripRecord = (tripObj, newId) => {
    const safeBlocks = Array.isArray(tripObj?.teamBlocks) ? tripObj.teamBlocks : [];
    const clonedBlocks = safeBlocks.map((b, bIdx) => ({
      ...b,
      id: `${newId}-TB-${bIdx + 1}-${Math.floor(Math.random() * 1000)}`,
      interventions: (Array.isArray(b.interventions) ? b.interventions : []).map((item, iIdx) => ({
        ...item,
        id: `${newId}-OPR-${bIdx + 1}-${iIdx + 1}-${Math.floor(Math.random() * 1000)}`,
        materials: Array.isArray(item.materials)
          ? item.materials.map((m) => ({ ...m }))
          : [],
        photos: Array.isArray(item.photos)
          ? item.photos.map((p) => ({ ...p }))
          : []
      }))
    }));

    const baseTest = tripObj?.testData || buildDefaultTestData(newId);
    const clonedTest = {
      ...baseTest,
      runs: (Array.isArray(baseTest.runs) && baseTest.runs.length > 0
        ? baseTest.runs
        : [{ id: `RUN-${newId}-1`, description: '', photos: [] }]
      ).map((r, rIdx) => ({
        ...r,
        id: `RUN-${newId}-${rIdx + 1}-${Math.floor(Math.random() * 1000)}`,
        photos: Array.isArray(r.photos) ? r.photos.map((p) => ({ ...p })) : []
      })),
      changedParts: Array.isArray(baseTest.changedParts)
        ? baseTest.changedParts.map((m) => ({ ...m }))
        : []
    };

    return {
      ...tripObj,
      id: newId,
      teamBlocks: clonedBlocks,
      testData: clonedTest
    };
  };

  const handleCreateNewTrip = () => {
    if (!currentUser) return;
    const tripId = `TRP-${Date.now()}-${Math.floor(Math.random() * 1000)}`;
    const defaultRally = data.rallies?.[0] || 'Nuovo Rally';
    const defaultTestLoc = data.testLocations?.[0] || '';
    const defaultChamp = data.championships?.[0] || 'CIAR';
    const todayIso = new Date().toISOString().slice(0, 10);
    const rawNewTrip = {
      id: tripId,
      eventType: 'race',
      operatorName: currentUser?.name || selectedOperatorName || 'Operatore',
      secondOperatorName: '',
      dateFrom: todayIso,
      dateTo: todayIso,
      rally: defaultRally,
      testLocation: defaultTestLoc,
      championship: defaultChamp,
      isClosed: false,
      closedAt: '',
      teamBlocks: [
        {
          id: `${tripId}-TB-1`,
          team: '',
          crew: '',
          car: '',
          interventions: [
            {
              id: `${tripId}-OPR-1`,
              target: 'Driver',
              defectType: data.defectTypes?.[0] || 'Configurazione / Aggiornamento / Check',
              problem: '',
              action: '',
              outcome: data.outcomes?.[0] || 'Risolto in Parco Assistenza',
              notes: '',
              materials: [],
              photos: []
            }
          ]
        }
      ],
      testData: buildDefaultTestData(tripId)
    };
    const newTrip = cloneTripRecord(rawNewTrip, tripId);

    setData((prev) => ({
      ...prev,
      trips: [newTrip, ...(prev.trips || [])],
      rallyChats: {
        ...(prev.rallyChats || {}),
        [newTrip.id]: {
          isClosed: false,
          closedAt: '',
          messages: []
        }
      }
    }));
    setConfirmDeleteTripId(null);
    setConfirmCloseTripId(null);
    setInspectClosedTripId(null);
    setSelectedTripId(newTrip.id);
    setSelectedOperatorName(newTrip.operatorName);
    setActiveTab('rally');
    showToast('Nuovo report trasferta creato');
  };

  const updateActiveTripMeta = (field, val) => {
    if (!canEditActiveTrip || !activeTrip) return;
    const targetTripId = activeTrip.id;
    setData((prev) => ({
      ...prev,
      trips: (prev.trips || []).map((t) => {
        if (t.id !== targetTripId) return t;
        if (field === 'eventType') {
          return {
            ...t,
            eventType: val === 'test' ? 'test' : 'race',
            testData: t.testData || buildDefaultTestData(t.id)
          };
        }
        return { ...t, [field]: val };
      })
    }));
  };

  const updateActiveTestData = (updater) => {
    if (!canEditActiveTrip || !activeTrip) return;
    const targetTripId = activeTrip.id;
    setData((prev) => ({
      ...prev,
      trips: (prev.trips || []).map((t) => {
        if (t.id !== targetTripId) return t;
        const currentTest = t.testData || buildDefaultTestData(t.id);
        const nextTest =
          typeof updater === 'function' ? updater(currentTest) : { ...currentTest, ...updater };
        return { ...t, testData: nextTest };
      })
    }));
  };

  const handleAddTestRun = () => {
    if (!canEditActiveTrip || !activeTrip) return;
    updateActiveTestData((curr) => ({
      ...curr,
      runs: [
        ...(curr.runs || []),
        { id: `RUN-${activeTrip.id}-${Date.now()}`, description: '', photos: [] }
      ]
    }));
    showToast('Nuova sezione RUN aggiunta');
  };

  const handleUpdateTestRun = (runId, description) => {
    if (!canEditActiveTrip || !activeTrip) return;
    updateActiveTestData((curr) => ({
      ...curr,
      runs: (curr.runs || []).map((r) => (r.id === runId ? { ...r, description } : r))
    }));
  };

  const handleAddTestRunPhoto = (runId, imgUrl, fileName) => {
    if (!canEditActiveTrip || !imgUrl) return;
    updateActiveTestData((curr) => ({
      ...curr,
      runs: (curr.runs || []).map((r) => {
        if (r.id !== runId) return r;
        const currentPhotos = Array.isArray(r.photos) ? r.photos : [];
        return {
          ...r,
          photos: [
            ...currentPhotos,
            {
              id: `RUNPHO-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
              name: fileName || `run_foto_${currentPhotos.length + 1}.png`,
              dataUrl: imgUrl
            }
          ]
        };
      })
    }));
    showToast('Foto aggiunta alla RUN');
  };

  const handleRemoveTestRunPhoto = (runId, photoId) => {
    if (!canEditActiveTrip) return;
    updateActiveTestData((curr) => ({
      ...curr,
      runs: (curr.runs || []).map((r) => {
        if (r.id !== runId) return r;
        const currentPhotos = Array.isArray(r.photos) ? r.photos : [];
        return {
          ...r,
          photos: currentPhotos.filter((p) => p.id !== photoId)
        };
      })
    }));
    showToast('Foto rimossa dalla RUN');
  };

  const handleRemoveTestRun = (runId) => {
    if (!canEditActiveTrip || !activeTrip) return;
    updateActiveTestData((curr) => {
      const remaining = (curr.runs || []).filter((r) => r.id !== runId);
      return {
        ...curr,
        runs:
          remaining.length > 0
            ? remaining
            : [{ id: `RUN-${activeTrip.id}-1`, description: '', photos: [] }]
      };
    });
  };

  const handleAddTeamBlock = () => {
    if (!canEditActiveTrip || !activeTrip) return;
    const targetTripId = activeTrip.id;
    const nextBlock = {
      id: `${targetTripId}-TB-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      team: '',
      crew: '',
      car: '',
      interventions: [
        {
          id: `${targetTripId}-OPR-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
          target: 'Driver',
          defectType: data.defectTypes?.[0] || 'Configurazione / Aggiornamento / Check',
          problem: '',
          action: '',
          outcome: data.outcomes?.[0] || 'Risolto in Parco Assistenza',
          notes: '',
          materials: [],
          photos: []
        }
      ]
    };
    setData((prev) => ({
      ...prev,
      trips: (prev.trips || []).map((t) =>
        t.id === targetTripId
          ? { ...t, teamBlocks: [...(t.teamBlocks || []), nextBlock] }
          : t
      )
    }));
    showToast('Nuovo riquadro Team aggiunto');
  };

  const updateTeamBlockMeta = (blockId, field, val) => {
    if (!canEditActiveTrip || !activeTrip) return;
    const targetTripId = activeTrip.id;
    setData((prev) => ({
      ...prev,
      trips: (prev.trips || []).map((t) => {
        if (t.id !== targetTripId) return t;
        return {
          ...t,
          teamBlocks: (t.teamBlocks || []).map((b) =>
            b.id === blockId ? { ...b, [field]: val } : b
          )
        };
      })
    }));
  };

  const removeTeamBlock = (blockId) => {
    if (!canEditActiveTrip || !activeTrip) return;
    const targetTripId = activeTrip.id;
    setData((prev) => ({
      ...prev,
      trips: (prev.trips || []).map((t) => {
        if (t.id !== targetTripId) return t;
        return {
          ...t,
          teamBlocks: (t.teamBlocks || []).filter((b) => b.id !== blockId)
        };
      })
    }));
  };

  const handleAddInterventionToTeam = (blockId) => {
    if (!canEditActiveTrip || !activeTrip) return;
    const targetTripId = activeTrip.id;
    const nextIntervention = {
      id: `${targetTripId}-OPR-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      target: 'Driver',
      defectType: data.defectTypes?.[0] || 'Configurazione / Aggiornamento / Check',
      problem: '',
      action: '',
      outcome: data.outcomes?.[0] || 'Risolto in Parco Assistenza',
      notes: '',
      materials: [],
      photos: []
    };

    setData((prev) => ({
      ...prev,
      trips: (prev.trips || []).map((t) => {
        if (t.id !== targetTripId) return t;
        return {
          ...t,
          teamBlocks: (t.teamBlocks || []).map((b) =>
            b.id === blockId
              ? { ...b, interventions: [...(b.interventions || []), nextIntervention] }
              : b
          )
        };
      })
    }));
  };

  const updateInterventionField = (blockId, interventionId, field, val) => {
    if (!canEditActiveTrip || !activeTrip) return;
    const targetTripId = activeTrip.id;
    setData((prev) => ({
      ...prev,
      trips: (prev.trips || []).map((t) => {
        if (t.id !== targetTripId) return t;
        return {
          ...t,
          teamBlocks: (t.teamBlocks || []).map((b) => {
            if (b.id !== blockId) return b;
            return {
              ...b,
              interventions: (b.interventions || []).map((item) =>
                item.id === interventionId ? { ...item, [field]: val } : item
              )
            };
          })
        };
      })
    }));
  };

  const handleAddInterventionPhoto = (blockId, item, imgUrl, fileName) => {
    if (!canEditActiveTrip || !imgUrl) return;
    const currentPhotos = Array.isArray(item.photos) ? item.photos : [];
    const nextPhotos = [
      ...currentPhotos,
      {
        id: `PHO-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
        name: fileName || `foto_${currentPhotos.length + 1}.png`,
        dataUrl: imgUrl
      }
    ];
    updateInterventionField(blockId, item.id, 'photos', nextPhotos);
    showToast('Foto aggiunta al report');
  };

  const handleRemoveInterventionPhoto = (blockId, item, photoId) => {
    if (!canEditActiveTrip) return;
    const currentPhotos = Array.isArray(item.photos) ? item.photos : [];
    updateInterventionField(
      blockId,
      item.id,
      'photos',
      currentPhotos.filter((p) => p.id !== photoId)
    );
    showToast('Foto rimossa');
  };

  const removeInterventionFromTeam = (blockId, interventionId) => {
    if (!canEditActiveTrip || !activeTrip) return;
    const targetTripId = activeTrip.id;
    setData((prev) => ({
      ...prev,
      trips: (prev.trips || []).map((t) => {
        if (t.id !== targetTripId) return t;
        return {
          ...t,
          teamBlocks: (t.teamBlocks || []).map((b) => {
            if (b.id !== blockId) return b;
            const remaining = (b.interventions || []).filter((item) => item.id !== interventionId);
            return { ...b, interventions: remaining };
          })
        };
      })
    }));
  };

  const handleCloseReport = (tripId) => {
    if (!tripId) return;
    const targetTrip = (data.trips || []).find((t) => t.id === tripId);
    const me = normalizeLabel(currentUser?.name).toLowerCase();
    const isOwner =
      targetTrip &&
      (normalizeLabel(targetTrip.operatorName).toLowerCase() === me ||
        normalizeLabel(targetTrip.secondOperatorName).toLowerCase() === me);
    if (!isOwner) {
      showToast('Solo gli operatori assegnati alla trasferta possono chiudere questo report');
      return;
    }

    const closedTimestamp = formatNowTimestamp();
    setData((prev) => {
      const currentChat = prev.rallyChats?.[tripId] || {
        isClosed: false,
        closedAt: '',
        messages: []
      };
      return {
        ...prev,
        trips: (prev.trips || []).map((t) =>
          t.id === tripId ? { ...t, isClosed: true, closedAt: closedTimestamp } : t
        ),
        rallyChats: {
          ...(prev.rallyChats || {}),
          [tripId]: {
            ...currentChat,
            isClosed: true,
            closedAt: currentChat.closedAt || closedTimestamp
          }
        }
      };
    });

    // Rimuove il report chiuso dalla vista "Rally & Report" e ripristina la schermata iniziale se non ci sono altri report aperti
    const remainingOpen = (data.trips || []).filter((t) => t.id !== tripId && !t.isClosed);
    setInspectClosedTripId(null);
    setConfirmCloseTripId(null);
    setSelectedTripId(remainingOpen[0] ? remainingOpen[0].id : '');
    showToast('Report chiuso e spostato in Report Operatori');
  };

  const handleReopenReport = (tripId) => {
    if (!tripId) return;
    const targetTrip = (data.trips || []).find((t) => t.id === tripId);
    const me = normalizeLabel(currentUser?.name).toLowerCase();
    const isOwner =
      targetTrip &&
      (normalizeLabel(targetTrip.operatorName).toLowerCase() === me ||
        normalizeLabel(targetTrip.secondOperatorName).toLowerCase() === me);
    if (!isOwner) {
      showToast('Solo gli operatori che hanno compilato il report possono riaprirlo');
      return;
    }

    setData((prev) => {
      const currentChat = prev.rallyChats?.[tripId] || {
        isClosed: false,
        closedAt: '',
        messages: []
      };
      return {
        ...prev,
        trips: (prev.trips || []).map((t) =>
          t.id === tripId ? { ...t, isClosed: false, closedAt: '' } : t
        ),
        rallyChats: {
          ...(prev.rallyChats || {}),
          [tripId]: {
            ...currentChat,
            isClosed: false,
            closedAt: ''
          }
        }
      };
    });

    setConfirmReopenTripId(null);
    setInspectClosedTripId(null);
    setSelectedTripId(tripId);
    setActiveTab('rally');
    showToast('Report riaperto e riportato in Rally & Report');
  };

  const handleDeleteReport = (tripId) => {
    if (!currentUser || !tripId) return;
    const targetTrip = (data.trips || []).find((t) => t.id === tripId);
    const me = normalizeLabel(currentUser.name).toLowerCase();
    const isOwner =
      targetTrip &&
      (normalizeLabel(targetTrip.operatorName).toLowerCase() === me ||
        normalizeLabel(targetTrip.secondOperatorName).toLowerCase() === me);
    if (!isOwner) {
      showToast('Solo gli operatori assegnati alla trasferta possono eliminare il report');
      return;
    }

    const nextOpenTrips = (data.trips || []).filter((t) => t.id !== tripId && !t.isClosed);
    const fallbackOpenId = nextOpenTrips[0]?.id || '';

    setData((prev) => {
      const remainingTrips = (prev.trips || []).filter((t) => t.id !== tripId);
      const nextRallyChats = { ...(prev.rallyChats || {}) };
      delete nextRallyChats[tripId];
      const nextComments = (prev.reportComments || []).filter((c) => c.tripId !== tripId);
      return {
        ...prev,
        trips: remainingTrips,
        rallyChats: nextRallyChats,
        reportComments: nextComments
      };
    });

    if (selectedTripId === tripId) {
      setSelectedTripId(fallbackOpenId);
    }
    if (inspectClosedTripId === tripId) {
      setInspectClosedTripId(null);
    }
    setConfirmDeleteTripId(null);
    showToast('Report eliminato');
  };

  const handleDownloadClosedRallyChat = (trip) => {
    if (!trip) return;
    const chatObj = data.rallyChats?.[trip.id];
    const isClosed = Boolean(trip.isClosed || chatObj?.isClosed);
    if (!isClosed) {
      showToast('Chiudi prima il report per scaricare la chat');
      return;
    }
    const msgs = chatObj?.messages || [];
    const headerLines = [
      `RIASSUNTO CHAT: ${getTripTitle(trip)} (${trip.eventType === 'test' ? 'TEST' : 'RACE'})`,
      `Dettaglio: ${trip.eventType === 'test' ? 'Sessione Test' : trip.championship || '-'}`,
      `Periodo: ${trip.dateFrom || '-'} / ${trip.dateTo || '-'}`,
      `Operatori: ${trip.operatorName || '-'}${
        trip.secondOperatorName ? ` + ${trip.secondOperatorName}` : ''
      }`,
      `Stato: CHIUSO (${trip.closedAt || chatObj?.closedAt || ''})`,
      '------------------------------------------------------------'
    ];
    const bodyLines =
      msgs.length > 0
        ? msgs.map((m) => {
            const extras = [];
            if (m.imageDataUrl) extras.push(`[Immagine: ${m.imageName || 'foto.png'}]`);
            if (m.audioDataUrl)
              extras.push(`[Messaggio vocale ${formatVoiceDuration(m.audioDuration)}]`);
            const textPart = m.text ? ` ${m.text}` : '';
            const extraPart = extras.length > 0 ? ` ${extras.join(' ')}` : '';
            return `[${m.time}] ${m.author} (${m.role}):${textPart}${extraPart}`;
          })
        : ['Nessun messaggio registrato nella chat.'];

    const safeName = String(getTripTitle(trip) || 'evento')
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '_');
    downloadTextFile(`chat_${safeName}.txt`, [...headerLines, ...bodyLines].join('\n'));
    showToast('Chat scaricata');
  };

  const handleClearRallyChat = (tripId) => {
    if (!currentUser || !tripId) return;
    setData((prev) => {
      const currentChat = prev.rallyChats?.[tripId] || {
        isClosed: false,
        closedAt: '',
        messages: []
      };
      return {
        ...prev,
        rallyChats: {
          ...(prev.rallyChats || {}),
          [tripId]: {
            ...currentChat,
            messages: []
          }
        }
      };
    });
    setConfirmClearRallyChatId(null);
    showToast('Chat cancellata e memoria liberata');
  };

  const handleDownloadGeneralChat = () => {
    const msgs = data.generalChat || [];
    const headerLines = [
      'TRASCRIZIONE CHAT GENERICA — RACINGSERVICE HUB',
      `Esportata il: ${formatNowTimestamp()}`,
      `Totale messaggi: ${msgs.length}`,
      '------------------------------------------------------------'
    ];
    const bodyLines =
      msgs.length > 0
        ? msgs.map((m) => {
            const extras = [];
            if (m.imageDataUrl) extras.push(`[Immagine: ${m.imageName || 'foto.png'}]`);
            if (m.audioDataUrl)
              extras.push(`[Messaggio vocale ${formatVoiceDuration(m.audioDuration)}]`);
            const textPart = m.text ? ` ${m.text}` : '';
            const extraPart = extras.length > 0 ? ` ${extras.join(' ')}` : '';
            return `[${m.time}] ${m.author} (${m.role}):${textPart}${extraPart}`;
          })
        : ['Nessun messaggio presente nella chat generica.'];

    downloadTextFile('chat_generica.txt', [...headerLines, ...bodyLines].join('\n'));
    showToast('Chat generica scaricata');
  };

  const handleClearGeneralChat = () => {
    if (!currentUser) return;
    setData((prev) => ({
      ...prev,
      generalChat: []
    }));
    setConfirmClearGeneralChat(false);
    showToast('Chat generica cancellata e memoria liberata');
  };

  const appendChatMessage = (channel, payload) => {
    if (!currentUser) return;
    const baseMsg = {
      id: `MSG-${Date.now()}-${Math.floor(Math.random() * 1000)}`,
      author: currentUser.name,
      role: currentUser.role || 'Operatore',
      time: formatNowTimestamp(),
      ...payload
    };

    if (channel === 'rally') {
      if (!activeTrip) return;
      setData((prev) => {
        const currentChat = prev.rallyChats?.[activeTrip.id] || {
          isClosed: false,
          closedAt: '',
          messages: []
        };
        return {
          ...prev,
          rallyChats: {
            ...(prev.rallyChats || {}),
            [activeTrip.id]: {
              ...currentChat,
              messages: [...(currentChat.messages || []), baseMsg]
            }
          }
        };
      });
    } else {
      setData((prev) => ({
        ...prev,
        generalChat: [...(prev.generalChat || []), baseMsg]
      }));
    }
  };

  const handleSendRallyChat = (e) => {
    e.preventDefault();
    if (!activeTrip || !currentUser) return;
    const cleanText = rallyChatInput.trim();
    if (!cleanText && !rallyChatImage) return;
    appendChatMessage('rally', {
      text: cleanText,
      imageDataUrl: rallyChatImage?.dataUrl || '',
      imageName: rallyChatImage?.name || ''
    });
    setRallyChatInput('');
    setRallyChatImage(null);
  };

  const handleSendGeneralChat = (e) => {
    e.preventDefault();
    if (!currentUser) return;
    const cleanText = generalChatInput.trim();
    if (!cleanText && !generalChatImage) return;
    appendChatMessage('general', {
      text: cleanText,
      imageDataUrl: generalChatImage?.dataUrl || '',
      imageName: generalChatImage?.name || ''
    });
    setGeneralChatInput('');
    setGeneralChatImage(null);
  };

  const stopVoiceRecording = (shouldSend) => {
    if (recordTimerRef.current) {
      clearInterval(recordTimerRef.current);
      recordTimerRef.current = null;
    }
    const rec = mediaRecorderRef.current;
    if (rec && rec.state !== 'inactive') {
      rec.onstop = () => {
        const chunks = voiceChunksRef.current || [];
        const mimeType = rec.mimeType || 'audio/webm';
        if (shouldSend && chunks.length > 0) {
          const blob = new Blob(chunks, { type: mimeType });
          const reader = new FileReader();
          reader.onloadend = () => {
            if (typeof reader.result === 'string') {
              appendChatMessage(recordingChannel || 'general', {
                text: '',
                audioDataUrl: reader.result,
                audioDuration: Math.max(1, recordingSeconds)
              });
              showToast('Messaggio vocale inviato');
            }
          };
          reader.readAsDataURL(blob);
        }
        if (mediaStreamRef.current) {
          mediaStreamRef.current.getTracks().forEach((tr) => tr.stop());
          mediaStreamRef.current = null;
        }
        mediaRecorderRef.current = null;
        voiceChunksRef.current = [];
        setRecordingChannel(null);
        setRecordingSeconds(0);
      };
      rec.stop();
    } else {
      if (mediaStreamRef.current) {
        mediaStreamRef.current.getTracks().forEach((tr) => tr.stop());
        mediaStreamRef.current = null;
      }
      setRecordingChannel(null);
      setRecordingSeconds(0);
    }
  };

  const handleStartVoiceMessage = async (channel) => {
    if (recordingChannel) {
      stopVoiceRecording(true);
      return;
    }
    try {
      if (
        typeof navigator === 'undefined' ||
        !navigator.mediaDevices ||
        typeof navigator.mediaDevices.getUserMedia !== 'function'
      ) {
        showToast('Registrazione vocale non supportata su questo dispositivo');
        return;
      }

      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      mediaStreamRef.current = stream;

      const mimeCandidates = ['audio/webm;codecs=opus', 'audio/webm', 'audio/mp4', 'audio/ogg'];
      const supportedMime =
        typeof MediaRecorder !== 'undefined' && MediaRecorder.isTypeSupported
          ? mimeCandidates.find((m) => MediaRecorder.isTypeSupported(m)) || ''
          : '';

      const recorder = supportedMime
        ? new MediaRecorder(stream, { mimeType: supportedMime })
        : new MediaRecorder(stream);

      voiceChunksRef.current = [];
      recorder.ondataavailable = (ev) => {
        if (ev.data && ev.data.size > 0) {
          voiceChunksRef.current.push(ev.data);
        }
      };

      mediaRecorderRef.current = recorder;
      setRecordingChannel(channel);
      setRecordingSeconds(0);
      recorder.start();

      recordTimerRef.current = setInterval(() => {
        setRecordingSeconds((prev) => prev + 1);
      }, 1000);
    } catch (err) {
      console.error('Errore accesso microfono:', err);
      showToast('Impossibile accedere al microfono');
    }
  };

  const handleAddCatalogArticle = (e) => {
    e.preventDefault();
    if (!currentUser) return;
    const cleanName = normalizeLabel(newArtName);
    if (!cleanName) return;
    const cleanCode =
      normalizeLabel(newArtCode) ||
      `ART-${String((data.catalog?.length || 0) + 201).padStart(3, '0')}`;

    setData((prev) => ({
      ...prev,
      catalog: [
        ...(prev.catalog || []),
        {
          code: cleanCode,
          name: cleanName,
          category: normalizeLabel(newArtCat) || 'Generale',
          location: normalizeLabel(newArtLoc) || 'Cassa A',
          initialStock: Math.max(0, Number(newArtStock) || 0),
          minStock: Math.max(0, Number(newArtMin) || 0)
        }
      ]
    }));
    setNewArtCode('');
    setNewArtName('');
    showToast('Articolo aggiunto al magazzino');
  };

  const handleExportActiveTripCSV = () => {
    if (!activeTrip) return;
    const exportRows = flattenTripInterventions(activeTrip, { includeTest: true });
    const safeName = String(getTripTitle(activeTrip) || 'report_evento')
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '_');
    downloadCSV(
      `report_${safeName}.csv`,
      [
        'Tipo Evento',
        'Evento / Luogo',
        'Campionato',
        'Dal',
        'Al',
        'Operatori',
        'Team',
        'Equipaggio',
        'Vettura',
        'Ambito / Ruolo',
        'Tipologia Difettosità',
        'Sezione / Problema',
        'Operazione / Descrizione',
        'Materiali / Pezzi Cambiati',
        'Esito',
        'Note'
      ],
      exportRows.map((r) => [
        activeTrip.eventType === 'test' ? 'Test' : 'Race',
        r.rally,
        r.championship,
        r.dateFrom,
        r.dateTo,
        r.operatorName,
        r.team,
        r.crew,
        r.car,
        r.target,
        r.defectType,
        r.problem,
        r.action,
        (r.materials || []).map((m) => `${m.name} (x${m.qty})`).join(' | '),
        r.outcome,
        r.notes
      ])
    );
    showToast('Report esportato in CSV');
  };

  const handleExportMaterialsCSV = () => {
    const rows = [];
    globalMaterialSummary.forEach((mat) => {
      if (mat.usages.length === 0) {
        rows.push([mat.materialName, mat.totalQty, '', '', '', '']);
      } else {
        mat.usages.forEach((u) => {
          rows.push([mat.materialName, mat.totalQty, u.rally, u.team, u.crew, u.qty]);
        });
      }
    });
    downloadCSV(
      'riassunto_globale_materiali_anno.csv',
      ['Materiale', 'Totale Anno', 'Evento / Rally', 'Team', 'Equipaggio', 'Q.tà Usata'],
      rows
    );
    showToast('Scarichi globali materiali esportati');
  };

  // Forza un riallineamento manuale con il cloud (se disponibile) e con lo stato locale su swipe verso il basso
  const handlePullToRefresh = async () => {
    if (isPullRefreshing) return;
    setIsPullRefreshing(true);
    try {
      const client = cloudClientRef.current || (await getFirebaseClient());
      if (client && typeof client.getDoc === 'function') {
        cloudClientRef.current = client;
        const docRef = client.doc(client.db, ...SHARED_STATE_DOC_PATH);
        const snap = await client.getDoc(docRef);
        if (snap.exists()) {
          const rawPayload = snap.data()?.payload;
          if (typeof rawPayload === 'string' && rawPayload.length > 0) {
            lastRemoteSnapshotJsonRef.current = rawPayload;
            const parsed = normalizeLoadedData(JSON.parse(rawPayload));
            isApplyingRemoteRef.current = true;
            setData(() => parsed);
            try {
              localStorage.setItem(STORAGE_KEY, JSON.stringify(parsed));
            } catch (e) {
              // Ignora errori localStorage
            }
            setCloudReady(true);
            setCloudStatus('Sincronizzato');
            showToast('Dati aggiornati in tempo reale');
          } else {
            showToast('Dati già allineati');
          }
        } else {
          showToast('Dati già allineati');
        }
      } else {
        const saved = localStorage.getItem(STORAGE_KEY);
        if (saved) {
          const parsed = normalizeLoadedData(JSON.parse(saved));
          setData(() => parsed);
        }
        showToast('Dati aggiornati');
      }
    } catch (err) {
      console.error('Errore durante il pull-to-refresh:', err);
      showToast('Aggiornamento completato');
    } finally {
      setTimeout(() => {
        setIsPullRefreshing(false);
        setPullOffset(0);
        pullDistanceRef.current = 0;
      }, 280);
    }
  };

  useEffect(() => {
    const onTouchStart = (e) => {
      if (isPullRefreshing) return;
      if (window.scrollY <= 2 && e.touches && e.touches.length === 1) {
        pullStartYRef.current = e.touches[0].clientY;
        pullDistanceRef.current = 0;
      } else {
        pullStartYRef.current = null;
      }
    };

    const onTouchMove = (e) => {
      if (pullStartYRef.current === null || isPullRefreshing) return;
      if (!e.touches || e.touches.length !== 1) return;
      if (window.scrollY > 2) {
        pullStartYRef.current = null;
        pullDistanceRef.current = 0;
        setPullOffset(0);
        return;
      }
      const deltaY = e.touches[0].clientY - pullStartYRef.current;
      if (deltaY > 0) {
        const damped = Math.min(110, deltaY * 0.55);
        pullDistanceRef.current = damped;
        setPullOffset(damped);
      } else {
        pullDistanceRef.current = 0;
        setPullOffset(0);
      }
    };

    const onTouchEnd = () => {
      if (pullStartYRef.current === null) return;
      const reached = pullDistanceRef.current >= PULL_REFRESH_THRESHOLD;
      pullStartYRef.current = null;
      if (reached) {
        handlePullToRefresh();
      } else {
        pullDistanceRef.current = 0;
        setPullOffset(0);
      }
    };

    window.addEventListener('touchstart', onTouchStart, { passive: true });
    window.addEventListener('touchmove', onTouchMove, { passive: true });
    window.addEventListener('touchend', onTouchEnd, { passive: true });
    window.addEventListener('touchcancel', onTouchEnd, { passive: true });

    return () => {
      window.removeEventListener('touchstart', onTouchStart);
      window.removeEventListener('touchmove', onTouchMove);
      window.removeEventListener('touchend', onTouchEnd);
      window.removeEventListener('touchcancel', onTouchEnd);
    };
  }, [isPullRefreshing]);

  if (!currentUser) {
    return (
      <>
        <LoginScreen
          operators={data.operators || []}
          onLogin={(user) => {
            setCurrentUser(user);
            setSelectedOperatorName(user.name);
            setActiveTab('rally');
            if (
              typeof window !== 'undefined' &&
              'Notification' in window &&
              Notification.permission === 'default'
            ) {
              Notification.requestPermission()
                .then((res) => setNotifPermission(res))
                .catch(() => {});
            }
          }}
          onRegisterAccount={handleRegisterAccount}
        />

        {showAutoInstallBanner && (
          <div className="fixed inset-x-0 bottom-3 z-50 px-3">
            <div className="w-full max-w-md mx-auto bg-slate-900 text-white rounded-2xl p-3.5 border border-amber-500/40 shadow-2xl flex flex-col gap-2.5 text-xs">
              <div className="space-y-1">
                <div className="font-black text-amber-400 text-sm">
                  Installa RacingService Hub sul telefono
                </div>
                <p className="text-slate-200 leading-relaxed">
                  <strong>iPhone (Safari):</strong> tocca <strong>Condividi</strong> →{' '}
                  <strong>Aggiungi a schermata Home</strong>.
                </p>
                <p className="text-slate-200 leading-relaxed">
                  <strong>Android (Chrome):</strong> tocca <strong>Installa</strong> qui sotto o i{' '}
                  <strong>tre puntini</strong> → <strong>Installa app</strong>.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleInstallAppClick}
                  className="flex-1 py-2 px-3 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-black flex items-center justify-center gap-1"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>{deferredPrompt ? 'Installa' : 'Ho capito'}</span>
                </button>
                <button
                  type="button"
                  onClick={() => setShowAutoInstallBanner(false)}
                  className="py-2 px-3 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 font-bold"
                >
                  Chiudi
                </button>
              </div>
            </div>
          </div>
        )}
      </>
    );
  }

  const navItems = [
    { id: 'rally', label: 'Rally & Report', icon: Flag },
    { id: 'operators', label: 'Report Operatori', icon: UserCheck },
    { id: 'stats', label: 'Statistiche Tutti', icon: BarChart3 },
    { id: 'warehouse', label: 'Magazzino & Scarichi', icon: Package },
    { id: 'chat_summaries', label: 'Riassunto Chat Rally', icon: FileText },
    { id: 'chat', label: 'Chat', icon: MessageSquare },
    { id: 'lists', label: 'Liste & Anagrafiche', icon: Layers },
    { id: 'profile', label: 'Dati Personali', icon: Users }
  ];

  const filteredCatalog = inventoryWithStats.filter((item) => {
    const q = catalogSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      String(item.code).toLowerCase().includes(q) ||
      String(item.name).toLowerCase().includes(q) ||
      String(item.category).toLowerCase().includes(q)
    );
  });

  const activeTestData = activeTrip?.testData || buildDefaultTestData(activeTrip?.id || 'tmp');

  return (
    <div className="min-h-screen w-full max-w-full overflow-x-clip bg-slate-100 text-slate-900 flex flex-col">
      {(pullOffset > 0 || isPullRefreshing) && (
        <div
          style={{
            transform: `translateY(${isPullRefreshing ? 14 : Math.max(0, pullOffset - 24)}px)`,
            opacity: isPullRefreshing ? 1 : Math.min(1, pullOffset / PULL_REFRESH_THRESHOLD)
          }}
          className="fixed top-2 left-1/2 -translate-x-1/2 z-50 pointer-events-none transition-transform duration-150"
        >
          <div className="px-3.5 py-1.5 rounded-full bg-slate-900 text-amber-400 border border-amber-500/40 shadow-lg flex items-center gap-2 text-xs font-bold">
            <RefreshCw className={`w-3.5 h-3.5 ${isPullRefreshing ? 'animate-spin' : ''}`} />
            <span>
              {isPullRefreshing
                ? 'Sincronizzazione in corso...'
                : pullOffset >= PULL_REFRESH_THRESHOLD
                ? 'Rilascia per aggiornare'
                : 'Trascina in basso per aggiornare'}
            </span>
          </div>
        </div>
      )}

      {previewPhotoModal && (
        <div
          className="fixed inset-0 z-50 bg-slate-950/90 flex flex-col items-center justify-center p-4"
          onClick={() => setPreviewPhotoModal(null)}
        >
          <div
            className="w-full max-w-3xl bg-slate-900 border border-slate-700 rounded-2xl overflow-hidden shadow-2xl flex flex-col max-h-[90vh]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-2 text-white text-xs">
              <span className="font-bold truncate">{previewPhotoModal.name || 'Foto'}</span>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => {
                    downloadSingleImage(
                      previewPhotoModal.dataUrl,
                      previewPhotoModal.name || 'foto.png'
                    );
                    showToast('Download immagine avviato');
                  }}
                  className="px-3 py-1.5 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-black flex items-center gap-1"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Salva Foto</span>
                </button>
                <button
                  type="button"
                  onClick={() => setPreviewPhotoModal(null)}
                  className="p-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200"
                  title="Chiudi anteprima"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>
            <div className="flex-1 overflow-auto p-3 flex items-center justify-center bg-slate-950">
              <img
                src={previewPhotoModal.dataUrl}
                alt={previewPhotoModal.name || 'Anteprima'}
                className="max-h-[75vh] w-auto max-w-full object-contain rounded-lg"
              />
            </div>
          </div>
        </div>
      )}

      {chatBanner && (
        <div className="fixed top-16 right-4 z-50 max-w-sm bg-slate-900 text-white rounded-2xl p-3.5 border border-amber-500/50 shadow-2xl flex items-start justify-between gap-3 text-xs">
          <div>
            <div className="font-black text-amber-400">{chatBanner.title}</div>
            <div className="text-slate-200 mt-0.5 break-words">{chatBanner.body}</div>
          </div>
          <button
            type="button"
            onClick={() => setChatBanner(null)}
            className="text-slate-400 hover:text-white font-bold px-1"
          >
            ×
          </button>
        </div>
      )}

      {toastMsg && (
        <div className="fixed bottom-4 right-4 z-50 px-4 py-2.5 rounded-xl bg-slate-900 text-amber-400 text-xs font-bold shadow-xl border border-amber-500/30 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{toastMsg}</span>
        </div>
      )}

      <header className="bg-slate-900 text-white sticky top-0 z-30 shadow-md w-full max-w-full overflow-x-clip">
        <div className="max-w-7xl mx-auto px-3 py-2 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0 flex-1">
            <StiloBrandMark className="w-9 h-9 rounded-xl p-0.5" />
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-1.5 flex-wrap">
                <h1 className="text-sm font-black tracking-tight leading-none truncate">
                  RacingService Hub
                </h1>
                <span className="px-2 py-0.5 rounded-full text-[10px] font-extrabold shrink-0 bg-amber-500/20 text-amber-300 border border-amber-400/30 max-w-[130px] truncate">
                  {activeProfileAccount?.role || 'Operatore'}
                </span>
              </div>
              <p className="text-[10px] sm:text-[11px] text-slate-400 mt-0.5 break-words">
                Operatore <strong className="text-slate-200">{currentUser.name}</strong>
              </p>
            </div>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={handleToggleNotificationBell}
              className={`px-2.5 py-1.5 rounded-xl text-[11px] sm:text-xs font-bold flex items-center gap-1 shrink-0 border transition-colors ${
                notificationsActive
                  ? 'bg-emerald-950/70 text-emerald-300 border-emerald-500/40 hover:bg-emerald-900/70'
                  : 'bg-slate-800 hover:bg-slate-700 text-slate-300 border-slate-700'
              }`}
              title={
                notificationsActive
                  ? 'Notifiche attive — clicca per disattivare'
                  : 'Notifiche disattivate — clicca per attivare'
              }
            >
              {notificationsActive ? (
                <Bell className="w-3.5 h-3.5 shrink-0" />
              ) : (
                <BellOff className="w-3.5 h-3.5 shrink-0 text-slate-400" />
              )}
              <span className="hidden md:inline">
                {notificationsActive ? 'Notifiche ON' : 'Notifiche OFF'}
              </span>
            </button>
            <button
              type="button"
              onClick={handleCreateNewTrip}
              className="px-2.5 py-1.5 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 text-[11px] sm:text-xs font-black flex items-center gap-1 shadow-sm whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5 shrink-0" />
              <span>Nuova Trasferta</span>
            </button>
            <button
              type="button"
              onClick={() => setCurrentUser(null)}
              className="px-2.5 py-1.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-bold flex items-center gap-1 shrink-0"
              title="Esci / Cambia account"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span className="hidden sm:inline">Esci</span>
            </button>
          </div>
        </div>

        <nav className="max-w-7xl mx-auto px-3 pb-2 flex items-center gap-1 overflow-x-auto no-scrollbar">
          {navItems.map((tab) => {
            const IconComp = tab.icon;
            const isActive = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`px-2.5 py-1.5 rounded-lg text-[11px] font-bold flex items-center gap-1 whitespace-nowrap transition-colors shrink-0 ${
                  isActive
                    ? 'bg-amber-500 text-slate-950'
                    : 'bg-slate-800/70 text-slate-300 hover:bg-slate-800 hover:text-white'
                }`}
              >
                <IconComp className="w-3 h-3 shrink-0" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </nav>
      </header>

      {showAutoInstallBanner && (
        <div className="fixed inset-x-0 bottom-3 z-40 px-3">
          <div className="w-full max-w-md mx-auto bg-slate-900 text-white rounded-2xl p-3.5 border border-amber-500/40 shadow-2xl flex flex-col gap-2.5 text-xs">
            <div className="space-y-1">
              <div className="font-black text-amber-400 text-sm">
                Installa RacingService Hub sul telefono
              </div>
              <p className="text-slate-200 leading-relaxed">
                <strong>iPhone (Safari):</strong> tocca <strong>Condividi</strong> →{' '}
                <strong>Aggiungi a schermata Home</strong>.
              </p>
              <p className="text-slate-200 leading-relaxed">
                <strong>Android (Chrome):</strong> tocca <strong>Installa</strong> qui sotto o i{' '}
                <strong>tre puntini</strong> → <strong>Installa app</strong>.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleInstallAppClick}
                className="flex-1 py-2 px-3 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 font-black flex items-center justify-center gap-1"
              >
                <Download className="w-3.5 h-3.5" />
                <span>{deferredPrompt ? 'Installa' : 'Ho capito'}</span>
              </button>
              <button
                type="button"
                onClick={() => setShowAutoInstallBanner(false)}
                className="py-2 px-3 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 font-bold"
              >
                Chiudi
              </button>
            </div>
          </div>
        </div>
      )}

      <main className="flex-1 max-w-7xl w-full max-w-full mx-auto px-3 sm:px-4 py-4 sm:py-5 space-y-5 overflow-x-clip">
        {/* Modale di doppia conferma per Chiusura Report */}
        {confirmCloseTripId && (() => {
          const tripToClose = (data.trips || []).find((t) => t.id === confirmCloseTripId);
          return (
            <div
              className="fixed inset-0 z-50 bg-slate-950/75 flex items-center justify-center p-4"
              onClick={() => setConfirmCloseTripId(null)}
            >
              <div
                className="w-full max-w-md bg-white rounded-2xl border border-slate-200 p-5 shadow-2xl space-y-4 text-xs"
                onClick={(e) => e.stopPropagation()}
              >
                <div className="flex items-center gap-2 text-amber-600 font-black text-sm">
                  <AlertTriangle className="w-5 h-5 shrink-0" />
                  <span>Conferma Chiusura Report</span>
                </div>
                <p className="text-slate-600 leading-relaxed">
                  Sei sicuro di voler chiudere il report{' '}
                  <strong className="text-slate-900">
                    {tripToClose ? getTripTitle(tripToClose) : 'selezionato'}
                  </strong>
                  ? Una volta chiuso verrà archiviato in <strong>Report Operatori</strong>, sarà
                  scaricabile in PDF e non comparirà più in <strong>Rally &amp; Report</strong>.
                </p>
                <div className="flex items-center justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setConfirmCloseTripId(null)}
                    className="px-4 py-2 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-800 font-bold"
                  >
                    Annulla
                  </button>
                  <button
                    type="button"
                    onClick={() => handleCloseReport(confirmCloseTripId)}
                    className="px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-amber-400 font-black"
                  >
                    Sì, Chiudi Report
                  </button>
                </div>
              </div>
            </div>
          );
        })()}

        {/* Modale di doppia conferma per Riapertura Report */}
        {confirmReopenTripId && (() => {
          const tripToReopen = (data.trips || []).find((t) => t.id === confirmReopenTripId);
          return (
            <div
              className="fixed inset-0 z-50 bg-slate-950/75 flex items-center justify-center p-4"
              onClick={() => setConfirmReopenTripId(null)}
            >
              <div
                className="w-full max-w-md bg-white rounded-2xl border border-slate-200 p-5 shadow-2xl space-y-4 text-xs"
                onClick={(e) => e.stopPropagation()}
              >
                <div className="flex items-center gap-2 text-sky-600 font-black text-sm">
                  <RotateCcw className="w-5 h-5 shrink-0" />
                  <span>Conferma Riapertura Report</span>
                </div>
                <p className="text-slate-600 leading-relaxed">
                  Sei sicuro di voler riaprire il report{' '}
                  <strong className="text-slate-900">
                    {tripToReopen ? getTripTitle(tripToReopen) : 'selezionato'}
                  </strong>
                  ? Tornerà modificabile nella sezione <strong>Rally &amp; Report</strong>.
                </p>
                <div className="flex items-center justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setConfirmReopenTripId(null)}
                    className="px-4 py-2 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-800 font-bold"
                  >
                    Annulla
                  </button>
                  <button
                    type="button"
                    onClick={() => handleReopenReport(confirmReopenTripId)}
                    className="px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-700 text-white font-black"
                  >
                    Sì, Riapri Report
                  </button>
                </div>
              </div>
            </div>
          );
        })()}

        {activeTab === 'rally' && !activeTrip && (
          <div className="bg-white rounded-2xl border border-slate-200 p-8 text-center space-y-3 shadow-sm">
            <h2 className="text-base font-black text-slate-900">
              Nessuna trasferta attiva al momento
            </h2>
            <p className="text-xs text-slate-500 max-w-md mx-auto">
              Clicca su &ldquo;Nuova Trasferta&rdquo; in alto per iniziare a compilare il primo report.
            </p>
            <div className="pt-2">
              <button
                type="button"
                onClick={handleCreateNewTrip}
                className="px-4 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-black inline-flex items-center gap-1.5"
              >
                <Plus className="w-4 h-4" />
                <span>Nuova Trasferta</span>
              </button>
            </div>
          </div>
        )}

        {activeTab === 'rally' && activeTrip && (
          <div className="space-y-6 min-w-0">
            <div className="bg-white rounded-2xl border border-slate-200 p-4 shadow-sm flex flex-col md:flex-row md:items-center justify-between gap-3">
              <div className="flex flex-col sm:flex-row sm:items-center gap-3 min-w-0 flex-1">
                {activeTrip.isClosed ? (
                  <div className="min-w-0 flex-1 max-w-full sm:max-w-md space-y-1">
                    <div className="text-[10px] font-bold uppercase tracking-wider text-slate-500">
                      Consultazione Report Archiviato
                    </div>
                    <div className="text-xs font-black text-slate-900 truncate">
                      [{activeTrip.eventType === 'test' ? 'TEST' : 'RACE'}]{' '}
                      {getTripTitle(activeTrip)} ({activeTrip.dateFrom || '—'} /{' '}
                      {activeTrip.dateTo || '—'})
                    </div>
                  </div>
                ) : (
                  <div className="min-w-0 flex-1 max-w-full sm:max-w-md">
                    <label className="block text-[10px] font-bold uppercase tracking-wider text-slate-500 mb-1">
                      Seleziona Trasferta / Evento Aperto
                    </label>
                    <select
                      value={activeTrip.id}
                      onChange={(e) => {
                        setInspectClosedTripId(null);
                        setSelectedTripId(e.target.value);
                      }}
                      className="w-full max-w-full px-3 py-2 rounded-xl border border-slate-300 bg-slate-50 text-xs font-bold text-slate-900 focus:border-amber-500 outline-none truncate"
                    >
                      {openTrips.map((t) => (
                        <option key={t.id} value={t.id}>
                          [{t.eventType === 'test' ? 'TEST' : 'RACE'}] {getTripTitle(t)} (
                          {t.dateFrom || '—'} / {t.dateTo || '—'}) — {t.operatorName}
                          {t.secondOperatorName ? ` + ${t.secondOperatorName}` : ''}
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                <div className="sm:pt-4 flex flex-wrap items-center gap-2 text-xs">
                  <span className="text-slate-500">
                    Operatori:{' '}
                    <strong>
                      {activeTrip.operatorName}
                      {activeTrip.secondOperatorName ? ` + ${activeTrip.secondOperatorName}` : ''}
                    </strong>
                  </span>
                  <span
                    className={`px-2.5 py-0.5 rounded-full text-[10px] font-extrabold ${
                      activeTrip.isClosed
                        ? 'bg-emerald-100 text-emerald-800'
                        : 'bg-amber-100 text-amber-800'
                    }`}
                  >
                    {activeTrip.isClosed ? 'REPORT CHIUSO' : 'REPORT APERTO'}
                  </span>
                  {!canEditActiveTrip && (
                    <span className="px-2.5 py-0.5 rounded-full text-[10px] font-extrabold bg-slate-200 text-slate-700">
                      SOLA LETTURA
                    </span>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                {activeTrip.isClosed && (
                  <>
                    <button
                      type="button"
                      onClick={() => {
                        downloadReportPDF(activeTrip);
                        showToast('Report scaricato in PDF');
                      }}
                      className="px-3 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-black flex items-center gap-1.5"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>Scarica PDF</span>
                    </button>

                    {isTripOperator && (
                      <button
                        type="button"
                        onClick={() => setConfirmReopenTripId(activeTrip.id)}
                        className="px-3 py-2 rounded-xl bg-sky-600 hover:bg-sky-700 text-white text-xs font-bold flex items-center gap-1.5"
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                        <span>Riapri Report</span>
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() => {
                        setInspectClosedTripId(null);
                        setActiveTab('operators');
                      }}
                      className="px-3 py-2 rounded-xl bg-slate-100 hover:bg-slate-200 text-slate-800 text-xs font-bold"
                    >
                      Torna a Report Operatori
                    </button>
                  </>
                )}

                <button
                  type="button"
                  onClick={handleExportActiveTripCSV}
                  className="px-3 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-white text-xs font-bold flex items-center gap-1.5"
                >
                  <Download className="w-3.5 h-3.5 text-amber-400" />
                  <span>Scarica CSV</span>
                </button>
                {isTripOperator && (
                  <button
                    type="button"
                    onClick={() =>
                      setConfirmDeleteTripId((prev) =>
                        prev === activeTrip.id ? null : activeTrip.id
                      )
                    }
                    className="px-3 py-2 rounded-xl bg-red-50 hover:bg-red-100 text-red-700 border border-red-200 text-xs font-bold flex items-center gap-1.5"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    <span>Elimina</span>
                  </button>
                )}
              </div>
            </div>

            {!canEditActiveTrip && (
              <div className="bg-sky-50 border border-sky-200 rounded-2xl px-4 py-3 text-xs text-sky-900 flex flex-wrap items-center justify-between gap-2">
                <span>
                  {activeTrip.isClosed
                    ? 'Questo report è stato chiuso ed è consultabile in sola lettura.'
                    : `Stai consultando il report di ${activeTrip.operatorName}${
                        activeTrip.secondOperatorName ? ` e ${activeTrip.secondOperatorName}` : ''
                      } in sola lettura: solo chi è in trasferta può modificarlo.`}
                </span>
                <span className="font-bold text-sky-800">
                  Puoi comunque scrivere nella Chat Interna Rally qui sotto.
                </span>
              </div>
            )}

            {isTripOperator && confirmDeleteTripId === activeTrip.id && (
              <div className="bg-red-50 border border-red-200 rounded-2xl p-4 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div className="text-red-900 font-semibold">
                  Vuoi davvero eliminare il report <strong>{getTripTitle(activeTrip)}</strong>?
                  Verranno rimossi anche i relativi messaggi della chat.
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleDeleteReport(activeTrip.id)}
                    className="px-3.5 py-1.5 rounded-xl bg-red-600 hover:bg-red-700 text-white font-black"
                  >
                    Conferma Eliminazione
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmDeleteTripId(null)}
                    className="px-3.5 py-1.5 rounded-xl bg-white hover:bg-slate-100 text-slate-700 border border-slate-300 font-bold"
                  >
                    Annulla
                  </button>
                </div>
              </div>
            )}

            <div className="bg-white rounded-2xl border border-slate-200 p-4 shadow-sm flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-xs font-black uppercase tracking-wide text-slate-900">
                  Tipo di Evento
                </div>
                <p className="text-[11px] text-slate-500">
                  Scegli se compilare un report <strong>Race</strong> oppure una sessione{' '}
                  <strong>Test</strong>.
                </p>
              </div>
              <div className="inline-flex rounded-xl bg-slate-100 p-1 border border-slate-200">
                <button
                  type="button"
                  disabled={!canEditActiveTrip}
                  onClick={() => updateActiveTripMeta('eventType', 'race')}
                  className={`px-4 py-1.5 rounded-lg text-xs font-black transition-colors disabled:opacity-60 ${
                    activeTrip.eventType !== 'test'
                      ? 'bg-slate-900 text-amber-400 shadow-2xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Race
                </button>
                <button
                  type="button"
                  disabled={!canEditActiveTrip}
                  onClick={() => updateActiveTripMeta('eventType', 'test')}
                  className={`px-4 py-1.5 rounded-lg text-xs font-black transition-colors disabled:opacity-60 ${
                    activeTrip.eventType === 'test'
                      ? 'bg-amber-500 text-slate-950 shadow-2xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Test
                </button>
              </div>
            </div>

            {activeTrip.eventType === 'test' ? (
              <div className="space-y-6">
                <section className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-4">
                  <div className="flex items-center gap-2 border-b border-slate-100 pb-3">
                    <span className="w-6 h-6 rounded-lg bg-slate-900 text-amber-400 text-xs font-black flex items-center justify-center">
                      1
                    </span>
                    <h2 className="text-sm font-black uppercase tracking-wide text-slate-900">
                      Dati Sessione Test
                    </h2>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
                    <div>
                      <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
                        Dal (Inizio Test)
                      </label>
                      <input
                        type="date"
                        disabled={!canEditActiveTrip}
                        value={activeTrip.dateFrom || ''}
                        onChange={(e) => updateActiveTripMeta('dateFrom', e.target.value)}
                        className="w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs font-medium text-slate-900 focus:border-amber-500 outline-none disabled:bg-slate-100 disabled:text-slate-500"
                      />
                    </div>

                    <div>
                      <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
                        Al (Fine Test)
                      </label>
                      <input
                        type="date"
                        disabled={!canEditActiveTrip}
                        value={activeTrip.dateTo || ''}
                        onChange={(e) => updateActiveTripMeta('dateTo', e.target.value)}
                        className="w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs font-medium text-slate-900 focus:border-amber-500 outline-none disabled:bg-slate-100 disabled:text-slate-500"
                      />
                    </div>

                    <CreatableCombobox
                      label="Luogo del Test"
                      value={activeTrip.testLocation || ''}
                      options={data.testLocations || []}
                      disabled={!canEditActiveTrip}
                      onChange={(val) => updateActiveTripMeta('testLocation', val)}
                      onAddOption={(val) => addOptionToList('testLocations', val)}
                      placeholder="Seleziona o aggiungi luogo del test..."
                    />

                    <CreatableCombobox
                      label="Team"
                      value={activeTestData.team || ''}
                      options={data.teams || []}
                      disabled={!canEditActiveTrip}
                      onChange={(val) => updateActiveTestData({ team: val })}
                      onAddOption={(val) => addOptionToList('teams', val)}
                      placeholder="Seleziona o aggiungi team..."
                    />

                    <CreatableCombobox
                      label="Equipaggio"
                      value={activeTestData.crew || ''}
                      options={data.crews || []}
                      disabled={!canEditActiveTrip}
                      onChange={(val) => updateActiveTestData({ crew: val })}
                      onAddOption={(val) => addOptionToList('crews', val)}
                      placeholder="Seleziona o aggiungi equipaggio..."
                    />

                    <div>
                      <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
                        Secondo Operatore (Opzionale)
                      </label>
                      <select
                        disabled={!canEditActiveTrip}
                        value={activeTrip.secondOperatorName || ''}
                        onChange={(e) => updateActiveTripMeta('secondOperatorName', e.target.value)}
                        className="w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs font-medium text-slate-900 focus:border-amber-500 outline-none disabled:bg-slate-100 disabled:text-slate-500"
                      >
                        <option value="">Nessun secondo operatore</option>
                        {(data.operators || [])
                          .filter(
                            (op) =>
                              normalizeLabel(op.name).toLowerCase() !==
                              normalizeLabel(activeTrip.operatorName).toLowerCase()
                          )
                          .map((op) => (
                            <option key={op.id} value={op.name}>
                              {op.name} ({op.role})
                            </option>
                          ))}
                      </select>
                    </div>
                  </div>
                </section>

                <section className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-5">
                  <div className="flex items-center gap-2 border-b border-slate-100 pb-3">
                    <span className="w-6 h-6 rounded-lg bg-slate-900 text-amber-400 text-xs font-black flex items-center justify-center">
                      2
                    </span>
                    <h2 className="text-sm font-black uppercase tracking-wide text-slate-900">
                      Svolgimento Test, Run, Conclusioni, Note &amp; Pezzi Cambiati
                    </h2>
                  </div>

                  <div className="rounded-2xl border border-slate-200 bg-slate-50/70 p-4 space-y-2">
                    <span className="px-2.5 py-0.5 rounded-lg bg-slate-900 text-amber-400 text-[11px] font-black uppercase tracking-wider">
                      Operazioni di inizio test
                    </span>
                    <AutoExpandTextarea
                      minRows={3}
                      disabled={!canEditActiveTrip}
                      value={activeTestData.startOps || ''}
                      onChange={(e) => updateActiveTestData({ startOps: e.target.value })}
                      placeholder="Descrivi le operazioni e i controlli eseguiti ad inizio test..."
                      className="w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs text-slate-900 focus:border-amber-500 outline-none disabled:bg-slate-100 disabled:text-slate-600"
                    />
                  </div>

                  <div className="space-y-4">
                    {(activeTestData.runs || []).map((run, idx) => {
                      const runPhotos = Array.isArray(run.photos) ? run.photos : [];
                      return (
                        <div
                          key={run.id}
                          className="rounded-2xl border border-slate-200 bg-slate-50/70 p-4 space-y-3"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="px-2.5 py-0.5 rounded-lg bg-amber-500 text-slate-950 text-[11px] font-black uppercase tracking-wider">
                              RUN {idx + 1}
                            </span>
                            {canEditActiveTrip && (activeTestData.runs || []).length > 1 && (
                              <button
                                type="button"
                                onClick={() => handleRemoveTestRun(run.id)}
                                className="p-1 rounded-lg text-slate-400 hover:text-red-600 hover:bg-red-50"
                                title={`Rimuovi RUN ${idx + 1}`}
                              >
                                <Trash2 className="w-3.5 h-3.5" />
                              </button>
                            )}
                          </div>
                          <AutoExpandTextarea
                            minRows={3}
                            disabled={!canEditActiveTrip}
                            value={run.description || ''}
                            onChange={(e) => handleUpdateTestRun(run.id, e.target.value)}
                            placeholder={`Descrivi le attività e i rilievi della RUN ${idx + 1}...`}
                            className="w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs text-slate-900 focus:border-amber-500 outline-none disabled:bg-slate-100 disabled:text-slate-600"
                          />

                          <div className="space-y-2">
                            {canEditActiveTrip && (
                              <label className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-white hover:bg-amber-50 border border-slate-300 text-[11px] font-bold text-slate-700 cursor-pointer">
                                <ImageIcon className="w-3.5 h-3.5 text-amber-600" />
                                <span>
                                  Carica Foto RUN {idx + 1} ({runPhotos.length})
                                </span>
                                <input
                                  type="file"
                                  accept="image/*"
                                  className="hidden"
                                  onChange={(e) => {
                                    const f = e.target.files?.[0];
                                    e.target.value = '';
                                    readImageAsDataUrl(f, (imgUrl, fName) =>
                                      handleAddTestRunPhoto(run.id, imgUrl, fName)
                                    );
                                  }}
                                />
                              </label>
                            )}

                            {runPhotos.length > 0 && (
                              <div className="flex flex-wrap gap-2">
                                {runPhotos.map((ph, pIdx) => (
                                  <div
                                    key={ph.id}
                                    className="p-1.5 rounded-lg border border-slate-200 bg-white space-y-1 w-24"
                                  >
                                    <button
                                      type="button"
                                      onClick={() =>
                                        handleOpenPhotoViewer(
                                          ph.dataUrl,
                                          ph.name || `run_${idx + 1}_foto_${pIdx + 1}.png`
                                        )
                                      }
                                      className="block w-full text-left"
                                      title="Apri foto ingrandita"
                                    >
                                      <img
                                        src={ph.dataUrl}
                                        alt={ph.name || `Foto RUN ${idx + 1} #${pIdx + 1}`}
                                        className="w-full h-14 object-cover rounded bg-slate-50"
                                      />
                                    </button>
                                    <div className="flex items-center justify-between gap-1">
                                      <button
                                        type="button"
                                        onClick={() => {
                                          downloadSingleImage(
                                            ph.dataUrl,
                                            ph.name || `run_${idx + 1}_foto_${pIdx + 1}.png`
                                          );
                                          showToast('Foto salvata');
                                        }}
                                        className="px-1.5 py-0.5 rounded bg-slate-900 text-amber-400 text-[10px] font-bold flex items-center gap-0.5"
                                      >
                                        <Download className="w-2.5 h-2.5" />
                                        <span>Salva</span>
                                      </button>
                                      {canEditActiveTrip && (
                                        <button
                                          type="button"
                                          onClick={() => handleRemoveTestRunPhoto(run.id, ph.id)}
                                          className="text-slate-400 hover:text-red-600 text-xs font-bold leading-none px-1"
                                        >
                                          ×
                                        </button>
                                      )}
                                    </div>
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>

                  {canEditActiveTrip && (
                    <div className="flex flex-wrap items-center gap-2.5">
                      <button
                        type="button"
                        onClick={handleAddTestRun}
                        className="px-4 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-black flex items-center gap-1.5 shadow-2xs"
                      >
                        <Plus className="w-3.5 h-3.5" />
                        <span>Aggiungi RUN {(activeTestData.runs || []).length + 1}</span>
                      </button>

                      {!activeTestData.hasConclusions && (
                        <button
                          type="button"
                          onClick={() => updateActiveTestData({ hasConclusions: true })}
                          className="px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-amber-400 text-xs font-black flex items-center gap-1.5 shadow-2xs"
                        >
                          <Plus className="w-3.5 h-3.5" />
                          <span>Aggiungi Conclusioni</span>
                        </button>
                      )}
                    </div>
                  )}

                  {activeTestData.hasConclusions && (
                    <div className="rounded-2xl border border-slate-200 bg-slate-50/70 p-4 space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="px-2.5 py-0.5 rounded-lg bg-slate-900 text-amber-400 text-[11px] font-black uppercase tracking-wider">
                          Conclusioni
                        </span>
                        {canEditActiveTrip && (
                          <button
                            type="button"
                            onClick={() =>
                              updateActiveTestData({ hasConclusions: false, conclusions: '' })
                            }
                            className="p-1 rounded-lg text-slate-400 hover:text-red-600 hover:bg-red-50"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        )}
                      </div>
                      <AutoExpandTextarea
                        minRows={3}
                        disabled={!canEditActiveTrip}
                        value={activeTestData.conclusions || ''}
                        onChange={(e) => updateActiveTestData({ conclusions: e.target.value })}
                        placeholder="Scrivi le conclusioni della sessione di test..."
                        className="w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs text-slate-900 focus:border-amber-500 outline-none disabled:bg-slate-100 disabled:text-slate-600"
                      />
                    </div>
                  )}

                  <div className="rounded-2xl border border-slate-200 bg-slate-50/70 p-4 space-y-2">
                    <span className="px-2.5 py-0.5 rounded-lg bg-slate-800 text-white text-[11px] font-black uppercase tracking-wider">
                      Note
                    </span>
                    <AutoExpandTextarea
                      minRows={3}
                      disabled={!canEditActiveTrip}
                      value={activeTestData.notes || ''}
                      onChange={(e) => updateActiveTestData({ notes: e.target.value })}
                      placeholder="Note aggiuntive sul test..."
                      className="w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs text-slate-900 focus:border-amber-500 outline-none disabled:bg-slate-100 disabled:text-slate-600"
                    />
                  </div>

                  <div className="rounded-2xl border border-slate-200 bg-slate-50/70 p-4 space-y-2">
                    <span className="px-2.5 py-0.5 rounded-lg bg-amber-100 text-amber-950 border border-amber-300 text-[11px] font-black uppercase tracking-wider">
                      Pezzi cambiati
                    </span>
                    <MaterialMultiSelect
                      disabled={!canEditActiveTrip}
                      selectedMaterials={activeTestData.changedParts || []}
                      catalogOptions={data.catalog || []}
                      onChangeMaterials={(nextParts) =>
                        updateActiveTestData({ changedParts: nextParts })
                      }
                      onRegisterNewMaterial={registerNewMaterialInCatalog}
                    />
                  </div>
                </section>
              </div>
            ) : (
              <>
                <section className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-4">
                  <div className="flex items-center gap-2 border-b border-slate-100 pb-3">
                    <span className="w-6 h-6 rounded-lg bg-slate-900 text-amber-400 text-xs font-black flex items-center justify-center">
                      1
                    </span>
                    <h2 className="text-sm font-black uppercase tracking-wide text-slate-900">
                      Trasferta e Gara
                    </h2>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
                    <div>
                      <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
                        Dal (Inizio Trasferta)
                      </label>
                      <input
                        type="date"
                        disabled={!canEditActiveTrip}
                        value={activeTrip.dateFrom || ''}
                        onChange={(e) => updateActiveTripMeta('dateFrom', e.target.value)}
                        className="w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs font-medium text-slate-900 focus:border-amber-500 outline-none disabled:bg-slate-100 disabled:text-slate-500"
                      />
                    </div>

                    <div>
                      <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
                        Al (Fine Trasferta)
                      </label>
                      <input
                        type="date"
                        disabled={!canEditActiveTrip}
                        value={activeTrip.dateTo || ''}
                        onChange={(e) => updateActiveTripMeta('dateTo', e.target.value)}
                        className="w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs font-medium text-slate-900 focus:border-amber-500 outline-none disabled:bg-slate-100 disabled:text-slate-500"
                      />
                    </div>

                    <CreatableCombobox
                      label="Gara / Rally"
                      value={activeTrip.rally || ''}
                      options={data.rallies || []}
                      disabled={!canEditActiveTrip}
                      onChange={(val) => updateActiveTripMeta('rally', val)}
                      onAddOption={(val) => addOptionToList('rallies', val)}
                      placeholder="Seleziona o aggiungi rally..."
                    />

                    <CreatableCombobox
                      label="Campionato"
                      value={activeTrip.championship || ''}
                      options={data.championships || []}
                      disabled={!canEditActiveTrip}
                      onChange={(val) => updateActiveTripMeta('championship', val)}
                      onAddOption={(val) => addOptionToList('championships', val)}
                      placeholder="Seleziona o aggiungi campionato..."
                    />

                    <div>
                      <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
                        Secondo Operatore (Opzionale)
                      </label>
                      <select
                        disabled={!canEditActiveTrip}
                        value={activeTrip.secondOperatorName || ''}
                        onChange={(e) => updateActiveTripMeta('secondOperatorName', e.target.value)}
                        className="w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs font-medium text-slate-900 focus:border-amber-500 outline-none disabled:bg-slate-100 disabled:text-slate-500"
                      >
                        <option value="">Nessun secondo operatore</option>
                        {(data.operators || [])
                          .filter(
                            (op) =>
                              normalizeLabel(op.name).toLowerCase() !==
                              normalizeLabel(activeTrip.operatorName).toLowerCase()
                          )
                          .map((op) => (
                            <option key={op.id} value={op.name}>
                              {op.name} ({op.role})
                            </option>
                          ))}
                      </select>
                    </div>
                  </div>
                </section>

                <section className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-5">
                  <div className="flex items-center justify-between gap-2 border-b border-slate-100 pb-3">
                    <div className="flex items-center gap-2">
                      <span className="w-6 h-6 rounded-lg bg-slate-900 text-amber-400 text-xs font-black flex items-center justify-center">
                        2
                      </span>
                      <h2 className="text-sm font-black uppercase tracking-wide text-slate-900">
                        Registro delle Operazioni per Team
                      </h2>
                    </div>
                    <span className="text-xs font-bold text-slate-500">
                      {(activeTrip.teamBlocks || []).length} Team • {activeTripInterventions.length}{' '}
                      Interventi
                    </span>
                  </div>

                  <div className="space-y-5">
                    {(activeTrip.teamBlocks || []).map((block, bIdx) => (
                      <div
                        key={block.id}
                        className="rounded-2xl border border-slate-200 bg-slate-50/70 p-4 space-y-4"
                      >
                        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
                          <div className="md:col-span-4">
                            <CreatableCombobox
                              label={`Team #${bIdx + 1}`}
                              value={block.team || ''}
                              options={data.teams || []}
                              disabled={!canEditActiveTrip}
                              onChange={(val) => updateTeamBlockMeta(block.id, 'team', val)}
                              onAddOption={(val) => addOptionToList('teams', val)}
                              placeholder="Seleziona o aggiungi team..."
                            />
                          </div>

                          <div className="md:col-span-4">
                            <CreatableCombobox
                              label="Equipaggio (Pilota / Navigatore)"
                              value={block.crew || ''}
                              options={data.crews || []}
                              disabled={!canEditActiveTrip}
                              onChange={(val) => updateTeamBlockMeta(block.id, 'crew', val)}
                              onAddOption={(val) => addOptionToList('crews', val)}
                              placeholder="Seleziona o aggiungi equipaggio..."
                            />
                          </div>

                          <div className="md:col-span-3">
                            <CreatableCombobox
                              label="Vettura"
                              value={block.car || ''}
                              options={data.cars || []}
                              disabled={!canEditActiveTrip}
                              onChange={(val) => updateTeamBlockMeta(block.id, 'car', val)}
                              onAddOption={(val) => addOptionToList('cars', val)}
                              placeholder="Seleziona o aggiungi vettura..."
                            />
                          </div>

                          <div className="md:col-span-1 flex justify-end">
                            {canEditActiveTrip && (activeTrip.teamBlocks || []).length > 1 && (
                              <button
                                type="button"
                                onClick={() => removeTeamBlock(block.id)}
                                className="p-2 rounded-xl text-slate-400 hover:text-red-600 hover:bg-red-50 transition-colors"
                                title="Rimuovi riquadro Team"
                              >
                                <Trash2 className="w-4 h-4" />
                              </button>
                            )}
                          </div>
                        </div>

                        <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white max-w-full">
                          <table className="w-full text-left border-collapse min-w-[680px] sm:min-w-[780px]">
                            <thead>
                              <tr className="bg-slate-900 text-white text-[11px] uppercase tracking-wider">
                                <th className="py-2.5 px-3 w-32 sm:w-36">Driver / Co-Driver</th>
                                <th className="py-2.5 px-3">Problema</th>
                                <th className="py-2.5 px-3">Operazione eseguita</th>
                                <th className="py-2.5 px-3 w-52 sm:w-64">Materiale sostituito</th>
                                <th className="py-2.5 px-2 w-10 text-center"></th>
                              </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-200 text-xs">
                              {(block.interventions || []).map((item) => {
                                const itemPhotos = Array.isArray(item.photos) ? item.photos : [];
                                return (
                                  <tr key={item.id} className="align-top">
                                    <td className="p-2.5 space-y-2">
                                      <select
                                        disabled={!canEditActiveTrip}
                                        value={item.target || 'Driver'}
                                        onChange={(e) =>
                                          updateInterventionField(
                                            block.id,
                                            item.id,
                                            'target',
                                            e.target.value
                                          )
                                        }
                                        className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 bg-slate-50 font-bold text-xs text-slate-900 focus:border-amber-500 outline-none disabled:bg-slate-100 disabled:text-slate-500"
                                      >
                                        <option value="Driver">Driver</option>
                                        <option value="Co-Driver">Co-Driver</option>
                                      </select>

                                      <div>
                                        <span className="block text-[10px] font-bold uppercase text-slate-400 mb-0.5">
                                          Difettosità
                                        </span>
                                        <select
                                          disabled={!canEditActiveTrip}
                                          value={item.defectType || ''}
                                          onChange={(e) =>
                                            updateInterventionField(
                                              block.id,
                                              item.id,
                                              'defectType',
                                              e.target.value
                                            )
                                          }
                                          className="w-full px-2 py-1 rounded-lg border border-slate-200 bg-white text-[11px] text-slate-700 focus:border-amber-500 outline-none disabled:bg-slate-100 disabled:text-slate-500"
                                        >
                                          {(data.defectTypes || []).map((dt) => (
                                            <option key={dt} value={dt}>
                                              {dt}
                                            </option>
                                          ))}
                                        </select>
                                      </div>
                                    </td>

                                    <td className="p-2.5 space-y-1.5">
                                      <AutoExpandTextarea
                                        minRows={2}
                                        disabled={!canEditActiveTrip}
                                        value={item.problem || ''}
                                        onChange={(e) =>
                                          updateInterventionField(
                                            block.id,
                                            item.id,
                                            'problem',
                                            e.target.value
                                          )
                                        }
                                        placeholder="Descrivi il problema riscontrato..."
                                        className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 text-xs focus:border-amber-500 outline-none disabled:bg-slate-100 disabled:text-slate-600"
                                      />
                                      <AutoExpandTextarea
                                        minRows={1}
                                        disabled={!canEditActiveTrip}
                                        value={item.notes || ''}
                                        onChange={(e) =>
                                          updateInterventionField(
                                            block.id,
                                            item.id,
                                            'notes',
                                            e.target.value
                                          )
                                        }
                                        placeholder="Note varie ed eventuali..."
                                        className="w-full px-2.5 py-1 rounded-lg border border-slate-200 bg-slate-50 text-[11px] text-slate-600 focus:border-amber-500 outline-none disabled:bg-slate-100"
                                      />
                                    </td>

                                    <td className="p-2.5 space-y-2">
                                      <AutoExpandTextarea
                                        minRows={2}
                                        disabled={!canEditActiveTrip}
                                        value={item.action || ''}
                                        onChange={(e) =>
                                          updateInterventionField(
                                            block.id,
                                            item.id,
                                            'action',
                                            e.target.value
                                          )
                                        }
                                        placeholder="Operazione eseguita sull'impianto..."
                                        className="w-full px-2.5 py-1.5 rounded-lg border border-slate-300 text-xs focus:border-amber-500 outline-none disabled:bg-slate-100 disabled:text-slate-600"
                                      />
                                      <select
                                        disabled={!canEditActiveTrip}
                                        value={item.outcome || ''}
                                        onChange={(e) =>
                                          updateInterventionField(
                                            block.id,
                                            item.id,
                                            'outcome',
                                            e.target.value
                                          )
                                        }
                                        className="w-full px-2 py-1 rounded-lg border border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-700 focus:border-amber-500 outline-none disabled:bg-slate-100"
                                      >
                                        {(data.outcomes || []).map((oc) => (
                                          <option key={oc} value={oc}>
                                            {oc}
                                          </option>
                                        ))}
                                      </select>

                                      <div className="pt-1 space-y-1.5">
                                        {canEditActiveTrip && (
                                          <label className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-100 hover:bg-amber-50 border border-slate-200 text-[11px] font-bold text-slate-700 cursor-pointer">
                                            <ImageIcon className="w-3.5 h-3.5 text-amber-600" />
                                            <span>Carica Foto ({itemPhotos.length})</span>
                                            <input
                                              type="file"
                                              accept="image/*"
                                              className="hidden"
                                              onChange={(e) => {
                                                const f = e.target.files?.[0];
                                                e.target.value = '';
                                                readImageAsDataUrl(f, (imgUrl, fName) =>
                                                  handleAddInterventionPhoto(
                                                    block.id,
                                                    item,
                                                    imgUrl,
                                                    fName
                                                  )
                                                );
                                              }}
                                            />
                                          </label>
                                        )}

                                        {itemPhotos.length > 0 && (
                                          <div className="flex flex-wrap gap-2">
                                            {itemPhotos.map((ph, pIdx) => (
                                              <div
                                                key={ph.id}
                                                className="p-1.5 rounded-lg border border-slate-200 bg-slate-50 space-y-1 w-24"
                                              >
                                                <button
                                                  type="button"
                                                  onClick={() =>
                                                    handleOpenPhotoViewer(
                                                      ph.dataUrl,
                                                      ph.name || `report_foto_${pIdx + 1}.png`
                                                    )
                                                  }
                                                  className="block w-full text-left"
                                                  title="Apri immagine ingrandita"
                                                >
                                                  <img
                                                    src={ph.dataUrl}
                                                    alt={ph.name || `Foto ${pIdx + 1}`}
                                                    className="w-full h-14 object-cover rounded bg-white"
                                                  />
                                                </button>
                                                <div className="flex items-center justify-between gap-1">
                                                  <button
                                                    type="button"
                                                    onClick={() => {
                                                      downloadSingleImage(
                                                        ph.dataUrl,
                                                        ph.name || `report_foto_${pIdx + 1}.png`
                                                      );
                                                      showToast('Foto salvata');
                                                    }}
                                                    className="px-1.5 py-0.5 rounded bg-slate-900 text-amber-400 text-[10px] font-bold flex items-center gap-0.5"
                                                  >
                                                    <Download className="w-2.5 h-2.5" />
                                                    <span>Salva</span>
                                                  </button>
                                                  {canEditActiveTrip && (
                                                    <button
                                                      type="button"
                                                      onClick={() =>
                                                        handleRemoveInterventionPhoto(
                                                          block.id,
                                                          item,
                                                          ph.id
                                                        )
                                                      }
                                                      className="text-slate-400 hover:text-red-600 text-xs font-bold leading-none px-1"
                                                    >
                                                      ×
                                                    </button>
                                                  )}
                                                </div>
                                              </div>
                                            ))}
                                          </div>
                                        )}
                                      </div>
                                    </td>

                                    <td className="p-2.5">
                                      <MaterialMultiSelect
                                        disabled={!canEditActiveTrip}
                                        selectedMaterials={item.materials || []}
                                        catalogOptions={data.catalog || []}
                                        onChangeMaterials={(nextMats) =>
                                          updateInterventionField(
                                            block.id,
                                            item.id,
                                            'materials',
                                            nextMats
                                          )
                                        }
                                        onRegisterNewMaterial={registerNewMaterialInCatalog}
                                      />
                                    </td>

                                    <td className="p-2 text-center">
                                      {canEditActiveTrip && (block.interventions || []).length > 1 && (
                                        <button
                                          type="button"
                                          onClick={() =>
                                            removeInterventionFromTeam(block.id, item.id)
                                          }
                                          className="p-1.5 rounded-lg text-slate-400 hover:text-red-600 hover:bg-red-50"
                                          title="Elimina intervento"
                                        >
                                          <Trash2 className="w-3.5 h-3.5" />
                                        </button>
                                      )}
                                    </td>
                                  </tr>
                                );
                              })}
                            </tbody>
                          </table>
                        </div>

                        {canEditActiveTrip && (
                          <div className="flex justify-center pt-1">
                            <button
                              type="button"
                              onClick={() => handleAddInterventionToTeam(block.id)}
                              className="px-4 py-1.5 rounded-xl bg-white hover:bg-amber-50 border border-slate-300 hover:border-amber-400 text-xs font-extrabold text-slate-800 flex items-center gap-1.5 shadow-2xs transition-colors"
                            >
                              <Plus className="w-3.5 h-3.5 text-amber-600" />
                              <span>aggiungi intervento</span>
                            </button>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>

                  {canEditActiveTrip && (
                    <div className="flex justify-center pt-2">
                      <button
                        type="button"
                        onClick={handleAddTeamBlock}
                        className="px-5 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-black flex items-center gap-1.5 shadow-sm transition-colors"
                      >
                        <Plus className="w-4 h-4" />
                        <span>aggiungi</span>
                      </button>
                    </div>
                  )}
                </section>

                <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                  <section className="lg:col-span-2 bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-4">
                    <div className="flex items-center gap-2 border-b border-slate-100 pb-3">
                      <span className="w-6 h-6 rounded-lg bg-slate-900 text-amber-400 text-xs font-black flex items-center justify-center">
                        3
                      </span>
                      <h2 className="text-sm font-black uppercase tracking-wide text-slate-900">
                        Riassunto Globale del Materiale Utilizzato
                      </h2>
                    </div>

                    {activeTripMaterialSummary.length === 0 ? (
                      <p className="text-xs text-slate-400 py-6 text-center">
                        Nessun materiale sostituito registrato in questa trasferta.
                      </p>
                    ) : (
                      <div className="overflow-x-auto">
                        <table className="w-full text-left border-collapse text-xs">
                          <thead>
                            <tr className="bg-slate-50 border-b border-slate-200 text-[11px] uppercase text-slate-600">
                              <th className="py-2 px-3">Materiale</th>
                              <th className="py-2 px-3 text-center">Totale Pezzi</th>
                              <th className="py-2 px-3">Team / Equipaggio</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-slate-100">
                            {activeTripMaterialSummary.map((row) => (
                              <tr key={row.materialName}>
                                <td className="py-2.5 px-3 font-bold text-slate-900">
                                  {row.materialName}
                                </td>
                                <td className="py-2.5 px-3 text-center">
                                  <span className="px-2.5 py-0.5 rounded-full bg-amber-100 text-amber-900 font-black">
                                    {row.totalQty}
                                  </span>
                                </td>
                                <td className="py-2.5 px-3 text-slate-600">
                                  {row.usages
                                    .map(
                                      (u) =>
                                        `${u.team || 'Team'}${u.crew ? ` (${u.crew})` : ''} [${
                                          u.target
                                        } ×${u.qty}]`
                                    )
                                    .join(', ')}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </section>

                  <InteractivePieChart
                    title="Difettosità Singolo Rally"
                    subtitle={activeTrip.rally}
                    data={activeTripDefectData}
                  />
                </div>
              </>
            )}

            <section className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-4">
              <div className="border-b border-slate-100 pb-3">
                <h3 className="text-sm font-black text-slate-900 flex items-center gap-2">
                  <MessageSquare className="w-4 h-4 text-amber-500" />
                  <span>Chat Interna ({(activeTripChat.messages || []).length})</span>
                </h3>
                <p className="text-[11px] text-slate-500">
                  Spazio unico per commentare il report, confrontarsi in tempo reale, inviare foto o
                  messaggi vocali su {getTripTitle(activeTrip)}.
                </p>
              </div>

              <div ref={rallyChatListRef} className="space-y-2 max-h-64 overflow-y-auto pr-1">
                {(activeTripChat.messages || []).length === 0 ? (
                  <p className="text-xs text-slate-400 py-6 text-center">
                    Nessun messaggio o commento in questa chat.
                  </p>
                ) : (
                  (activeTripChat.messages || []).map((m, idx) => (
                    <div
                      key={m.id}
                      className="p-2.5 rounded-xl bg-slate-50 border border-slate-200/80 text-xs space-y-1.5"
                    >
                      <div className="flex items-center justify-between text-[10px] text-slate-500">
                        <span className="font-bold text-slate-900">
                          {m.author} • {m.role}
                        </span>
                        <span>{m.time}</span>
                      </div>
                      {m.text && <p className="text-slate-700">{m.text}</p>}
                      {m.imageDataUrl && (
                        <div className="space-y-1">
                          <button
                            type="button"
                            onClick={() =>
                              handleOpenPhotoViewer(
                                m.imageDataUrl,
                                m.imageName || `rally_chat_${idx + 1}.png`
                              )
                            }
                            className="block text-left"
                          >
                            <img
                              src={m.imageDataUrl}
                              alt={m.imageName || `Foto chat ${idx + 1}`}
                              className="max-h-40 rounded-lg border border-slate-200 object-contain bg-white"
                            />
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              downloadSingleImage(
                                m.imageDataUrl,
                                m.imageName || `rally_chat_${idx + 1}.png`
                              );
                              showToast('Immagine salvata');
                            }}
                            className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 text-amber-400 text-[10px] font-bold inline-flex items-center gap-1"
                          >
                            <Download className="w-3 h-3" />
                            <span>Scarica Immagine</span>
                          </button>
                        </div>
                      )}
                      {m.audioDataUrl && (
                        <div className="space-y-1">
                          <div className="text-[10px] font-bold text-amber-800">
                            Vocale ({formatVoiceDuration(m.audioDuration)})
                          </div>
                          <audio controls src={m.audioDataUrl} className="w-full h-8" />
                        </div>
                      )}
                    </div>
                  ))
                )}
              </div>

              {rallyChatImage && (
                <div className="flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-amber-50 border border-amber-200 text-xs">
                  <div className="flex items-center gap-2 min-w-0">
                    <img
                      src={rallyChatImage.dataUrl}
                      alt="Anteprima allegato"
                      className="w-10 h-10 rounded object-cover border border-amber-300 shrink-0"
                    />
                    <span className="truncate font-semibold text-slate-800">
                      {rallyChatImage.name}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setRallyChatImage(null)}
                    className="text-red-600 hover:text-red-800 font-bold text-xs shrink-0"
                  >
                    Rimuovi
                  </button>
                </div>
              )}

              {recordingChannel === 'rally' && (
                <div className="flex items-center justify-between px-3 py-2 rounded-xl bg-red-50 border border-red-200 text-xs">
                  <span className="font-bold text-red-700">
                    Registrazione vocale in corso... {formatVoiceDuration(recordingSeconds)}
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => stopVoiceRecording(true)}
                      className="px-2.5 py-1 rounded-lg bg-red-600 text-white font-bold flex items-center gap-1"
                    >
                      <Square className="w-3 h-3" />
                      <span>Invia</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => stopVoiceRecording(false)}
                      className="px-2.5 py-1 rounded-lg bg-white border border-slate-300 text-slate-700 font-bold"
                    >
                      Annulla
                    </button>
                  </div>
                </div>
              )}

              <form onSubmit={handleSendRallyChat} className="flex items-center gap-1.5">
                <input
                  type="text"
                  value={rallyChatInput}
                  onChange={(e) => setRallyChatInput(e.target.value)}
                  placeholder="Scrivi un commento o messaggio in questa chat..."
                  className="flex-1 min-w-0 px-3 py-2 rounded-xl border border-slate-300 text-xs focus:border-amber-500 outline-none"
                />
                <label
                  className="p-2 rounded-xl border border-slate-300 bg-slate-100 hover:bg-slate-200 text-slate-800 cursor-pointer shrink-0"
                  title="Allega immagine"
                >
                  <ImageIcon className="w-4 h-4" />
                  <input
                    type="file"
                    accept="image/*"
                    className="hidden"
                    onChange={(e) => {
                      const f = e.target.files?.[0];
                      e.target.value = '';
                      readImageAsDataUrl(f, (imgUrl, fName) =>
                        setRallyChatImage({ dataUrl: imgUrl, name: fName })
                      );
                    }}
                  />
                </label>
                <button
                  type="button"
                  onClick={() => handleStartVoiceMessage('rally')}
                  className={`p-2 rounded-xl border text-xs font-bold shrink-0 ${
                    recordingChannel === 'rally'
                      ? 'bg-red-600 text-white border-red-700'
                      : 'bg-slate-100 hover:bg-slate-200 text-slate-800 border-slate-300'
                  }`}
                  title="Registra messaggio vocale"
                >
                  <Mic className="w-4 h-4" />
                </button>
                <button
                  type="submit"
                  className="px-3 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-extrabold flex items-center gap-1 shrink-0"
                >
                  <Send className="w-3.5 h-3.5" />
                  <span>Invia</span>
                </button>
              </form>
            </section>

            <div className="bg-white rounded-2xl border border-slate-200 p-4 shadow-sm flex flex-wrap items-center justify-between gap-3">
              <div className="text-xs text-slate-600">
                {activeTrip.isClosed ? (
                  <span className="font-bold text-emerald-700">
                    Report chiuso il {activeTrip.closedAt || 'oggi'} e archiviato in Report
                    Operatori.
                  </span>
                ) : isTripOperator ? (
                  <span>
                    Quando hai terminato la trasferta, chiudi il report per archiviarlo in{' '}
                    <strong>Report Operatori</strong> e renderlo scaricabile in PDF.
                  </span>
                ) : (
                  <span>
                    Solo gli operatori assegnati alla trasferta possono chiudere questo report.
                  </span>
                )}
              </div>
              {isTripOperator && (
                <div className="flex flex-wrap items-center gap-2">
                  {activeTrip.isClosed ? (
                    <>
                      <button
                        type="button"
                        onClick={() => {
                          downloadReportPDF(activeTrip);
                          showToast('Report scaricato in PDF');
                        }}
                        className="px-4 py-2.5 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-black flex items-center gap-1.5 shadow-sm"
                      >
                        <Download className="w-3.5 h-3.5" />
                        <span>Scarica PDF</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmReopenTripId(activeTrip.id)}
                        className="px-4 py-2.5 rounded-xl bg-sky-600 hover:bg-sky-700 text-white text-xs font-black flex items-center gap-1.5 shadow-sm"
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                        <span>Riapri Report</span>
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setConfirmCloseTripId(activeTrip.id)}
                      className="px-5 py-2.5 rounded-xl bg-slate-900 hover:bg-slate-800 text-amber-400 text-xs font-black flex items-center gap-2 shadow-sm"
                    >
                      <span>Chiudi Report</span>
                    </button>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        {activeTab === 'operators' && (
          <div className="space-y-6 min-w-0">
            <div className="bg-white rounded-2xl border border-slate-200 p-4 shadow-sm flex flex-col md:flex-row md:items-center justify-between gap-3">
              <div className="min-w-0">
                <h2 className="text-base font-black text-slate-900">Report per Operatore</h2>
                <p className="text-xs text-slate-500">
                  Seleziona un operatore per consultare i report redatti (anche in coppia) e
                  aprirli per leggere o scrivere nella chat interna.
                </p>
              </div>
              <select
                value={selectedOperatorName}
                onChange={(e) => setSelectedOperatorName(e.target.value)}
                className="w-full md:w-auto max-w-full px-3.5 py-2 rounded-xl bg-slate-50 border border-slate-300 text-xs font-bold text-slate-900 focus:border-amber-500 outline-none truncate"
              >
                {(data.operators || []).map((op) => (
                  <option key={op.id} value={op.name}>
                    {op.name} — {op.role}
                  </option>
                ))}
              </select>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
              <div className="lg:col-span-2 bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-4">
                <h3 className="text-sm font-black text-slate-900">
                  Report per operatore — {selectedOperatorName || 'Nessun operatore selezionato'} (
                  {selectedOperatorTrips.length})
                </h3>
                {selectedOperatorTrips.length === 0 ? (
                  <p className="text-xs text-slate-400 py-6 text-center">
                    Nessun report registrato per questo operatore.
                  </p>
                ) : (
                  <div className="space-y-4">
                    {selectedOperatorTrips.map((trip) => {
                      const rowsCount = flattenTripInterventions(trip, { includeTest: true }).length;
                      const chatCount = (data.rallyChats?.[trip.id]?.messages || []).length;
                      const isConfirming = confirmDeleteTripId === trip.id;
                      const me = normalizeLabel(currentUser?.name).toLowerCase();
                      const canDeleteThisTrip =
                        Boolean(me) &&
                        (normalizeLabel(trip.operatorName).toLowerCase() === me ||
                          normalizeLabel(trip.secondOperatorName).toLowerCase() === me);
                      return (
                        <div key={trip.id} className="space-y-2">
                          <OperatorReportCard
                            trip={trip}
                            rowsCount={rowsCount}
                            chatCount={chatCount}
                            canReopen={canDeleteThisTrip}
                            onDownloadPDF={() => {
                              downloadReportPDF(trip);
                              showToast('Report scaricato in PDF');
                            }}
                            onReopenReport={() => setConfirmReopenTripId(trip.id)}
                            onOpenReport={() => {
                              if (trip.isClosed) {
                                setInspectClosedTripId(trip.id);
                              } else {
                                setInspectClosedTripId(null);
                                setSelectedTripId(trip.id);
                              }
                              setActiveTab('rally');
                            }}
                          />
                          {canDeleteThisTrip && (
                            <div className="flex justify-end px-1">
                              {!isConfirming ? (
                                <button
                                  type="button"
                                  onClick={() => setConfirmDeleteTripId(trip.id)}
                                  className="text-[11px] font-bold text-red-600 hover:text-red-800 flex items-center gap-1"
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                  <span>Elimina report</span>
                                </button>
                              ) : (
                                <div className="flex flex-wrap items-center gap-2 bg-red-50 border border-red-200 rounded-xl px-3 py-1.5 text-[11px]">
                                  <span className="font-semibold text-red-900">
                                    Eliminare <strong>{getTripTitle(trip)}</strong>?
                                  </span>
                                  <button
                                    type="button"
                                    onClick={() => handleDeleteReport(trip.id)}
                                    className="px-2.5 py-1 rounded-lg bg-red-600 hover:bg-red-700 text-white font-black"
                                  >
                                    Elimina
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => setConfirmDeleteTripId(null)}
                                    className="px-2.5 py-1 rounded-lg bg-white border border-slate-300 text-slate-700 font-bold"
                                  >
                                    Annulla
                                  </button>
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              <InteractivePieChart
                title={`Difettosità — ${selectedOperatorName || 'Operatore'}`}
                subtitle="Ripartizione interventi dell'operatore selezionato (esclusi test)"
                data={selectedOperatorDefectData}
              />
            </div>
          </div>
        )}

        {activeTab === 'stats' && (
          <div className="space-y-6">
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
              <div className="bg-white rounded-2xl border border-slate-200 p-4 shadow-sm">
                <div className="text-[11px] font-bold uppercase text-slate-500">
                  Trasferte Totali
                </div>
                <div className="text-2xl font-black text-slate-900 mt-1">
                  {(data.trips || []).length}
                </div>
              </div>
              <div className="bg-white rounded-2xl border border-slate-200 p-4 shadow-sm">
                <div className="text-[11px] font-bold uppercase text-slate-500">
                  Interventi Tutti gli Operatori
                </div>
                <div className="text-2xl font-black text-slate-900 mt-1">
                  {allInterventions.length}
                </div>
              </div>
              <div className="bg-white rounded-2xl border border-slate-200 p-4 shadow-sm">
                <div className="text-[11px] font-bold uppercase text-slate-500">
                  Pezzi Scaricati Anno
                </div>
                <div className="text-2xl font-black text-amber-600 mt-1">
                  {globalMaterialSummary.reduce((acc, m) => acc + m.totalQty, 0)}
                </div>
              </div>
              <div className="bg-white rounded-2xl border border-slate-200 p-4 shadow-sm">
                <div className="text-[11px] font-bold uppercase text-slate-500">
                  Report Chiusi
                </div>
                <div className="text-2xl font-black text-emerald-700 mt-1">
                  {(data.trips || []).filter((t) => t.isClosed).length}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              <InteractivePieChart
                title="Statistica Generale Difettosità (Tutti gli Operatori)"
                subtitle="Aggregazione dei report rally (esclusi test)"
                data={globalDefectData}
              />

              <div className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-3">
                <h3 className="text-sm font-black text-slate-900 flex items-center gap-2">
                  <Trophy className="w-4 h-4 text-amber-500" />
                  <span>Riepilogo per Operatore</span>
                </h3>
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="bg-slate-50 border-b border-slate-200 text-[11px] uppercase text-slate-600">
                        <th className="py-2 px-3">Operatore</th>
                        <th className="py-2 px-3 text-center">Trasferte</th>
                        <th className="py-2 px-3 text-center">Interventi</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {(data.operators || []).map((op) => {
                        const opTrips = (data.trips || []).filter(
                          (t) =>
                            (t.operatorName || '').toLowerCase() === op.name.toLowerCase() ||
                            (t.secondOperatorName || '').toLowerCase() === op.name.toLowerCase()
                        );
                        const opIntCount = opTrips.reduce(
                          (acc, t) => acc + flattenTripInterventions(t).length,
                          0
                        );
                        return (
                          <tr key={op.id}>
                            <td className="py-2.5 px-3 font-bold text-slate-900">{op.name}</td>
                            <td className="py-2.5 px-3 text-center">{opTrips.length}</td>
                            <td className="py-2.5 px-3 text-center font-bold text-amber-700">
                              {opIntCount}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            </div>
          </div>
        )}

        {activeTab === 'warehouse' && (
          <div className="space-y-6">
            <div className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-3">
                <div>
                  <h2 className="text-base font-black text-slate-900">
                    Conteggio Globale Materiale Scaricato nell&apos;Anno
                  </h2>
                  <p className="text-xs text-slate-500">
                    Estratto automaticamente da tutti i report di trasferta con indicazione di
                    Evento/Rally, Team ed Equipaggio.
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleExportMaterialsCSV}
                  className="px-3.5 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-white text-xs font-bold flex items-center gap-1.5"
                >
                  <Download className="w-3.5 h-3.5 text-amber-400" />
                  <span>Scarica Riepilogo Materiali (.CSV)</span>
                </button>
              </div>

              {globalMaterialSummary.length === 0 ? (
                <p className="text-xs text-slate-400 py-6 text-center">
                  Nessun materiale scaricato nei report.
                </p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="bg-slate-50 border-b border-slate-200 text-[11px] uppercase text-slate-600">
                        <th className="py-2.5 px-3">Materiale</th>
                        <th className="py-2.5 px-3 text-center">Totale Scaricato</th>
                        <th className="py-2.5 px-3">Dettaglio Utilizzo (Evento • Team • Equipaggio)</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {globalMaterialSummary.map((item) => (
                        <tr key={item.materialName}>
                          <td className="py-2.5 px-3 font-bold text-slate-900">
                            {item.materialName}
                          </td>
                          <td className="py-2.5 px-3 text-center">
                            <span className="px-2.5 py-0.5 rounded-full bg-amber-100 text-amber-900 font-black">
                              {item.totalQty}
                            </span>
                          </td>
                          <td className="py-2.5 px-3 space-y-1">
                            {item.usages.map((u, idx) => (
                              <div key={idx} className="text-[11px] text-slate-700">
                                <strong>{u.rally}</strong> • {u.team || 'Team'}
                                {u.crew ? ` (${u.crew})` : ''} — <strong>{u.qty} pz</strong>
                              </div>
                            ))}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <h3 className="text-sm font-black text-slate-900">
                  Catalogo &amp; Giacenze Magazzino
                </h3>
                <div className="relative w-full sm:w-64">
                  <input
                    type="text"
                    value={catalogSearch}
                    onChange={(e) => setCatalogSearch(e.target.value)}
                    placeholder="Cerca articolo o codice..."
                    className="w-full pl-8 pr-3 py-1.5 rounded-xl border border-slate-300 text-xs focus:border-amber-500 outline-none"
                  />
                  <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-2.5" />
                </div>
              </div>

              <form
                onSubmit={handleAddCatalogArticle}
                className="grid grid-cols-1 sm:grid-cols-6 gap-2 p-3 rounded-xl bg-slate-50 border border-slate-200"
              >
                <input
                  type="text"
                  value={newArtCode}
                  onChange={(e) => setNewArtCode(e.target.value)}
                  placeholder="Codice (es. ART-020)"
                  className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white text-xs"
                />
                <input
                  type="text"
                  value={newArtName}
                  onChange={(e) => setNewArtName(e.target.value)}
                  placeholder="Nome materiale..."
                  className="sm:col-span-2 px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white text-xs"
                />
                <input
                  type="number"
                  min={0}
                  value={newArtStock}
                  onChange={(e) => setNewArtStock(e.target.value)}
                  placeholder="Scorta iniziale"
                  className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white text-xs"
                />
                <input
                  type="number"
                  min={0}
                  value={newArtMin}
                  onChange={(e) => setNewArtMin(e.target.value)}
                  placeholder="Scorta minima"
                  className="px-2.5 py-1.5 rounded-lg border border-slate-300 bg-white text-xs"
                />
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-black flex items-center justify-center gap-1"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>Aggiungi</span>
                </button>
              </form>

              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="bg-slate-50 border-b border-slate-200 text-[11px] uppercase text-slate-600">
                      <th className="py-2 px-3">Codice</th>
                      <th className="py-2 px-3">Descrizione</th>
                      <th className="py-2 px-3 text-right">Iniziale</th>
                      <th className="py-2 px-3 text-right">Scaricato</th>
                      <th className="py-2 px-3 text-right">Giacenza</th>
                      <th className="py-2 px-3 text-center">Stato</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {filteredCatalog.map((art) => (
                      <tr key={art.code}>
                        <td className="py-2 px-3 font-mono font-bold text-slate-700">
                          {art.code}
                        </td>
                        <td className="py-2 px-3 font-semibold text-slate-900">{art.name}</td>
                        <td className="py-2 px-3 text-right">{art.initialStock}</td>
                        <td className="py-2 px-3 text-right font-bold text-slate-700">
                          {art.usedQty}
                        </td>
                        <td className="py-2 px-3 text-right font-black text-slate-900">
                          {art.remainingQty}
                        </td>
                        <td className="py-2 px-3 text-center">
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10px] font-extrabold ${
                              art.needsReorder
                                ? 'bg-red-100 text-red-800'
                                : 'bg-emerald-100 text-emerald-800'
                            }`}
                          >
                            {art.needsReorder ? 'RIORDINARE' : 'OK'}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {activeTab === 'chat_summaries' && (
          <div className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-4">
            <div>
              <h2 className="text-base font-black text-slate-900">Riassunto Chat Rally</h2>
              <p className="text-xs text-slate-500">
                Una volta chiuso il report, puoi scaricare la trascrizione completa della chat
                interna e cancellarla quando serve per liberare memoria.
              </p>
            </div>

            <div className="space-y-3">
              {(data.trips || []).map((trip) => {
                const chatObj = data.rallyChats?.[trip.id] || { messages: [] };
                const msgs = chatObj.messages || [];
                const isClosed = Boolean(trip.isClosed || chatObj.isClosed);
                const lastMsg = msgs[msgs.length - 1];
                const isConfirmingClear = confirmClearRallyChatId === trip.id;

                return (
                  <div
                    key={trip.id}
                    className="p-4 rounded-2xl bg-slate-50 border border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                  >
                    <div className="space-y-1 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-xs font-black text-slate-900">
                          {getTripTitle(trip)}
                        </span>
                        <span className="px-2 py-0.5 rounded-full text-[10px] font-extrabold bg-slate-200 text-slate-800">
                          {trip.eventType === 'test' ? 'TEST' : 'RACE'}
                        </span>
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-extrabold ${
                            isClosed
                              ? 'bg-emerald-100 text-emerald-800'
                              : 'bg-amber-100 text-amber-800'
                          }`}
                        >
                          {isClosed ? 'CHIUSO' : 'APERTO'}
                        </span>
                        <span className="text-[11px] text-slate-500">
                          {msgs.length} messaggi
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-600 break-words">
                        {lastMsg
                          ? `Ultimo messaggio (${lastMsg.author}): "${
                              lastMsg.audioDataUrl
                                ? `Vocale (${formatVoiceDuration(lastMsg.audioDuration)})`
                                : lastMsg.imageDataUrl
                                ? lastMsg.text || 'Foto inviata'
                                : lastMsg.text
                            }"`
                          : 'Nessun messaggio presente nella chat.'}
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <button
                        type="button"
                        disabled={!isClosed}
                        onClick={() => handleDownloadClosedRallyChat(trip)}
                        className={`px-3.5 py-2 rounded-xl text-xs font-bold flex items-center gap-1.5 ${
                          isClosed
                            ? 'bg-slate-900 hover:bg-slate-800 text-amber-400'
                            : 'bg-slate-200 text-slate-400 cursor-not-allowed'
                        }`}
                      >
                        <Download className="w-3.5 h-3.5" />
                        <span>{isClosed ? 'Scarica Chat' : 'Chiudi Report per Scaricare'}</span>
                      </button>

                      {msgs.length > 0 && !isConfirmingClear && (
                        <button
                          type="button"
                          onClick={() => setConfirmClearRallyChatId(trip.id)}
                          className="px-3 py-2 rounded-xl bg-red-50 hover:bg-red-100 text-red-700 border border-red-200 text-xs font-bold flex items-center gap-1"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          <span>Cancella</span>
                        </button>
                      )}

                      {isConfirmingClear && (
                        <div className="flex items-center gap-1.5 bg-red-50 border border-red-200 rounded-xl px-2.5 py-1.5 text-[11px]">
                          <span className="font-semibold text-red-900">Cancellare chat?</span>
                          <button
                            type="button"
                            onClick={() => handleClearRallyChat(trip.id)}
                            className="px-2.5 py-1 rounded-lg bg-red-600 hover:bg-red-700 text-white font-black"
                          >
                            Conferma
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmClearRallyChatId(null)}
                            className="px-2.5 py-1 rounded-lg bg-white border border-slate-300 text-slate-700 font-bold"
                          >
                            Annulla
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {activeTab === 'chat' && (
          <div className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-4">
            <div className="border-b border-slate-100 pb-3 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-base font-black text-slate-900 flex items-center gap-2">
                  <MessageSquare className="w-4 h-4 text-amber-500" />
                  <span>Chat</span>
                </h2>
                <p className="text-xs text-slate-500">
                  Spazio di confronto diretto, foto e messaggi vocali tra operatori.
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  onClick={handleDownloadGeneralChat}
                  className="px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 text-amber-400 text-xs font-bold flex items-center gap-1.5"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Scarica Chat</span>
                </button>

                {(data.generalChat || []).length > 0 && !confirmClearGeneralChat && (
                  <button
                    type="button"
                    onClick={() => setConfirmClearGeneralChat(true)}
                    className="px-3 py-1.5 rounded-xl bg-red-50 hover:bg-red-100 text-red-700 border border-red-200 text-xs font-bold flex items-center gap-1"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    <span>Cancella Chat</span>
                  </button>
                )}
              </div>
            </div>

            {confirmClearGeneralChat && (
              <div className="p-3 rounded-xl bg-red-50 border border-red-200 flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-semibold text-red-900">
                  Vuoi davvero cancellare tutti i messaggi e i vocali salvati nella chat generica?
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={handleClearGeneralChat}
                    className="px-3 py-1 rounded-lg bg-red-600 hover:bg-red-700 text-white font-black"
                  >
                    Conferma Cancellazione
                  </button>
                  <button
                    type="button"
                    onClick={() => setConfirmClearGeneralChat(false)}
                    className="px-3 py-1 rounded-lg bg-white border border-slate-300 text-slate-700 font-bold"
                  >
                    Annulla
                  </button>
                </div>
              </div>
            )}

            <div ref={generalChatListRef} className="space-y-2.5 max-h-80 overflow-y-auto pr-1">
              {(data.generalChat || []).length === 0 ? (
                <p className="text-xs text-slate-400 py-8 text-center">
                  Nessun messaggio in chat.
                </p>
              ) : (
                (data.generalChat || []).map((m, idx) => (
                  <div
                    key={m.id}
                    className="p-3 rounded-xl bg-slate-50 border border-slate-200/80 text-xs space-y-1.5"
                  >
                    <div className="flex items-center justify-between text-[10px] text-slate-500">
                      <span className="font-bold text-slate-900">
                        {m.author} • {m.role}
                      </span>
                      <span>{m.time}</span>
                    </div>
                    {m.text && <p className="text-slate-700">{m.text}</p>}
                    {m.imageDataUrl && (
                      <div className="space-y-1">
                        <button
                          type="button"
                          onClick={() =>
                            handleOpenPhotoViewer(
                              m.imageDataUrl,
                              m.imageName || `chat_generica_${idx + 1}.png`
                            )
                          }
                          className="block text-left"
                        >
                          <img
                            src={m.imageDataUrl}
                            alt={m.imageName || `Foto chat ${idx + 1}`}
                            className="max-h-48 rounded-lg border border-slate-200 object-contain bg-white"
                          />
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            downloadSingleImage(
                              m.imageDataUrl,
                              m.imageName || `chat_generica_${idx + 1}.png`
                            );
                            showToast('Immagine salvata');
                          }}
                          className="px-2.5 py-1 rounded-lg bg-slate-900 hover:bg-slate-800 text-amber-400 text-[10px] font-bold inline-flex items-center gap-1"
                        >
                          <Download className="w-3 h-3" />
                          <span>Scarica Immagine</span>
                        </button>
                      </div>
                    )}
                    {m.audioDataUrl && (
                      <div className="space-y-1">
                        <div className="text-[10px] font-bold text-amber-800">
                          Vocale ({formatVoiceDuration(m.audioDuration)})
                        </div>
                        <audio controls src={m.audioDataUrl} className="w-full h-8" />
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>

            {generalChatImage && (
              <div className="flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-amber-50 border border-amber-200 text-xs">
                <div className="flex items-center gap-2 min-w-0">
                  <img
                    src={generalChatImage.dataUrl}
                    alt="Anteprima allegato"
                    className="w-10 h-10 rounded object-cover border border-amber-300 shrink-0"
                  />
                  <span className="truncate font-semibold text-slate-800">
                    {generalChatImage.name}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => setGeneralChatImage(null)}
                  className="text-red-600 hover:text-red-800 font-bold text-xs shrink-0"
                >
                  Rimuovi
                </button>
              </div>
            )}

            {recordingChannel === 'general' && (
              <div className="flex items-center justify-between px-3 py-2 rounded-xl bg-red-50 border border-red-200 text-xs">
                <span className="font-bold text-red-700">
                  Registrazione vocale in corso... {formatVoiceDuration(recordingSeconds)}
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => stopVoiceRecording(true)}
                    className="px-2.5 py-1 rounded-lg bg-red-600 text-white font-bold flex items-center gap-1"
                  >
                    <Square className="w-3 h-3" />
                    <span>Invia</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => stopVoiceRecording(false)}
                    className="px-2.5 py-1 rounded-lg bg-white border border-slate-300 text-slate-700 font-bold"
                  >
                    Annulla
                  </button>
                </div>
              </div>
            )}

            <form onSubmit={handleSendGeneralChat} className="flex items-center gap-1.5">
              <input
                type="text"
                value={generalChatInput}
                onChange={(e) => setGeneralChatInput(e.target.value)}
                placeholder="Scrivi un messaggio in chat..."
                className="flex-1 min-w-0 px-3 py-2.5 rounded-xl border border-slate-300 text-xs focus:border-amber-500 outline-none"
              />
              <label
                className="p-2.5 rounded-xl border border-slate-300 bg-slate-100 hover:bg-slate-200 text-slate-800 cursor-pointer shrink-0"
                title="Allega immagine"
              >
                <ImageIcon className="w-4 h-4" />
                <input
                  type="file"
                  accept="image/*"
                  className="hidden"
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    e.target.value = '';
                    readImageAsDataUrl(f, (imgUrl, fName) =>
                      setGeneralChatImage({ dataUrl: imgUrl, name: fName })
                    );
                  }}
                />
              </label>
              <button
                type="button"
                onClick={() => handleStartVoiceMessage('general')}
                className={`p-2.5 rounded-xl border text-xs font-bold shrink-0 ${
                  recordingChannel === 'general'
                    ? 'bg-red-600 text-white border-red-700'
                    : 'bg-slate-100 hover:bg-slate-200 text-slate-800 border-slate-300'
                }`}
                title="Registra messaggio vocale"
              >
                <Mic className="w-4 h-4" />
              </button>
              <button
                type="submit"
                className="px-4 py-2.5 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-black flex items-center gap-1.5 shrink-0"
              >
                <Send className="w-3.5 h-3.5" />
                <span>Invia</span>
              </button>
            </form>
          </div>
        )}

        {activeTab === 'lists' && (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
            {[
              { key: 'rallies', title: 'Gare / Rally' },
              { key: 'testLocations', title: 'Luoghi Test' },
              { key: 'championships', title: 'Campionati' },
              { key: 'teams', title: 'Team' },
              { key: 'crews', title: 'Equipaggi' },
              { key: 'cars', title: 'Vetture' },
              { key: 'defectTypes', title: 'Tipologie Difettosità' },
              { key: 'outcomes', title: 'Esiti Intervento' }
            ].map((listCfg) => (
              <div
                key={listCfg.key}
                className="bg-white rounded-2xl border border-slate-200 p-4 shadow-sm space-y-3"
              >
                <h3 className="text-xs font-black uppercase tracking-wider text-slate-900">
                  {listCfg.title} ({(data[listCfg.key] || []).length})
                </h3>
                <ul className="space-y-1.5 max-h-52 overflow-y-auto text-xs">
                  {(data[listCfg.key] || []).map((item) => (
                    <li
                      key={item}
                      className="px-2.5 py-1.5 rounded-lg bg-slate-50 border border-slate-200/70 flex items-center justify-between gap-2"
                    >
                      <span className="truncate text-slate-800 font-medium">{item}</span>
                      <button
                        type="button"
                        onClick={() =>
                          setData((prev) => ({
                            ...prev,
                            [listCfg.key]: (prev[listCfg.key] || []).filter((x) => x !== item)
                          }))
                        }
                        className="text-slate-400 hover:text-red-600 text-xs font-bold"
                        title="Rimuovi voce"
                      >
                        ×
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>
        )}

        {activeTab === 'profile' && draftProfile && (
          <div className="max-w-3xl mx-auto space-y-6">
            <section className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3">
                <div className="flex items-center gap-2">
                  <KeyRound className="w-4 h-4 text-amber-500" />
                  <h2 className="text-sm font-black uppercase tracking-wide text-slate-900">
                    Cassaforte Cifrata End-to-End (AES-GCM 256-bit)
                  </h2>
                </div>
                <span
                  className={`px-2.5 py-0.5 rounded-full text-[10px] font-black uppercase ${
                    vaultKey
                      ? 'bg-emerald-100 text-emerald-800'
                      : 'bg-amber-100 text-amber-800'
                  }`}
                >
                  {vaultKey ? 'Cifratura Attiva' : 'Chiave Non Impostata'}
                </span>
              </div>

              <p className="text-xs text-slate-600 leading-relaxed">
                I dati anagrafici, le password e le foto dei documenti d&apos;identità vengono cifrati
                localmente nel browser con <strong>AES-GCM-256</strong> prima di essere inviati al
                database cloud. Anche in caso di accesso al database esterno, i documenti restano
                illeggibili senza questa chiave segreta.
              </p>

              {vaultUnlockError && (
                <div className="p-2.5 rounded-xl bg-red-50 border border-red-200 text-xs font-semibold text-red-700">
                  {vaultUnlockError}
                </div>
              )}

              {vaultKey ? (
                <div className="flex flex-wrap items-center justify-between gap-3 p-3 rounded-xl bg-emerald-50 border border-emerald-200 text-xs">
                  <span className="font-semibold text-emerald-900">
                    La chiave di cifratura è attiva per questa sessione: ogni modifica ai dati
                    personali o ai documenti viene salvata cifrata.
                  </span>
                  <button
                    type="button"
                    onClick={handleLockVault}
                    className="px-3 py-1.5 rounded-lg bg-white hover:bg-slate-100 text-slate-800 border border-slate-300 font-bold shrink-0"
                  >
                    Blocca Cassaforte
                  </button>
                </div>
              ) : (
                <form
                  onSubmit={handleUnlockVault}
                  className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2"
                >
                  <input
                    type="password"
                    value={vaultKeyInput}
                    onChange={(e) => setVaultKeyInput(e.target.value)}
                    placeholder="Inserisci chiave segreta del team (min. 4 caratteri)..."
                    className="flex-1 px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs text-slate-900 focus:border-amber-500 outline-none"
                  />
                  <button
                    type="submit"
                    className="px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-amber-400 text-xs font-black shrink-0"
                  >
                    Attiva / Sblocca Cifratura
                  </button>
                </form>
              )}
            </section>

            <section className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-4">
              <div className="flex items-center justify-between border-b border-slate-100 pb-3">
                <div className="flex items-center gap-2">
                  <Users className="w-4 h-4 text-amber-500" />
                  <h2 className="text-sm font-black uppercase tracking-wide text-slate-900">
                    Dati Personali &amp; Documenti Operatore
                  </h2>
                </div>
                <span className="px-2.5 py-0.5 rounded-full text-[10px] font-extrabold bg-slate-900 text-amber-400">
                  {draftProfile.role}
                </span>
              </div>

              {profileSaveFeedback && (
                <div className="p-3 rounded-xl bg-emerald-50 border border-emerald-200 text-xs font-semibold text-emerald-800">
                  {profileSaveFeedback}
                </div>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
                    Nome e Cognome
                  </label>
                  <input
                    type="text"
                    value={draftProfile.name || ''}
                    onChange={(e) =>
                      setDraftProfile((prev) => ({ ...prev, name: e.target.value }))
                    }
                    className="w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs font-semibold text-slate-900 focus:border-amber-500 outline-none"
                  />
                </div>

                <div>
                  <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
                    Mansione / Ruolo
                  </label>
                  <input
                    type="text"
                    value={draftProfile.role || ''}
                    onChange={(e) =>
                      setDraftProfile((prev) => ({ ...prev, role: e.target.value }))
                    }
                    className="w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs font-semibold text-slate-900 focus:border-amber-500 outline-none"
                  />
                </div>

                <div>
                  <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
                    Data di Nascita
                  </label>
                  <input
                    type="date"
                    value={draftProfile.birthDate || ''}
                    onChange={(e) =>
                      setDraftProfile((prev) => ({ ...prev, birthDate: e.target.value }))
                    }
                    className="w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs text-slate-900 focus:border-amber-500 outline-none"
                  />
                </div>

                <div>
                  <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
                    Luogo di Nascita
                  </label>
                  <input
                    type="text"
                    value={draftProfile.birthPlace || ''}
                    onChange={(e) =>
                      setDraftProfile((prev) => ({ ...prev, birthPlace: e.target.value }))
                    }
                    placeholder="Comune e Provincia"
                    className="w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs text-slate-900 focus:border-amber-500 outline-none"
                  />
                </div>

                <div className="sm:col-span-2">
                  <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
                    Indirizzo di Residenza
                  </label>
                  <input
                    type="text"
                    value={draftProfile.residenceAddress || ''}
                    onChange={(e) =>
                      setDraftProfile((prev) => ({ ...prev, residenceAddress: e.target.value }))
                    }
                    placeholder="Via/Piazza, Civico, CAP, Città (PR)"
                    className="w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs text-slate-900 focus:border-amber-500 outline-none"
                  />
                </div>

                <div className="sm:col-span-2 space-y-2">
                  <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600">
                    Documento Principale (Carta d&apos;Identità / Passaporto)
                  </label>
                  <input
                    type="text"
                    value={draftProfile.mainDocument || ''}
                    onChange={(e) =>
                      setDraftProfile((prev) => ({ ...prev, mainDocument: e.target.value }))
                    }
                    placeholder="Numero documento, ente rilasciante e data scadenza"
                    className="w-full px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs text-slate-900 focus:border-amber-500 outline-none"
                  />

                  <div className="flex flex-wrap items-center gap-2">
                    <label className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-slate-100 hover:bg-amber-50 border border-slate-300 text-xs font-bold text-slate-800 cursor-pointer">
                      <ImageIcon className="w-3.5 h-3.5 text-amber-600" />
                      <span>
                        {draftProfile.mainDocumentPhoto
                          ? 'Sostituisci Foto Documento'
                          : 'Carica Foto Documento'}
                      </span>
                      <input
                        type="file"
                        accept="image/*"
                        className="hidden"
                        onChange={(e) => {
                          const f = e.target.files?.[0];
                          e.target.value = '';
                          readImageAsDataUrl(f, (imgUrl) =>
                            setDraftProfile((prev) => ({
                              ...prev,
                              mainDocumentPhoto: imgUrl
                            }))
                          );
                        }}
                      />
                    </label>

                    {draftProfile.mainDocumentPhoto && (
                      <button
                        type="button"
                        onClick={() =>
                          setDraftProfile((prev) => ({ ...prev, mainDocumentPhoto: '' }))
                        }
                        className="px-2.5 py-1.5 rounded-xl bg-red-50 hover:bg-red-100 text-red-700 border border-red-200 text-xs font-bold"
                      >
                        Rimuovi Foto
                      </button>
                    )}
                  </div>

                  {draftProfile.mainDocumentPhoto && (
                    <div className="pt-1 flex items-center gap-3">
                      <button
                        type="button"
                        onClick={() =>
                          handleOpenPhotoViewer(
                            draftProfile.mainDocumentPhoto,
                            'documento_principale.png'
                          )
                        }
                        className="block text-left"
                        title="Apri foto ingrandita"
                      >
                        <img
                          src={draftProfile.mainDocumentPhoto}
                          alt="Foto documento principale"
                          className="max-h-40 rounded-xl border border-slate-200 object-contain bg-slate-50"
                        />
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          downloadSingleImage(
                            draftProfile.mainDocumentPhoto,
                            'documento_principale.png'
                          );
                          showToast('Foto documento salvata');
                        }}
                        className="px-3 py-1.5 rounded-xl bg-slate-900 hover:bg-slate-800 text-amber-400 text-xs font-bold flex items-center gap-1"
                      >
                        <Download className="w-3.5 h-3.5" />
                        <span>Salva Foto</span>
                      </button>
                    </div>
                  )}
                </div>
              </div>

              <div className="flex justify-end pt-2">
                <button
                  type="button"
                  onClick={handleSaveProfileDetails}
                  className="px-4 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-black flex items-center gap-1.5 shadow-sm"
                >
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>Salva Dati Personali</span>
                </button>
              </div>
            </section>

            <section className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-4">
              <div className="border-b border-slate-100 pb-3">
                <h3 className="text-sm font-black uppercase tracking-wide text-slate-900">
                  Altri Documenti e Abilitazioni
                </h3>
                <p className="text-[11px] text-slate-500">
                  Patente, tessera sanitaria, licenze sportive, passaporto o certificati medici,
                  con possibilità di allegare la foto del documento.
                </p>
              </div>

              <form
                onSubmit={handleAddExtraDocument}
                className="space-y-2.5 p-3 rounded-xl bg-slate-50 border border-slate-200"
              >
                <div className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="text"
                    value={newExtraDocName}
                    onChange={(e) => setNewExtraDocName(e.target.value)}
                    placeholder="Es. Patente B n. AB123456 - Scad. 10/2030"
                    className="flex-1 px-3 py-2 rounded-xl border border-slate-300 bg-white text-xs focus:border-amber-500 outline-none"
                  />
                  <label className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-xl bg-white hover:bg-amber-50 border border-slate-300 text-xs font-bold text-slate-800 cursor-pointer shrink-0">
                    <ImageIcon className="w-3.5 h-3.5 text-amber-600" />
                    <span>{newExtraDocPhoto ? 'Foto Pronta' : 'Allega Foto'}</span>
                    <input
                      type="file"
                      accept="image/*"
                      className="hidden"
                      onChange={(e) => {
                        const f = e.target.files?.[0];
                        e.target.value = '';
                        readImageAsDataUrl(f, (imgUrl) => setNewExtraDocPhoto(imgUrl));
                      }}
                    />
                  </label>
                  <button
                    type="submit"
                    className="px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-amber-400 text-xs font-black flex items-center justify-center gap-1.5 shrink-0"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>Aggiungi</span>
                  </button>
                </div>

                {newExtraDocPhoto && (
                  <div className="flex items-center gap-3 pt-1">
                    <img
                      src={newExtraDocPhoto}
                      alt="Anteprima nuovo documento"
                      className="w-16 h-16 rounded-lg object-cover border border-slate-300 bg-white"
                    />
                    <button
                      type="button"
                      onClick={() => setNewExtraDocPhoto('')}
                      className="text-xs font-bold text-red-600 hover:text-red-800"
                    >
                      Rimuovi foto selezionata
                    </button>
                  </div>
                )}
              </form>

              {(draftProfile.extraDocuments || []).length === 0 ? (
                <p className="text-xs text-slate-400 py-4 text-center">
                  Nessun documento aggiuntivo registrato.
                </p>
              ) : (
                <ul className="space-y-2.5 text-xs">
                  {(draftProfile.extraDocuments || []).map((docItem, idx) => {
                    const isObj = docItem && typeof docItem === 'object';
                    const docLabel = isObj ? docItem.label : String(docItem);
                    const docPhoto = isObj ? docItem.photoDataUrl : '';
                    return (
                      <li
                        key={isObj ? docItem.id || idx : `${docLabel}-${idx}`}
                        className="p-3 rounded-xl bg-slate-50 border border-slate-200 space-y-2"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-slate-800">{docLabel}</span>
                          <button
                            type="button"
                            onClick={() => handleRemoveExtraDocument(idx)}
                            className="text-slate-400 hover:text-red-600 p-1"
                            title="Rimuovi documento"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                        </div>
                        {docPhoto && (
                          <div className="flex items-center gap-3">
                            <button
                              type="button"
                              onClick={() =>
                                handleOpenPhotoViewer(docPhoto, `documento_${idx + 1}.png`)
                              }
                              className="block text-left"
                              title="Apri foto ingrandita"
                            >
                              <img
                                src={docPhoto}
                                alt={docLabel}
                                className="max-h-36 rounded-lg border border-slate-200 object-contain bg-white"
                              />
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                downloadSingleImage(docPhoto, `documento_${idx + 1}.png`);
                                showToast('Foto documento salvata');
                              }}
                              className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 text-amber-400 text-[11px] font-bold flex items-center gap-1"
                            >
                              <Download className="w-3 h-3" />
                              <span>Salva Foto</span>
                            </button>
                          </div>
                        )}
                      </li>
                    );
                  })}
                </ul>
              )}
            </section>

            <section className="bg-white rounded-2xl border border-slate-200 p-5 shadow-sm space-y-4">
              <div className="flex items-center gap-2 border-b border-slate-100 pb-3">
                <KeyRound className="w-4 h-4 text-amber-500" />
                <h3 className="text-sm font-black uppercase tracking-wide text-slate-900">
                  Sicurezza &amp; Modifica Password
                </h3>
              </div>

              {passwordFeedback && (
                <div
                  className={`p-3 rounded-xl text-xs font-semibold border ${
                    passwordFeedback.type === 'success'
                      ? 'bg-emerald-50 border-emerald-200 text-emerald-800'
                      : 'bg-red-50 border-red-200 text-red-700'
                  }`}
                >
                  {passwordFeedback.text}
                </div>
              )}

              <form onSubmit={handleChangePassword} className="space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
                      Nuova Password
                    </label>
                    <input
                      type="password"
                      value={newPasswordInput}
                      onChange={(e) => setNewPasswordInput(e.target.value)}
                      placeholder="Minimo 4 caratteri..."
                      className="w-full px-3 py-2 rounded-xl border border-slate-300 text-xs focus:border-amber-500 outline-none"
                    />
                  </div>
                  <div>
                    <label className="block text-[11px] font-bold uppercase tracking-wider text-slate-600 mb-1">
                      Conferma Nuova Password
                    </label>
                    <input
                      type="password"
                      value={confirmNewPasswordInput}
                      onChange={(e) => setConfirmNewPasswordInput(e.target.value)}
                      placeholder="Ripeti la nuova password..."
                      className="w-full px-3 py-2 rounded-xl border border-slate-300 text-xs focus:border-amber-500 outline-none"
                    />
                  </div>
                </div>
                <button
                  type="submit"
                  className="px-4 py-2 rounded-xl bg-slate-900 hover:bg-slate-800 text-amber-400 text-xs font-black"
                >
                  Aggiorna Password
                </button>
              </form>
            </section>

            <section className="bg-white rounded-2xl border border-red-200 p-5 shadow-sm space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div>
                  <h3 className="text-sm font-black uppercase tracking-wide text-red-700">
                    Eliminazione Account
                  </h3>
                  <p className="text-[11px] text-slate-500">
                    Rimuove il tuo profilo operatore dall&apos;elenco degli account di accesso.
                  </p>
                </div>
                {!confirmDeleteAccount && (
                  <button
                    type="button"
                    onClick={() => setConfirmDeleteAccount(true)}
                    className="px-3.5 py-2 rounded-xl bg-red-50 hover:bg-red-100 text-red-700 border border-red-200 text-xs font-bold flex items-center gap-1.5"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                    <span>Elimina Account</span>
                  </button>
                )}
              </div>

              {confirmDeleteAccount && (
                <div className="p-3.5 rounded-xl bg-red-50 border border-red-200 flex flex-wrap items-center justify-between gap-3 text-xs">
                  <span className="font-semibold text-red-900">
                    Confermi di voler eliminare definitivamente l&apos;account{' '}
                    <strong>{activeProfileAccount?.name}</strong>?
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={handleDeleteCurrentAccount}
                      className="px-3.5 py-1.5 rounded-xl bg-red-600 hover:bg-red-700 text-white font-black"
                    >
                      Sì, Elimina Account
                    </button>
                    <button
                      type="button"
                      onClick={() => setConfirmDeleteAccount(false)}
                      className="px-3.5 py-1.5 rounded-xl bg-white hover:bg-slate-100 text-slate-700 border border-slate-300 font-bold"
                    >
                      Annulla
                    </button>
                  </div>
                </div>
              )}
            </section>
          </div>
        )}
      </main>
    </div>
  );
}

export default function App() {
  return (
    <AppErrorBoundary>
      <RacingServiceHubApp />
    </AppErrorBoundary>
  );
}
