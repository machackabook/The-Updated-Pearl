import { initializeApp } from 'firebase/app';
import {
  getAuth,
  signInWithPopup,
  GoogleAuthProvider,
  onAuthStateChanged,
  User,
} from 'firebase/auth';
import firebaseConfig from '../firebase-applet-config.json';
import { gaiaAuthSession } from './authSessionClient.ts';

export const DRIVE_SCOPES = [
  'https://www.googleapis.com/auth/drive.readonly',
  'https://www.googleapis.com/auth/drive.file',
  'https://www.googleapis.com/auth/drive',
  'https://www.googleapis.com/auth/documents',
  'https://www.googleapis.com/auth/documents.readonly',
  'https://www.googleapis.com/auth/meetings.space.created',
  'https://www.googleapis.com/auth/meetings.space.readonly',
  'https://www.googleapis.com/auth/meetings.space.settings',
  'https://www.googleapis.com/auth/spreadsheets',
  'https://www.googleapis.com/auth/spreadsheets.readonly',
  'https://www.googleapis.com/auth/gmail.readonly',
  'https://www.googleapis.com/auth/gmail.compose',
  'https://www.googleapis.com/auth/calendar.events',
  'https://www.googleapis.com/auth/calendar.readonly',
  'https://www.googleapis.com/auth/tasks',
  'https://www.googleapis.com/auth/presentations',
  'https://www.googleapis.com/auth/forms.body.readonly',
  'https://www.googleapis.com/auth/userinfo.profile',
  'https://www.googleapis.com/auth/userinfo.email',
] as const;

export interface DriveQuotaSnapshot {
  limitBytes: number | null;
  usageBytes: number;
  freeBytes: number | null;
  unlimitedDriveStorage: boolean;
  fitsFull384GiB: boolean;
  fitsLegacy192GiB: boolean;
  quotaKnown: boolean;
  email: string;
  displayName: string;
  checkedAt: string;
}

export function isMachackabookAccount(email: string, displayName = ''): boolean {
  const hay = `${email} ${displayName}`.toLowerCase();
  return hay.includes('machackabook');
}

export type ProviderKey = 'GEMINI' | 'IBM_GRANITE' | 'GPT' | 'KERNEL_LOCAL';

export interface ProviderSpec {
  key: ProviderKey;
  designation: string;
  packageName: string;
  models: string[];
  runtime: string;
  exactMarkers: string[];
}

export interface DrivePackageMatch {
  fileId: string;
  fileName: string;
  mimeType: string;
  modifiedTime: string;
  sizeBytes: number;
  sha256Checksum: string;
  providerKey: ProviderKey;
  matchedModel: string;
  matchedPackage: string;
  exactCaseMatch: boolean;
  matchReason: string;
  manifestSnippet: string;
}

export interface DriveScanResult {
  ok: boolean;
  filesScanned: number;
  matches: DrivePackageMatch[];
  error?: string;
}

export const PROVIDER_SPECS: Record<ProviderKey, ProviderSpec> = {
  GEMINI: {
    key: 'GEMINI',
    designation: 'AE.AI.GEMINI',
    packageName: '@google/genai',
    models: ['gemini-2.5-flash', 'gemini-2.5-pro', 'gemini-3-flash-preview', 'gemini-3.1-pro-preview'],
    runtime: 'GOOGLE_AI_SDK',
    exactMarkers: ['@google/genai', 'gemini-2.5-flash', 'gemini-2.5-pro', 'gemini-3-flash-preview', 'GEMINI'],
  },
  IBM_GRANITE: {
    key: 'IBM_GRANITE',
    designation: 'AE.AI.IBM.GRANITE',
    packageName: 'AE.AI.IBM.GRANITE',
    models: ['ibm/granite-4-h-small', 'ibm/granite-guardian', 'ibm/granite-embedding', 'ibm/granite-code'],
    runtime: 'WATSONX_AI',
    exactMarkers: ['AE.AI.IBM.GRANITE', 'IBM_GRANITE', 'GRANITE_REGISTRY', 'ibm/granite-4-h-small', 'WATSONX_AI'],
  },
  GPT: {
    key: 'GPT',
    designation: 'AE.AI.FEDERATION.GPT',
    packageName: 'AE.AI.FEDERATION',
    models: ['gpt-5', 'gpt-5-mini', 'gpt-4.1'],
    runtime: 'AE.AI.FEDERATION',
    exactMarkers: ['AE.AI.FEDERATION', 'gpt-5', 'gpt-5-mini', 'GPT'],
  },
  KERNEL_LOCAL: {
    key: 'KERNEL_LOCAL',
    designation: 'AE.SL6.DUALTRACE.4P',
    packageName: 'AE.SL6.DUALTRACE.4P',
    models: ['U(97152)', 'T=I_R∘D', 'kernel-lifetimes'],
    runtime: 'DETERMINISTIC_WEBGL_WASM',
    exactMarkers: ['AE.SL6.DUALTRACE.4P', 'U(97152)', 'kernel-lifetimes', 'KERNEL_LOCAL'],
  },
};

const app = initializeApp(firebaseConfig as Record<string, string>);
const auth = getAuth(app);

export interface UserSessionProfile {
  uid: string;
  email: string;
  displayName: string;
  photoURL?: string;
  accessToken: string;
  signedInAt: string;
  machackabookMatched?: boolean;
  quota?: DriveQuotaSnapshot | null;
}

const LOGICAL_384_GIB_BYTES = 49_152 * 8_388_608; // 412,316,860,416 B
const LOGICAL_192_GIB_BYTES = 24_576 * 8_388_608; // 206,158,430,208 B

// In-memory multi-user sessions cache ONLY — never persisted to localStorage or sessionStorage
const userSessions = new Map<string, UserSessionProfile>();
let activeUid: string | null = null;
let cachedAccessToken: string | null = null;
let currentUser: User | null = null;
let isSigningIn = false;
let lastAuthError: { code: string; message: string; isIframeBlock: boolean } | null = null;

function emitAuthState(): void {
  window.dispatchEvent(
    new CustomEvent('gaia-drive-auth-changed', {
      detail: getDriveBridgeState(),
    })
  );
}

export function getDriveAccessToken(): string | null {
  return cachedAccessToken;
}

export function getAllUserSessions(): UserSessionProfile[] {
  return Array.from(userSessions.values());
}

export function switchActiveUser(uid: string): boolean {
  const session = userSessions.get(uid);
  if (!session) return false;
  activeUid = uid;
  cachedAccessToken = session.accessToken;
  currentUser = (session as unknown as { user?: User }).user || currentUser;
  emitAuthState();
  return true;
}

export function removeUserSession(uid: string): void {
  userSessions.delete(uid);
  if (activeUid === uid) {
    const next = userSessions.values().next().value;
    if (next) {
      activeUid = next.uid;
      cachedAccessToken = next.accessToken;
      currentUser = (next as unknown as { user?: User }).user || null;
    } else {
      activeUid = null;
      cachedAccessToken = null;
      currentUser = null;
    }
  }
  emitAuthState();
}

export function getDriveBridgeState() {
  const sessions = getAllUserSessions();
  const activeSession = activeUid ? userSessions.get(activeUid) || null : null;
  const email = activeSession?.email || currentUser?.email || '';
  const displayName = activeSession?.displayName || currentUser?.displayName || '';
  const inIframe = typeof window !== 'undefined' && window.self !== window.top;
  return {
    signedIn: Boolean((currentUser || activeUid) && cachedAccessToken),
    hasFirebaseUser: Boolean(currentUser),
    hasToken: Boolean(cachedAccessToken),
    activeUid: activeUid || currentUser?.uid || '',
    email,
    displayName,
    photoURL: activeSession?.photoURL || currentUser?.photoURL || '',
    machackabookDetected: isMachackabookAccount(email, displayName),
    quota: activeSession?.quota || null,
    sessions,
    totalUsers: sessions.length,
    scopes: [...DRIVE_SCOPES],
    inIframe,
    lastAuthError,
  };
}

export async function fetchDriveQuotaAndProfile(tokenOverride?: string): Promise<DriveQuotaSnapshot | null> {
  const token = tokenOverride || cachedAccessToken;
  if (!token) return null;
  try {
    const res = await fetch(
      'https://www.googleapis.com/drive/v3/about?fields=storageQuota,user(emailAddress,displayName)',
      { headers: { Authorization: `Bearer ${token}` } }
    );
    if (!res.ok) return null;
    const data = (await res.json()) as {
      storageQuota?: { limit?: string; usage?: string; usageInDrive?: string };
      user?: { emailAddress?: string; displayName?: string };
    };
    const sq = data.storageQuota || {};
    const limitParsed = sq.limit !== undefined ? Number(sq.limit) : NaN;
    const usageParsed = Number(sq.usage ?? sq.usageInDrive ?? 0);
    const unlimitedDriveStorage = sq.limit === undefined || !Number.isFinite(limitParsed) || limitParsed <= 0;
    const limitBytes = unlimitedDriveStorage ? null : limitParsed;
    const usageBytes = Number.isFinite(usageParsed) ? usageParsed : 0;
    const freeBytes = limitBytes !== null ? Math.max(0, limitBytes - usageBytes) : null;
    const email = String(data.user?.emailAddress || currentUser?.email || '');
    const displayName = String(data.user?.displayName || currentUser?.displayName || email);

    const snapshot: DriveQuotaSnapshot = {
      limitBytes,
      usageBytes,
      freeBytes,
      unlimitedDriveStorage,
      fitsFull384GiB: unlimitedDriveStorage || (freeBytes !== null && freeBytes >= LOGICAL_384_GIB_BYTES),
      fitsLegacy192GiB: unlimitedDriveStorage || (freeBytes !== null && freeBytes >= LOGICAL_192_GIB_BYTES),
      quotaKnown: true,
      email,
      displayName,
      checkedAt: new Date().toISOString(),
    };

    if (activeUid && userSessions.has(activeUid)) {
      const sess = userSessions.get(activeUid)!;
      sess.quota = snapshot;
      sess.machackabookMatched = isMachackabookAccount(email, displayName);
    }
    emitAuthState();
    return snapshot;
  } catch {
    return null;
  }
}

export function initGaiaDriveBridge(): () => void {
  const unsub = onAuthStateChanged(auth, (user) => {
    if (!user) {
      if (userSessions.size === 0) {
        cachedAccessToken = null;
        currentUser = null;
        activeUid = null;
      }
    } else {
      currentUser = user;
    }
    emitAuthState();
  });

  const bridgeApi = {
    SCOPES: [...DRIVE_SCOPES],
    PROVIDER_SPECS,
    getState: getDriveBridgeState,
    getAllSessions: getAllUserSessions,
    switchUser: switchActiveUser,
    removeUser: removeUserSession,
    signIn: googleDriveSignIn,
    connectWithDirectAccessToken,
    signOut: googleDriveSignOut,
    signOutAll: googleDriveSignOutAll,
    promptWorkspaceCapabilitiesUpgrade,
    fetchDriveQuotaAndProfile,
    isMachackabookAccount,
    scanExactProviderPackages,
    deepCrawlGoogleDrive,
    scoreArtifactSignal,
    extractCompactCodeBlocks,
  };
  const win = window as unknown as Record<string, unknown>;
  win.__gaiaDriveBridge = bridgeApi;
  win.GaiaDriveBridge = bridgeApi;

  emitAuthState();
  return unsub;
}

function explainPopupAuthError(err: unknown): { code: string; message: string; isIframeBlock: boolean } {
  const code = String((err as { code?: string })?.code || 'auth/popup-error');
  const rawMsg = err instanceof Error ? err.message : String(err);
  const inIframe = typeof window !== 'undefined' && window.self !== window.top;
  if (code === 'auth/unauthorized-domain') {
    return {
      code,
      isIframeBlock: true,
      message: `Domain "${window.location.hostname}" is not authorized for Firebase popup inside this embedded host. Add "${window.location.hostname}" to Firebase Auth -> Authorized Domains, OR click "Open in Top-Level Tab", OR use Direct OAuth Access Token below.`,
    };
  }
  if (code === 'auth/popup-blocked' || code === 'auth/operation-not-supported-in-this-environment' || (inIframe && code === 'auth/popup-closed-by-user')) {
    return {
      code,
      isIframeBlock: true,
      message: `Embedded browser blocked Google Sign-In popup (${code}). Click "Open in Top-Level Tab" to sign in outside the iframe, or connect via a temporary OAuth Access Token in memory below.`,
    };
  }
  return { code, isIframeBlock: inIframe, message: rawMsg || `Google Sign-In failed (${code}).` };
}

export async function connectWithDirectAccessToken(rawToken: string) {
  const accessToken = String(rawToken || '').trim();
  if (accessToken.length < 16 || accessToken.length > 4096) {
    throw new Error('Paste a valid Google OAuth2 access token (ya29...).');
  }
  lastAuthError = null;
  const quota = await fetchDriveQuotaAndProfile(accessToken);
  if (!quota || !quota.email) {
    throw new Error('Token rejected by Google Drive API (/drive/v3/about). Confirm drive scope is granted.');
  }
  const uid = `oauth:${quota.email}`;
  const session: UserSessionProfile = {
    uid,
    email: quota.email,
    displayName: quota.displayName || quota.email,
    accessToken,
    signedInAt: new Date().toISOString(),
    machackabookMatched: isMachackabookAccount(quota.email, quota.displayName),
    quota,
  };
  userSessions.set(uid, session);
  activeUid = uid;
  cachedAccessToken = accessToken;
  try {
    await gaiaAuthSession.authenticateWithGoogleToken(accessToken);
  } catch {
    // Non-fatal if /ai auth check unavailable; Drive session stays active in memory
  }
  emitAuthState();
  return getDriveBridgeState();
}

export async function googleDriveSignIn(loginHint?: string) {
  isSigningIn = true;
  lastAuthError = null;
  try {
    const activeProvider = new GoogleAuthProvider();
    DRIVE_SCOPES.forEach((scope) => activeProvider.addScope(scope));
    const params: Record<string, string> = {
      prompt: 'select_account',
      include_granted_scopes: 'true',
    };
    if (loginHint && loginHint.trim()) {
      params.login_hint = loginHint.trim();
    }
    activeProvider.setCustomParameters(params);

    const result = await signInWithPopup(auth, activeProvider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    if (!credential?.accessToken) {
      throw new Error('Google Workspace access token was not returned. Retry Sign in with Google.');
    }
    const email = result.user.email || 'unknown@google.com';
    const displayName = result.user.displayName || email;
    const session: UserSessionProfile = {
      uid: result.user.uid,
      email,
      displayName,
      photoURL: result.user.photoURL || undefined,
      accessToken: credential.accessToken,
      signedInAt: new Date().toISOString(),
      machackabookMatched: isMachackabookAccount(email, displayName),
      quota: null,
    };
    (session as unknown as Record<string, unknown>).user = result.user;
    userSessions.set(session.uid, session);
    activeUid = session.uid;
    currentUser = result.user;
    cachedAccessToken = credential.accessToken;
    try {
      await gaiaAuthSession.authenticateWithGoogleToken(credential.accessToken);
    } catch {
      // Non-fatal
    }
    emitAuthState();
    await fetchDriveQuotaAndProfile(credential.accessToken);
    return getDriveBridgeState();
  } catch (err) {
    lastAuthError = explainPopupAuthError(err);
    emitAuthState();
    throw new Error(lastAuthError.message);
  } finally {
    isSigningIn = false;
  }
}

export async function promptWorkspaceCapabilitiesUpgrade(loginHint?: string) {
  isSigningIn = true;
  try {
    const upgradeProvider = new GoogleAuthProvider();
    DRIVE_SCOPES.forEach((scope) => upgradeProvider.addScope(scope));
    const activeHint = loginHint || currentUser?.email || '';
    const params: Record<string, string> = {
      prompt: 'consent select_account',
      include_granted_scopes: 'true',
    };
    if (activeHint) params.login_hint = activeHint;
    upgradeProvider.setCustomParameters(params);

    const result = await signInWithPopup(auth, upgradeProvider);
    const credential = GoogleAuthProvider.credentialFromResult(result);
    if (!credential?.accessToken) {
      throw new Error('Google Workspace upgrade token was not returned.');
    }
    const email = result.user.email || activeHint || 'unknown@google.com';
    const displayName = result.user.displayName || email;
    const session: UserSessionProfile = {
      uid: result.user.uid,
      email,
      displayName,
      photoURL: result.user.photoURL || undefined,
      accessToken: credential.accessToken,
      signedInAt: new Date().toISOString(),
      machackabookMatched: isMachackabookAccount(email, displayName),
      quota: null,
    };
    (session as unknown as Record<string, unknown>).user = result.user;
    userSessions.set(session.uid, session);
    activeUid = session.uid;
    currentUser = result.user;
    cachedAccessToken = credential.accessToken;
    try {
      await gaiaAuthSession.authenticateWithGoogleToken(credential.accessToken);
    } catch {
      // Non-fatal
    }
    emitAuthState();
    await fetchDriveQuotaAndProfile(credential.accessToken);
    return getDriveBridgeState();
  } catch (err) {
    lastAuthError = explainPopupAuthError(err);
    emitAuthState();
    throw new Error(lastAuthError.message);
  } finally {
    isSigningIn = false;
  }
}

export async function googleDriveSignOut() {
  if (activeUid) {
    removeUserSession(activeUid);
  } else {
    await googleDriveSignOutAll();
  }
}

export async function googleDriveSignOutAll() {
  await auth.signOut();
  userSessions.clear();
  activeUid = null;
  cachedAccessToken = null;
  currentUser = null;
  emitAuthState();
}

function matchFileAgainstSpecs(
  fileName: string,
  description: string,
  bodyText: string,
  filterProvider: ProviderKey | 'ALL'
): { spec: ProviderSpec; model: string; exactCaseMatch: boolean; reason: string } | null {
  const specsToCheck =
    filterProvider === 'ALL'
      ? Object.values(PROVIDER_SPECS)
      : [PROVIDER_SPECS[filterProvider]].filter(Boolean);

  const combined = `${fileName}\n${description}\n${bodyText}`;

  for (const spec of specsToCheck) {
    // 1. Exact case-sensitive match against declared packageName / models / markers
    if (combined.includes(spec.packageName)) {
      return {
        spec,
        model: spec.models[0],
        exactCaseMatch: true,
        reason: `Exact package match: ${spec.packageName}`,
      };
    }
    for (const model of spec.models) {
      if (combined.includes(model)) {
        return {
          spec,
          model,
          exactCaseMatch: true,
          reason: `Exact model identifier match: ${model}`,
        };
      }
    }
    for (const marker of spec.exactMarkers) {
      if (combined.includes(marker)) {
        return {
          spec,
          model: spec.models[0],
          exactCaseMatch: true,
          reason: `Exact marker match: ${marker}`,
        };
      }
    }
  }
  return null;
}

export async function scanExactProviderPackages(
  filterProvider: ProviderKey | 'ALL' = 'ALL'
): Promise<DriveScanResult> {
  if (!cachedAccessToken) {
    return {
      ok: false,
      filesScanned: 0,
      matches: [],
      error: 'Sign in with Google required to query Google Drive.',
    };
  }

  try {
    const params = new URLSearchParams({
      q: 'trashed = false',
      pageSize: '100',
      fields: 'files(id,name,mimeType,modifiedTime,size,sha256Checksum,description)',
    });
    const listRes = await fetch(
      `https://www.googleapis.com/drive/v3/files?${params.toString()}`,
      {
        headers: {
          Authorization: `Bearer ${cachedAccessToken}`,
        },
      }
    );

    if (listRes.status === 401 || listRes.status === 403) {
      cachedAccessToken = null;
      emitAuthState();
      return {
        ok: false,
        filesScanned: 0,
        matches: [],
        error: 'Drive session expired or permission denied. Please Sign in with Google again.',
      };
    }

    if (!listRes.ok) {
      throw new Error(`Drive API HTTP ${listRes.status}`);
    }

    const json = await listRes.json();
    const files: Array<Record<string, string>> = Array.isArray(json.files) ? json.files : [];
    const matches: DrivePackageMatch[] = [];

    // Inspect metadata + selectively fetch small manifest text/json/xml files for exact package verification
    let contentReads = 0;
    for (const f of files) {
      const name = String(f.name || '');
      const mime = String(f.mimeType || '');
      const desc = String(f.description || '');
      const sizeBytes = Number(f.size || 0);

      let bodyText = '';
      const isReadableManifest =
        (mime.includes('json') ||
          mime.includes('text') ||
          mime.includes('xml') ||
          /\.(json|txt|xml|yaml|yml|md)$/i.test(name)) &&
        sizeBytes > 0 &&
        sizeBytes <= 262144;

      if (isReadableManifest && contentReads < 12) {
        contentReads++;
        try {
          const mediaRes = await fetch(
            `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(f.id)}?alt=media`,
            {
              headers: {
                Authorization: `Bearer ${cachedAccessToken}`,
              },
            }
          );
          if (mediaRes.ok) {
            bodyText = (await mediaRes.text()).slice(0, 16384);
          }
        } catch {
          // Ignore unreadable individual blob
        }
      }

      const hit = matchFileAgainstSpecs(name, desc, bodyText, filterProvider);
      if (hit) {
        matches.push({
          fileId: f.id,
          fileName: name,
          mimeType: mime,
          modifiedTime: f.modifiedTime || '',
          sizeBytes,
          sha256Checksum: f.sha256Checksum || '',
          providerKey: hit.spec.key,
          matchedModel: hit.model,
          matchedPackage: hit.spec.packageName,
          exactCaseMatch: hit.exactCaseMatch,
          matchReason: hit.reason,
          manifestSnippet: bodyText ? bodyText.slice(0, 140).replace(/\s+/g, ' ') : desc || name,
        });
      }
    }

    return {
      ok: true,
      filesScanned: files.length,
      matches,
    };
  } catch (err) {
    return {
      ok: false,
      filesScanned: 0,
      matches: [],
      error: err instanceof Error ? err.message : 'Google Drive scan failed',
    };
  }
}

export interface DiscernmentBreakdown {
  structureScore: number;
  arbitrageScore: number;
  miningCryptoScore: number;
  aiLatticeScore: number;
  densityScore: number;
  primaryClass: 'ARBITRAGE_AMM' | 'MINING_CONSENSUS' | 'AI_LATTICE_MATH' | 'CODE_SYSTEM' | 'GENERAL_DOC';
}

export interface DriveKnowledgeArtifact {
  fileId: string;
  fileName: string;
  mimeType: string;
  modifiedTime: string;
  sizeBytes: number;
  relevanceScore: number;
  discernment: DiscernmentBreakdown;
  detectedKeywords: string[];
  extractedCodeBlocks: string[];
  excerpt: string;
}

export interface DriveDeepCrawlResult {
  ok: boolean;
  totalFilesIndexed: number;
  filesRead: number;
  pagesCrawled: number;
  artifacts: DriveKnowledgeArtifact[];
  error?: string;
}

const ARBITRAGE_KEYWORDS = [
  'arbitrage', 'stableswap', 'spread', 'slippage', 'conductance', 'amm', 'liquidity',
  'reserve', 'swap', 'yield', 'bilateral', 'orderbook', 'dex', 'defi', 'fee', 'delta',
];
const MINING_CRYPTO_KEYWORDS = [
  'merkle', 'mmr', 'witness', 'bft', 'quorum', 'pow', 'nonce', 'stratum', 'mining',
  'coprime', 'prime', 'modulus', 'galois', 'gf256', 'reed-solomon', 'sha256', 'hmac',
  'proof', 'elgamal', 'ecdsa', 'hash', 'consensus', 'diff',
];
const AI_LATTICE_KEYWORDS = [
  'algorithm', 'lattice', 'engram', 'sovereign', 'gaia', 'rose', 'eigen', 'moe',
  'mixture of experts', 'ntt', 'rotor', 'hilbert', 'mobius', 'torus', '4d', 'matrix',
  'quaternion', 'neural', 'entropy', 'manifold', 'fractal', 'finite field', 'silu',
  'rmsnorm', 'softmax', 'gemini', 'antigravity', 'workflow', 'sephiroth',
];

export function scoreArtifactSignal(
  name: string,
  body: string,
  modifiedTime = ''
): { score: number; keywords: string[]; breakdown: DiscernmentBreakdown } {
  const nameLower = name.toLowerCase();
  const bodyLower = body.toLowerCase();
  const hits: string[] = [];

  let arbitrageScore = 0;
  let miningCryptoScore = 0;
  let aiLatticeScore = 0;

  for (const kw of ARBITRAGE_KEYWORDS) {
    if (nameLower.includes(kw) || bodyLower.includes(kw)) {
      hits.push(kw);
      arbitrageScore += nameLower.includes(kw) ? 5 : 2;
    }
  }
  for (const kw of MINING_CRYPTO_KEYWORDS) {
    if (nameLower.includes(kw) || bodyLower.includes(kw)) {
      hits.push(kw);
      miningCryptoScore += nameLower.includes(kw) ? 5 : 2;
    }
  }
  for (const kw of AI_LATTICE_KEYWORDS) {
    if (nameLower.includes(kw) || bodyLower.includes(kw)) {
      hits.push(kw);
      aiLatticeScore += nameLower.includes(kw) ? 5 : 2;
    }
  }

  let structureScore = 0;
  if (/\.(py|ts|tsx|js|jsx|rs|cpp|c|glsl|wgsl|sql)$/i.test(name)) structureScore += 4;
  else if (/\.(md|txt|json|csv|yaml|yml)$/i.test(name)) structureScore += 2;
  const codeDefMatches = body.match(/(^\s*(def |class |function |export |const |fn |struct |async )|=>|\bmod\b|\bpow\()/gm);
  if (codeDefMatches) structureScore += Math.min(8, codeDefMatches.length);
  if (/```/.test(body)) structureScore += 3;

  // Equation / symbol density & recent modification bonus
  let densityScore = 0;
  const mathOps = body.match(/([=+\-*/^%<>]{1,2}|0x[0-9a-fA-F]+)/g);
  if (mathOps && mathOps.length >= 12) densityScore += Math.min(4, Math.floor(mathOps.length / 10));
  if (modifiedTime) {
    const ageDays = (Date.now() - Date.parse(modifiedTime)) / (1000 * 60 * 60 * 24);
    if (Number.isFinite(ageDays) && ageDays <= 14) densityScore += 2;
  }

  const maxAxis = Math.max(arbitrageScore, miningCryptoScore, aiLatticeScore);
  let primaryClass: DiscernmentBreakdown['primaryClass'] = 'GENERAL_DOC';
  if (maxAxis === 0 && structureScore >= 5) primaryClass = 'CODE_SYSTEM';
  else if (maxAxis > 0) {
    if (arbitrageScore >= miningCryptoScore && arbitrageScore >= aiLatticeScore) primaryClass = 'ARBITRAGE_AMM';
    else if (miningCryptoScore >= aiLatticeScore) primaryClass = 'MINING_CONSENSUS';
    else primaryClass = 'AI_LATTICE_MATH';
  }

  const score = arbitrageScore + miningCryptoScore + aiLatticeScore + structureScore + densityScore;
  return {
    score,
    keywords: Array.from(new Set(hits)).slice(0, 12),
    breakdown: {
      structureScore,
      arbitrageScore,
      miningCryptoScore,
      aiLatticeScore,
      densityScore,
      primaryClass,
    },
  };
}

export function extractCompactCodeBlocks(text: string): string[] {
  const blocks: string[] = [];
  const fenceRe = /```[a-zA-Z0-9_-]*\n([\s\S]*?)```/g;
  let m: RegExpExecArray | null;
  while ((m = fenceRe.exec(text)) !== null && blocks.length < 3) {
    const trimmed = m[1].trim();
    if (trimmed.length >= 24) blocks.push(trimmed.slice(0, 700));
  }
  if (blocks.length === 0) {
    const lines = text.split('\n');
    const fnLines: string[] = [];
    for (let i = 0; i < lines.length && fnLines.length < 22; i++) {
      if (/^\s*(def |class |function |export |const |fn |async function )/.test(lines[i])) {
        fnLines.push(lines.slice(i, Math.min(lines.length, i + 4)).join('\n'));
      }
    }
    if (fnLines.length > 0) {
      blocks.push(fnLines.join('\n---\n').slice(0, 700));
    }
  }
  return blocks;
}

/**
 * Thoroughly paginates through the signed-in user's Google Drive (read-only),
 * exports Google Docs/Sheets/Slides and reads code/markdown/text/JSON files,
 * applies the 5-axis discernment scorer (Structure, Arbitrage, Mining, Lattice, Density),
 * and returns ranked artifacts ready for Gemini synthesis & continuous integration.
 */
export async function deepCrawlGoogleDrive(options?: {
  maxPages?: number;
  maxContentReads?: number;
  minScore?: number;
  onProgress?: (status: string) => void;
}): Promise<DriveDeepCrawlResult> {
  if (!cachedAccessToken) {
    return {
      ok: false,
      totalFilesIndexed: 0,
      filesRead: 0,
      pagesCrawled: 0,
      artifacts: [],
      error: 'Sign in with Google first to deep-crawl your Google Drive.',
    };
  }

  const maxPages = Math.max(1, Math.min(10, options?.maxPages ?? 8));
  const maxContentReads = Math.max(5, Math.min(60, options?.maxContentReads ?? 40));
  const minScore = Math.max(0, options?.minScore ?? 1);
  const allFiles: Array<Record<string, string>> = [];
  let pageToken = '';
  let pagesCrawled = 0;

  try {
    for (let page = 0; page < maxPages; page++) {
      options?.onProgress?.(`Indexing Google Drive page ${page + 1}/${maxPages}…`);
      const params = new URLSearchParams({
        pageSize: '80',
        fields: 'nextPageToken,files(id,name,mimeType,modifiedTime,size,description)',
        orderBy: 'modifiedTime desc',
        q: "trashed=false and mimeType!='application/vnd.google-apps.folder'",
      });
      if (pageToken) params.set('pageToken', pageToken);

      const listRes = await fetch(`https://www.googleapis.com/drive/v3/files?${params.toString()}`, {
        headers: { Authorization: `Bearer ${cachedAccessToken}` },
      });

      if (listRes.status === 401 || listRes.status === 403) {
        cachedAccessToken = null;
        emitAuthState();
        return {
          ok: false,
          totalFilesIndexed: allFiles.length,
          filesRead: 0,
          pagesCrawled,
          artifacts: [],
          error: 'Google Drive token expired or lacks read permission. Please Sign in with Google again.',
        };
      }
      if (!listRes.ok) {
        throw new Error(`Drive API HTTP ${listRes.status}`);
      }

      const json = (await listRes.json()) as {
        nextPageToken?: string;
        files?: Array<Record<string, string>>;
      };
      pagesCrawled++;
      if (Array.isArray(json.files)) {
        allFiles.push(...json.files);
      }
      if (!json.nextPageToken) break;
      pageToken = json.nextPageToken;
    }

    const candidates = allFiles
      .map((f) => {
        const name = String(f.name || '');
        const mime = String(f.mimeType || '');
        const sizeBytes = Number(f.size || 0);
        const isGoogleDoc = mime === 'application/vnd.google-apps.document';
        const isGoogleSheet = mime === 'application/vnd.google-apps.spreadsheet';
        const isGoogleSlide = mime === 'application/vnd.google-apps.presentation';
        const isTextOrCode =
          (mime.includes('text') ||
            mime.includes('json') ||
            mime.includes('javascript') ||
            mime.includes('xml') ||
            /\.(py|ts|tsx|js|jsx|rs|c|cpp|h|glsl|wgsl|md|txt|json|yaml|yml|html|sql|sh|csv)$/i.test(name)) &&
          sizeBytes > 0 &&
          sizeBytes <= 524288;
        const readable = isGoogleDoc || isGoogleSheet || isGoogleSlide || isTextOrCode;
        const nameScore = scoreArtifactSignal(name, String(f.description || ''), f.modifiedTime || '').score;
        return { f, name, mime, sizeBytes, isGoogleDoc, isGoogleSheet, isGoogleSlide, readable, nameScore };
      })
      .filter((c) => c.readable)
      .sort((a, b) => b.nameScore - a.nameScore);

    const toRead = candidates.slice(0, maxContentReads);
    const artifacts: DriveKnowledgeArtifact[] = [];
    let filesRead = 0;

    for (let i = 0; i < toRead.length; i++) {
      const item = toRead[i];
      options?.onProgress?.(`Discerning ${i + 1}/${toRead.length}: ${item.name}`);
      let bodyText = '';
      try {
        let url = `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(item.f.id)}?alt=media`;
        if (item.isGoogleDoc || item.isGoogleSlide) {
          url = `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(item.f.id)}/export?mimeType=text%2Fplain`;
        } else if (item.isGoogleSheet) {
          url = `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(item.f.id)}/export?mimeType=text%2Fcsv`;
        }
        const contentRes = await fetch(url, {
          headers: { Authorization: `Bearer ${cachedAccessToken}` },
        });
        if (contentRes.ok) {
          const raw = await contentRes.text();
          bodyText = item.name.endsWith('.html')
            ? raw.replace(/<style[\s\S]*?<\/style>/gi, ' ').replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').slice(0, 6000)
            : raw.slice(0, 6000);
          filesRead++;
        }
      } catch {
        // Skip unreadable individual file cleanly
      }

      if (!bodyText.trim()) continue;
      const { score, keywords, breakdown } = scoreArtifactSignal(item.name, bodyText, item.f.modifiedTime || '');
      if (score < minScore) continue;
      const codeBlocks = extractCompactCodeBlocks(bodyText);
      artifacts.push({
        fileId: item.f.id,
        fileName: item.name,
        mimeType: item.mime,
        modifiedTime: item.f.modifiedTime || '',
        sizeBytes: item.sizeBytes,
        relevanceScore: score,
        discernment: breakdown,
        detectedKeywords: keywords,
        extractedCodeBlocks: codeBlocks,
        excerpt: bodyText.slice(0, 1400),
      });
    }

    artifacts.sort((a, b) => b.relevanceScore - a.relevanceScore);
    options?.onProgress?.(`Deep crawl complete: ${allFiles.length} indexed, ${filesRead} analyzed (${artifacts.length} qualified).`);

    return {
      ok: true,
      totalFilesIndexed: allFiles.length,
      filesRead,
      pagesCrawled,
      artifacts,
    };
  } catch (err) {
    return {
      ok: false,
      totalFilesIndexed: allFiles.length,
      filesRead: 0,
      pagesCrawled,
      artifacts: [],
      error: err instanceof Error ? err.message : 'Deep Google Drive crawl failed',
    };
  }
}
