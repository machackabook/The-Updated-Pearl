/**
 * GAIA Always-On Live Voice Co-Pilot Client
 * - 16 kHz PCM capture -> /ai/live WebSocket -> 24 kHz gapless scheduled PCM playback
 * - Dynamic model modulation (fast gemini-3.8-live <-> extended-thinking) & voice personas
 * - Compressed fetch-seed telemetry injection & Ambient/Alexa Vibe Engram awareness
 * - Full autonomous tool execution bridge with Decision Ledger & IndexedDB receipts
 */

import { gaiaAuthSession } from './authSessionClient.ts';

export type LiveOrbState =
  | 'IDLE'
  | 'CONNECTING'
  | 'LISTENING'
  | 'THINKING'
  | 'SPEAKING'
  | 'TOOL_EXEC'
  | 'ERROR';

export type LiveModelMode = 'auto' | 'fast' | 'extended';
export type LiveVoicePersona = 'Zephyr' | 'Kore' | 'Puck' | 'Charon' | 'Fenrir';
export type LiveThinkingKey = 'LOW' | 'MEDIUM' | 'HIGH';

export interface LiveTranscriptEntry {
  id: string;
  role: 'user' | 'model' | 'tool' | 'system';
  text: string;
  timestamp: string;
}

export interface LiveVoiceSnapshot {
  state: LiveOrbState;
  connected: boolean;
  micActive: boolean;
  handsFree: boolean;
  alexaMode: boolean;
  modelMode: LiveModelMode;
  activeModel: string;
  voiceName: LiveVoicePersona;
  thinkingLevel: LiveThinkingKey;
  micEnergy: number;
  lastError: string | null;
  lastToolSummary: string | null;
  lastSeedSent: string | null;
  transcripts: LiveTranscriptEntry[];
}

function uint8ToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function base64ToUint8(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function saveLiveToolReceiptToIndexedDB(toolName: string, summary: string): void {
  try {
    if (typeof window === 'undefined' || !window.indexedDB) return;
    const req = window.indexedDB.open('gaia_nexus_prod_v1', 4);
    req.onsuccess = (e) => {
      const db = (e.target as IDBOpenDBRequest).result;
      try {
        if (!db.objectStoreNames.contains('receipts')) return;
        const tx = db.transaction('receipts', 'readwrite');
        tx.objectStore('receipts').put({
          receiptId: `AI-VOICE-${Date.now()}-${Math.floor(Math.random() * 100000)}`,
          timestamp: new Date().toISOString(),
          category: 'AI_AUTONOMOUS_EXECUTION',
          toolName,
          summary,
          status: 'EXECUTED',
        });
      } catch {
        // ignore closed store
      }
    };
  } catch {
    // ignore indexedDB error
  }
}

class GaiaLiveVoiceClient {
  private ws: WebSocket | null = null;
  private captureCtx: AudioContext | null = null;
  private playbackCtx: AudioContext | null = null;
  private mediaStream: MediaStream | null = null;
  private sourceNode: MediaStreamAudioSourceNode | null = null;
  private processorNode: ScriptProcessorNode | null = null;
  private silentGainNode: GainNode | null = null;

  private nextStartTime = 0;
  private activePlaybackSources = new Set<AudioBufferSourceNode>();
  private seedTimer: number | null = null;
  private reconnectTimer: number | null = null;
  private manualClose = false;

  private state: LiveOrbState = 'IDLE';
  private connected = false;
  private micActive = false;
  private handsFree = false;
  private alexaMode = true;
  private modelMode: LiveModelMode = 'auto';
  private activeModel = 'gemini-3.8-live';
  private voiceName: LiveVoicePersona = 'Zephyr';
  private thinkingLevel: LiveThinkingKey = 'MEDIUM';
  private micEnergy = 0;
  private lastError: string | null = null;
  private lastToolSummary: string | null = null;
  private lastSeedSent: string | null = null;
  private transcripts: LiveTranscriptEntry[] = [];

  public getSnapshot(): LiveVoiceSnapshot {
    return {
      state: this.state,
      connected: this.connected,
      micActive: this.micActive,
      handsFree: this.handsFree,
      alexaMode: this.alexaMode,
      modelMode: this.modelMode,
      activeModel: this.activeModel,
      voiceName: this.voiceName,
      thinkingLevel: this.thinkingLevel,
      micEnergy: this.micEnergy,
      lastError: this.lastError,
      lastToolSummary: this.lastToolSummary,
      lastSeedSent: this.lastSeedSent,
      transcripts: this.transcripts.slice(-24),
    };
  }

  private emitState(): void {
    if (typeof window === 'undefined') return;
    window.dispatchEvent(new CustomEvent('gaia-live-state', { detail: this.getSnapshot() }));
  }

  private pushTranscript(role: LiveTranscriptEntry['role'], text: string): void {
    const clean = text.trim();
    if (!clean) return;
    // Coalesce consecutive streaming text deltas from the same role within 2 seconds
    const last = this.transcripts[this.transcripts.length - 1];
    if (
      last &&
      last.role === role &&
      (role === 'user' || role === 'model') &&
      Date.now() - Date.parse(last.timestamp) < 2500
    ) {
      last.text = `${last.text}${last.text.endsWith(' ') || clean.startsWith(' ') ? '' : ' '}${clean}`;
      last.timestamp = new Date().toISOString();
    } else {
      this.transcripts.push({
        id: `TR-${Date.now()}-${Math.floor(Math.random() * 10000)}`,
        role,
        text: clean,
        timestamp: new Date().toISOString(),
      });
      if (this.transcripts.length > 48) {
        this.transcripts = this.transcripts.slice(-48);
      }
    }
    if (typeof window !== 'undefined') {
      window.dispatchEvent(
        new CustomEvent('gaia-live-transcript', {
          detail: { role, text: clean, transcripts: this.transcripts.slice(-24) },
        })
      );
    }
    this.emitState();
  }

  private resolveBackendModelParam(): 'fast' | 'extended' {
    if (this.modelMode === 'extended') return 'extended';
    return 'fast';
  }

  public async toggleHandsFree(enable?: boolean): Promise<LiveVoiceSnapshot> {
    const target = typeof enable === 'boolean' ? enable : !this.handsFree;
    this.handsFree = target;
    if (target) {
      await this.startSession();
    } else {
      await this.stopSession();
    }
    return this.getSnapshot();
  }

  public setConfig(opts: {
    modelMode?: LiveModelMode;
    voiceName?: LiveVoicePersona;
    thinkingLevel?: LiveThinkingKey;
    alexaMode?: boolean;
  }): LiveVoiceSnapshot {
    let needsReconnect = false;
    if (opts.modelMode && opts.modelMode !== this.modelMode) {
      this.modelMode = opts.modelMode;
      needsReconnect = true;
    }
    if (opts.voiceName && opts.voiceName !== this.voiceName) {
      this.voiceName = opts.voiceName;
      needsReconnect = true;
    }
    if (opts.thinkingLevel && opts.thinkingLevel !== this.thinkingLevel) {
      this.thinkingLevel = opts.thinkingLevel;
      if (this.modelMode === 'extended') needsReconnect = true;
    }
    if (typeof opts.alexaMode === 'boolean' && opts.alexaMode !== this.alexaMode) {
      this.alexaMode = opts.alexaMode;
      needsReconnect = true;
    }
    this.emitState();
    if (needsReconnect && this.connected) {
      void this.reconnectWithCurrentConfig();
    }
    return this.getSnapshot();
  }

  private async reconnectWithCurrentConfig(): Promise<void> {
    const keepHandsFree = this.handsFree;
    await this.stopSession(true);
    this.handsFree = keepHandsFree;
    if (keepHandsFree) {
      await this.startSession();
    }
  }

  public async startSession(): Promise<void> {
    if (this.connected || this.state === 'CONNECTING') return;
    if (!gaiaAuthSession.getToken()) {
      this.state = 'ERROR';
      this.lastError = 'Sign in via the Operator Auth / Google Sign-In bar before opening Gemini Live (/ai/live).';
      this.pushTranscript('system', this.lastError);
      this.emitState();
      return;
    }
    this.manualClose = false;
    this.lastError = null;
    this.state = 'CONNECTING';
    this.emitState();

    // Prepare 24 kHz playback AudioContext inside user gesture context
    if (!this.playbackCtx || this.playbackCtx.state === 'closed') {
      const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
      this.playbackCtx = new AudioCtx({ sampleRate: 24000 });
    }
    if (this.playbackCtx.state === 'suspended') {
      await this.playbackCtx.resume().catch(() => undefined);
    }

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const modelParam = this.resolveBackendModelParam();
    const qs = new URLSearchParams({
      model: modelParam,
      voice: this.voiceName,
      thinkingLevel: this.thinkingLevel,
      alexaMode: this.alexaMode ? '1' : '0',
    });

    const wsUrl = `${proto}//${window.location.host}/ai/live?${qs.toString()}`;
    await this.openWebSocket(wsUrl);
    await this.startMicCapture();
    this.startSeedTelemetryLoop();
  }

  private openWebSocket(wsUrl: string): Promise<void> {
    return new Promise((resolve) => {
      const socket = new WebSocket(wsUrl);
      this.ws = socket;

      socket.onopen = () => {
        const token = gaiaAuthSession.getToken();
        if (token) {
          socket.send(JSON.stringify({ type: 'auth', token }));
        }
        this.connected = true;
        this.state = 'LISTENING';
        this.emitState();
        resolve();
      };

      socket.onmessage = (ev) => {
        try {
          const msg = JSON.parse(String(ev.data)) as {
            type?: string;
            data?: string;
            text?: string;
            id?: string;
            name?: string;
            args?: Record<string, unknown>;
            serverSummary?: string;
            model?: string;
            voiceName?: string;
            status?: string;
            inProgress?: boolean;
            error?: string;
          };

          if (msg.type === 'session_ready') {
            if (msg.model) this.activeModel = msg.model;
            this.pushTranscript(
              'system',
              `Live voice active (${this.activeModel} · ${this.voiceName}${this.alexaMode ? ' · Alexa Vibe ON' : ''})`
            );
            this.sendCompressedSeedUpdate();
            this.emitState();
          } else if (msg.type === 'audio' && msg.data) {
            this.enqueuePcm24Audio(msg.data);
          } else if (msg.type === 'interrupted') {
            this.flushPlaybackQueue();
            this.state = this.micActive ? 'LISTENING' : 'IDLE';
            this.emitState();
          } else if (msg.type === 'interaction_status') {
            if (msg.inProgress && this.state !== 'SPEAKING') {
              this.state = 'THINKING';
            } else if (!msg.inProgress && this.activePlaybackSources.size === 0 && this.connected) {
              this.state = 'LISTENING';
            }
            this.emitState();
          } else if (msg.type === 'input_transcript' && msg.text) {
            this.pushTranscript('user', msg.text);
          } else if (msg.type === 'output_transcript' && msg.text) {
            this.pushTranscript('model', msg.text);
          } else if (msg.type === 'tool_call' && msg.id && msg.name) {
            void this.handleAutonomousToolCall(msg.id, msg.name, msg.args || {}, msg.serverSummary || '');
          } else if (msg.type === 'error') {
            this.lastError = msg.error || 'Gemini Live API error';
            this.state = 'ERROR';
            this.pushTranscript('system', `ERROR: ${this.lastError}`);
            this.emitState();
          } else if (msg.type === 'session_closed') {
            this.connected = false;
            this.emitState();
          }
        } catch {
          // Ignore invalid JSON frames
        }
      };

      socket.onerror = () => {
        if (!this.lastError) {
          this.lastError = 'Live WebSocket connection error';
        }
        this.connected = false;
        this.state = 'ERROR';
        this.emitState();
        resolve();
      };

      socket.onclose = () => {
        this.connected = false;
        this.flushPlaybackQueue();
        if (!this.manualClose && this.handsFree) {
          this.state = 'CONNECTING';
          this.emitState();
          if (this.reconnectTimer) window.clearTimeout(this.reconnectTimer);
          this.reconnectTimer = window.setTimeout(() => {
            if (this.handsFree && !this.connected) {
              void this.startSession();
            }
          }, 2500);
        } else {
          this.state = this.lastError ? 'ERROR' : 'IDLE';
          this.emitState();
        }
      };
    });
  }

  private async startMicCapture(): Promise<void> {
    if (this.micActive || !navigator.mediaDevices?.getUserMedia) return;
    try {
      this.mediaStream = await navigator.mediaDevices.getUserMedia({
        audio: {
          channelCount: 1,
          sampleRate: 16000,
          echoCancellation: true,
          noiseSuppression: true,
          autoGainControl: true,
        },
      });
      const AudioCtx = window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext;
      this.captureCtx = new AudioCtx({ sampleRate: 16000 });
      if (this.captureCtx.state === 'suspended') {
        await this.captureCtx.resume();
      }
      this.sourceNode = this.captureCtx.createMediaStreamSource(this.mediaStream);
      this.processorNode = this.captureCtx.createScriptProcessor(4096, 1, 1);
      this.silentGainNode = this.captureCtx.createGain();
      this.silentGainNode.gain.value = 0;

      this.processorNode.onaudioprocess = (ev) => {
        const input = ev.inputBuffer.getChannelData(0);
        let sumSq = 0;
        const pcm16 = new Int16Array(input.length);
        for (let i = 0; i < input.length; i++) {
          const clamped = Math.max(-1, Math.min(1, input[i]));
          sumSq += clamped * clamped;
          pcm16[i] = clamped < 0 ? Math.round(clamped * 0x8000) : Math.round(clamped * 0x7fff);
        }
        const rms = Math.sqrt(sumSq / Math.max(1, input.length));
        this.micEnergy = Math.min(1, rms * 4.2);

        if (typeof window !== 'undefined') {
          window.dispatchEvent(new CustomEvent('gaia-live-energy', { detail: { energy: this.micEnergy } }));
        }

        if (this.ws && this.ws.readyState === WebSocket.OPEN && this.handsFree) {
          const bytes = new Uint8Array(pcm16.buffer);
          this.ws.send(JSON.stringify({ type: 'audio', data: uint8ToBase64(bytes) }));
        }
      };

      this.sourceNode.connect(this.processorNode);
      this.processorNode.connect(this.silentGainNode);
      this.silentGainNode.connect(this.captureCtx.destination);
      this.micActive = true;
      if (this.connected && this.state === 'CONNECTING') {
        this.state = 'LISTENING';
      }
      this.emitState();
    } catch (err) {
      this.micActive = false;
      const errMsg = err instanceof Error ? err.message : String(err);
      this.lastError = `Microphone unavailable (${errMsg}). Text prompt voice commands still active.`;
      this.pushTranscript('system', this.lastError);
      this.emitState();
    }
  }

  private enqueuePcm24Audio(b64Data: string): void {
    if (!this.playbackCtx) return;
    if (this.playbackCtx.state === 'suspended') {
      void this.playbackCtx.resume().catch(() => undefined);
    }

    const bytes = base64ToUint8(b64Data);
    const sampleCount = Math.floor(bytes.byteLength / 2);
    if (sampleCount <= 0) return;

    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const floats = new Float32Array(sampleCount);
    for (let i = 0; i < sampleCount; i++) {
      floats[i] = view.getInt16(i * 2, true) / 32768.0;
    }

    const audioBuf = this.playbackCtx.createBuffer(1, sampleCount, 24000);
    audioBuf.getChannelData(0).set(floats);

    const src = this.playbackCtx.createBufferSource();
    src.buffer = audioBuf;
    src.connect(this.playbackCtx.destination);

    const now = this.playbackCtx.currentTime;
    if (this.nextStartTime < now) {
      this.nextStartTime = now + 0.015;
    }
    src.start(this.nextStartTime);
    this.nextStartTime += audioBuf.duration;

    this.activePlaybackSources.add(src);
    this.state = 'SPEAKING';
    this.emitState();

    src.onended = () => {
      this.activePlaybackSources.delete(src);
      if (this.activePlaybackSources.size === 0 && this.connected && this.state === 'SPEAKING') {
        this.state = this.micActive ? 'LISTENING' : 'IDLE';
        this.emitState();
      }
    };
  }

  private flushPlaybackQueue(): void {
    for (const src of this.activePlaybackSources) {
      try {
        src.stop();
        src.disconnect();
      } catch {
        // ignore stopped source
      }
    }
    this.activePlaybackSources.clear();
    this.nextStartTime = 0;
  }

  private async handleAutonomousToolCall(
    id: string,
    name: string,
    args: Record<string, unknown>,
    serverSummary: string
  ): Promise<void> {
    this.state = 'TOOL_EXEC';
    this.emitState();

    let clientOutcome = serverSummary || `Executed ${name}`;
    try {
      const bridge = (window as unknown as {
        __gaiaExecuteAutonomousTool?: (
          toolName: string,
          toolArgs: Record<string, unknown>
        ) => Promise<string> | string;
      }).__gaiaExecuteAutonomousTool;

      if (typeof bridge === 'function') {
        const res = await bridge(name, args);
        if (typeof res === 'string' && res.trim()) {
          clientOutcome = res;
        }
      }
    } catch (err) {
      clientOutcome = `Error in ${name}: ${err instanceof Error ? err.message : String(err)}`;
    }

    this.lastToolSummary = `${name} -> ${clientOutcome}`;
    this.pushTranscript('tool', `[AUTONOMOUS] ${name}(${JSON.stringify(args)}) => ${clientOutcome}`);
    saveLiveToolReceiptToIndexedDB(name, clientOutcome);

    if (typeof window !== 'undefined') {
      window.dispatchEvent(
        new CustomEvent('gaia-live-tool', {
          detail: { id, name, args, outcome: clientOutcome, serverSummary },
        })
      );
    }

    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(
        JSON.stringify({
          type: 'tool_ack',
          id,
          response: { ok: true, outcome: clientOutcome, serverSummary },
        })
      );
    }

    if (this.activePlaybackSources.size === 0 && this.connected) {
      this.state = 'LISTENING';
    }
    this.emitState();
  }

  public sendCompressedSeedUpdate(): string | null {
    const getSeed = (window as unknown as { __gaiaGetTelemetrySeed?: () => Record<string, unknown> })
      .__gaiaGetTelemetrySeed;
    const raw = typeof getSeed === 'function' ? getSeed() : {};
    const compact = [
      `pool=${String(raw.pool || 'POOL-BFT-01')}`,
      `diff=${String(raw.diff || 8)}b`,
      `blk=${String(raw.blk || 0)}`,
      `win=${String(raw.win || '0/256')}`,
      `tau=${String(raw.tau || 0)}`,
      `acc=${String(raw.acc || 0)}`,
      `vibeE=${this.micEnergy.toFixed(2)}`,
    ].join('|');

    this.lastSeedSent = compact;
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(
        JSON.stringify({
          type: 'text',
          text: `[SEED_TELEMETRY] ${compact}`,
        })
      );
    }
    this.emitState();
    return compact;
  }

  public async sendTextPrompt(text: string): Promise<void> {
    const clean = text.trim();
    if (!clean) return;

    // Dynamic auto modulation: escalate to extended thinking for deep analytical requests
    if (
      this.modelMode === 'auto' &&
      /\b(audit|analyze|architecture|antigravity|kernel|optimize|deep|verify)\b/i.test(clean) &&
      this.activeModel !== 'gemini-3.8-live-extended-thinking'
    ) {
      this.modelMode = 'extended';
      await this.reconnectWithCurrentConfig();
    }

    if (!this.connected) {
      this.handsFree = true;
      await this.startSession();
    }
    this.pushTranscript('user', clean);
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ type: 'text', text: clean }));
      this.state = 'THINKING';
      this.emitState();
    }
  }

  private startSeedTelemetryLoop(): void {
    if (this.seedTimer) window.clearInterval(this.seedTimer);
    this.seedTimer = window.setInterval(() => {
      if (this.connected && this.state === 'LISTENING') {
        this.sendCompressedSeedUpdate();
      }
    }, 28000);
  }

  public async stopSession(preserveError = false): Promise<void> {
    this.manualClose = true;
    this.handsFree = false;
    this.connected = false;
    this.micActive = false;
    this.micEnergy = 0;

    if (this.reconnectTimer) {
      window.clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.seedTimer) {
      window.clearInterval(this.seedTimer);
      this.seedTimer = null;
    }

    this.flushPlaybackQueue();

    try {
      this.processorNode?.disconnect();
      this.sourceNode?.disconnect();
      this.silentGainNode?.disconnect();
    } catch {
      // ignore disconnect cleanup
    }
    this.processorNode = null;
    this.sourceNode = null;
    this.silentGainNode = null;

    if (this.mediaStream) {
      for (const track of this.mediaStream.getTracks()) {
        track.stop();
      }
      this.mediaStream = null;
    }

    if (this.captureCtx && this.captureCtx.state !== 'closed') {
      await this.captureCtx.close().catch(() => undefined);
    }
    this.captureCtx = null;

    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        // ignore close error
      }
      this.ws = null;
    }

    if (!preserveError) {
      this.lastError = null;
      this.state = 'IDLE';
    }
    this.emitState();
  }
}

export const gaiaLiveVoice = new GaiaLiveVoiceClient();

if (typeof window !== 'undefined') {
  (window as unknown as Record<string, unknown>).GaiaLiveVoice = gaiaLiveVoice;
}
