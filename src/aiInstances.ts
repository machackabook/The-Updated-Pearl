/**
 * Client Coordinator for Server-Backed Gemini AI Instances,
 * Native Antigravity Sandbox Agent, Linear Multi-Instance Handoff,
 * Wrapper Triggers, Vibe Engrams & Autonomous Decision Ledger.
 * (No client-side GEMINI_API_KEY is ever held or transmitted.)
 */

import { gaiaAuthSession } from './authSessionClient.ts';

export type AiInstanceId =
  | 'GEMINI_STRATEGIST'
  | 'GEMINI_ARCHITECT'
  | 'GEMINI_AUDITOR'
  | 'GEMINI_ORCHESTRATOR';

export type AiThinkingLevel = 'LOW' | 'MEDIUM' | 'HIGH';

export interface AiInstanceInfo {
  id: AiInstanceId;
  name: string;
  role: string;
  model: string;
  defaultThinkingLevel: AiThinkingLevel;
  turns: number;
  lastActiveAt: string | null;
  lastLatencyMs: number | null;
  status: 'READY' | 'BUSY' | 'ERROR';
}

export interface AiDispatchResponse {
  ok: boolean;
  instanceId: AiInstanceId;
  model: string;
  thinkingLevel: AiThinkingLevel;
  text: string;
  structured?: Record<string, unknown> | null;
  turns: number;
  latencyMs: number;
  timestamp: string;
  error?: string;
}

export interface VibeEngramEntry {
  id: string;
  title: string;
  artist: string;
  moodTag: string;
  energyScore: number;
  alexaPhrase: string;
  contextNote: string;
  recordedAt: string;
}

export interface DecisionLedgerRecord {
  decisionId: string;
  sourceInstance: string;
  toolName: string;
  args: Record<string, unknown>;
  resultSummary: string;
  verdict: 'EXECUTED' | 'FAILED';
  timestamp: string;
}

export interface WrapperDefinition {
  id: string;
  name: string;
  description: string;
  defaultInstance: AiInstanceId;
  endpointPath: string;
}

export interface WrapperTriggerResult {
  ok: boolean;
  wrapperId: string;
  instanceId: AiInstanceId;
  text: string;
  toolActions: Array<{ name?: string; args: Record<string, unknown>; outcome: string }>;
  activePoolId: string;
  difficulty: number;
  timestamp: string;
  error?: string;
}

export interface AntigravityStreamResult {
  interactionId: string;
  environmentId: string;
  text: string;
  decisionRecord?: DecisionLedgerRecord;
}

class AiInstancesCoordinator {
  public async getInstancesStatus(): Promise<{
    model: string;
    apiKeyConfigured: boolean;
    instances: AiInstanceInfo[];
  }> {
    const res = await fetch('/ai/instances', {
      headers: gaiaAuthSession.getAuthHeaders(),
    });
    const data = (await res.json()) as {
      ok: boolean;
      model?: string;
      apiKeyConfigured?: boolean;
      instances?: AiInstanceInfo[];
      error?: string;
    };
    if (!res.ok || !data.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return {
      model: data.model || 'gemini-4-hydrogen',
      apiKeyConfigured: Boolean(data.apiKeyConfigured),
      instances: data.instances || [],
    };
  }

  public async listInstances(): Promise<AiInstanceInfo[]> {
    const status = await this.getInstancesStatus();
    return status.instances;
  }

  public async dispatchPrompt(params: {
    instanceId: AiInstanceId;
    prompt: string;
    thinkingLevel?: AiThinkingLevel;
    contextTelemetry?: Record<string, unknown>;
    structuredMode?: boolean;
  }): Promise<AiDispatchResponse> {
    const res = await fetch('/ai/dispatch', {
      method: 'POST',
      headers: gaiaAuthSession.getAuthHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(params),
    });
    const data = (await res.json()) as AiDispatchResponse;
    if (!res.ok || !data.ok) {
      throw new Error(data.error || `AI dispatch failed (HTTP ${res.status})`);
    }
    return data;
  }

  public async streamPrompt(
    params: {
      instanceId: AiInstanceId;
      prompt: string;
      thinkingLevel?: AiThinkingLevel;
      contextTelemetry?: Record<string, unknown>;
    },
    onChunk: (deltaText: string, accumulated: string) => void
  ): Promise<{ text: string; turns: number; latencyMs: number }> {
    const res = await fetch('/ai/stream', {
      method: 'POST',
      headers: gaiaAuthSession.getAuthHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(params),
    });
    if (!res.ok) {
      let errMsg = `Stream error HTTP ${res.status}`;
      try {
        const j = (await res.json()) as { error?: string };
        if (j.error) errMsg = j.error;
      } catch {
        // ignore non-json
      }
      throw new Error(errMsg);
    }

    const reader = res.body?.getReader();
    if (!reader) {
      throw new Error('ReadableStream not supported by browser');
    }

    const decoder = new TextDecoder();
    let buffer = '';
    let accumulated = '';
    let finalMeta = { turns: 0, latencyMs: 0 };

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop() || '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed.startsWith('data:')) continue;
        const payloadStr = trimmed.slice(5).trim();
        if (!payloadStr || payloadStr === '[DONE]') continue;
        const parsed = JSON.parse(payloadStr) as {
          type?: string;
          text?: string;
          turns?: number;
          latencyMs?: number;
          error?: string;
        };
        if (parsed.error) {
          throw new Error(parsed.error);
        }
        if (parsed.type === 'chunk' && typeof parsed.text === 'string') {
          accumulated += parsed.text;
          onChunk(parsed.text, accumulated);
        } else if (parsed.type === 'done') {
          finalMeta = {
            turns: parsed.turns || 0,
            latencyMs: parsed.latencyMs || 0,
          };
        }
      }
    }

    return { text: accumulated, ...finalMeta };
  }

  public async streamLinearHandoff(
    params: { objective: string; contextTelemetry?: Record<string, unknown> },
    callbacks: {
      onStageStart?: (stage: string, instanceId: AiInstanceId) => void;
      onToolAction?: (action: { name?: string; args: Record<string, unknown>; outcome: string }) => void;
      onStageDone?: (stage: string, instanceId: AiInstanceId, text: string) => void;
    }
  ): Promise<{
    decisionRecord?: DecisionLedgerRecord;
    toolActions: Array<{ name?: string; args: Record<string, unknown>; outcome: string }>;
  }> {
    const res = await fetch('/ai/handoff', {
      method: 'POST',
      headers: gaiaAuthSession.getAuthHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(params),
    });
    if (!res.ok) {
      const errJson = (await res.json().catch(() => ({}))) as { error?: string };
      throw new Error(errJson.error || `Linear handoff failed (HTTP ${res.status})`);
    }
    const reader = res.body?.getReader();
    if (!reader) throw new Error('ReadableStream unsupported');

    const decoder = new TextDecoder();
    let buffer = '';
    let decisionRecord: DecisionLedgerRecord | undefined;
    let toolActions: Array<{ name?: string; args: Record<string, unknown>; outcome: string }> = [];

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop() || '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed.startsWith('data:')) continue;
        const payloadStr = trimmed.slice(5).trim();
        if (!payloadStr || payloadStr === '[DONE]') continue;
        const parsed = JSON.parse(payloadStr) as {
          type?: string;
          stage?: string;
          instanceId?: AiInstanceId;
          text?: string;
          name?: string;
          args?: Record<string, unknown>;
          outcome?: string;
          decisionRecord?: DecisionLedgerRecord;
          toolActions?: Array<{ name?: string; args: Record<string, unknown>; outcome: string }>;
          error?: string;
        };
        if (parsed.error) throw new Error(parsed.error);
        if (parsed.type === 'stage_start' && parsed.stage && parsed.instanceId) {
          callbacks.onStageStart?.(parsed.stage, parsed.instanceId);
        } else if (parsed.type === 'tool_action') {
          const act = { name: parsed.name, args: parsed.args || {}, outcome: parsed.outcome || '' };
          callbacks.onToolAction?.(act);
        } else if (parsed.type === 'stage_done' && parsed.stage && parsed.instanceId) {
          callbacks.onStageDone?.(parsed.stage, parsed.instanceId, parsed.text || '');
        } else if (parsed.type === 'done') {
          decisionRecord = parsed.decisionRecord;
          toolActions = parsed.toolActions || [];
        }
      }
    }

    return { decisionRecord, toolActions };
  }

  public async streamAntigravity(
    params: {
      prompt: string;
      model?: 'gemini-4-hydrogen' | 'gemini-4-carbon' | 'gemini-4-neon';
      previousInteractionId?: string;
      environment?: string;
      contextTelemetry?: Record<string, unknown>;
    },
    onChunk: (deltaText: string, accumulated: string) => void
  ): Promise<AntigravityStreamResult> {
    const res = await fetch('/ai/antigravity', {
      method: 'POST',
      headers: gaiaAuthSession.getAuthHeaders({
        'Content-Type': 'application/json',
        Accept: 'text/event-stream',
      }),
      body: JSON.stringify({ ...params, stream: true }),
    });
    if (!res.ok) {
      const j = (await res.json().catch(() => ({}))) as { error?: string };
      throw new Error(j.error || `Antigravity HTTP ${res.status}`);
    }
    const reader = res.body?.getReader();
    if (!reader) throw new Error('ReadableStream unsupported');

    const decoder = new TextDecoder();
    let buffer = '';
    let accumulated = '';
    let result: AntigravityStreamResult = {
      interactionId: '',
      environmentId: params.environment || 'remote',
      text: '',
    };

    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop() || '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed.startsWith('data:')) continue;
        const payloadStr = trimmed.slice(5).trim();
        if (!payloadStr || payloadStr === '[DONE]') continue;
        const parsed = JSON.parse(payloadStr) as {
          type?: string;
          text?: string;
          interactionId?: string;
          environmentId?: string;
          decisionRecord?: DecisionLedgerRecord;
          error?: string;
        };
        if (parsed.error) throw new Error(parsed.error);
        if (parsed.type === 'chunk' && typeof parsed.text === 'string') {
          accumulated += parsed.text;
          onChunk(parsed.text, accumulated);
        } else if (parsed.type === 'done') {
          result = {
            interactionId: parsed.interactionId || '',
            environmentId: parsed.environmentId || params.environment || 'remote',
            text: parsed.text || accumulated,
            decisionRecord: parsed.decisionRecord,
          };
        }
      }
    }

    return result;
  }

  public async runAntigravityJson(params: {
    prompt: string;
    model?: 'gemini-4-hydrogen' | 'gemini-4-carbon' | 'gemini-4-neon';
    previousInteractionId?: string;
    environment?: string;
    contextTelemetry?: Record<string, unknown>;
  }): Promise<{
    ok: boolean;
    interactionId: string;
    environmentId: string;
    status: string;
    text: string;
    steps: Array<{ type: string; preview: string }>;
    decisionRecord?: DecisionLedgerRecord;
  }> {
    const res = await fetch('/ai/antigravity', {
      method: 'POST',
      headers: gaiaAuthSession.getAuthHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ ...params, stream: false }),
    });
    const data = (await res.json()) as {
      ok: boolean;
      interactionId: string;
      environmentId: string;
      status: string;
      text: string;
      steps: Array<{ type: string; preview: string }>;
      decisionRecord?: DecisionLedgerRecord;
      error?: string;
    };
    if (!res.ok || !data.ok) {
      throw new Error(data.error || `Antigravity HTTP ${res.status}`);
    }
    return data;
  }

  public async listWrappers(): Promise<WrapperDefinition[]> {
    const res = await fetch('/ai/wrappers', { headers: gaiaAuthSession.getAuthHeaders() });
    const data = (await res.json()) as { ok: boolean; wrappers?: WrapperDefinition[] };
    if (!res.ok || !data.ok) return [];
    return data.wrappers || [];
  }

  public async triggerWrapper(params: {
    wrapperId: string;
    prompt?: string;
    seedContext?: Record<string, unknown>;
  }): Promise<WrapperTriggerResult> {
    const res = await fetch('/ai/wrappers/trigger', {
      method: 'POST',
      headers: gaiaAuthSession.getAuthHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(params),
    });
    const data = (await res.json()) as WrapperTriggerResult;
    if (!res.ok || !data.ok) {
      throw new Error(data.error || `Wrapper trigger failed (HTTP ${res.status})`);
    }
    return data;
  }

  public async listVibeEngrams(): Promise<VibeEngramEntry[]> {
    const res = await fetch('/ai/vibe-engrams', { headers: gaiaAuthSession.getAuthHeaders() });
    const data = (await res.json()) as { ok: boolean; vibeEngrams?: VibeEngramEntry[] };
    return data.vibeEngrams || [];
  }

  public async addVibeEngram(params: {
    title: string;
    artist: string;
    moodTag?: string;
    energyScore?: number;
    contextNote?: string;
  }): Promise<VibeEngramEntry[]> {
    const res = await fetch('/ai/vibe-engrams', {
      method: 'POST',
      headers: gaiaAuthSession.getAuthHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(params),
    });
    const data = (await res.json()) as { ok: boolean; vibeEngrams?: VibeEngramEntry[]; error?: string };
    if (!res.ok || !data.ok) {
      throw new Error(data.error || `Failed to store Vibe Engram (HTTP ${res.status})`);
    }
    return data.vibeEngrams || [];
  }

  public async listDecisionLedger(): Promise<DecisionLedgerRecord[]> {
    const res = await fetch('/ai/decision-ledger', { headers: gaiaAuthSession.getAuthHeaders() });
    const data = (await res.json()) as { ok: boolean; records?: DecisionLedgerRecord[] };
    return data.records || [];
  }

  public async recordDecision(params: {
    sourceInstance: string;
    toolName: string;
    args?: Record<string, unknown>;
    resultSummary: string;
    verdict?: 'EXECUTED' | 'FAILED';
  }): Promise<DecisionLedgerRecord[]> {
    const res = await fetch('/ai/decision-ledger', {
      method: 'POST',
      headers: gaiaAuthSession.getAuthHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(params),
    });
    const data = (await res.json()) as { ok: boolean; records?: DecisionLedgerRecord[] };
    return data.records || [];
  }

  public buildCurlCommand(
    endpointPath: '/ai/antigravity' | '/ai/wrappers/trigger' | '/ai/dispatch',
    payload: Record<string, unknown>
  ): string {
    const origin = typeof window !== 'undefined' ? window.location.origin : 'https://ais-dev-q2sec7fnqvkkaksrgnd2ga-697850819377.us-east1.run.app';
    const compactJson = JSON.stringify(payload).replace(/'/g, "'\\''");
    return `curl -sS -X POST "${origin}${endpointPath}" \\\n  -H "Content-Type: application/json" \\\n  -d '${compactJson}'`;
  }

  public async runStartupAndNetworkAudit(): Promise<{
    ok: boolean;
    compliantNetworkRules: boolean;
    orderedPipelineReady: boolean;
    connectors: {
      geminiApi: string;
      stratumMiningPools: string;
      stripe: string;
      coinbase: string;
    };
    checks: Array<{ order: number; id: string; label: string; passed: boolean; detail: string }>;
    checkedAt: string;
  }> {
    const res = await fetch('/v1/system/startup-verify');
    const data = (await res.json()) as {
      ok: boolean;
      compliantNetworkRules: boolean;
      orderedPipelineReady: boolean;
      connectors: {
        geminiApi: string;
        stratumMiningPools: string;
        stripe: string;
        coinbase: string;
      };
      checks: Array<{ order: number; id: string; label: string; passed: boolean; detail: string }>;
      checkedAt: string;
      error?: string;
    };
    if (!res.ok) {
      throw new Error(data.error || `Startup verify failed (HTTP ${res.status})`);
    }
    return data;
  }

  public async runPowRewardE2ETest(params: {
    paymentRail: 'stripe' | 'coinbase';
    rewardTau: number;
    poolId?: string;
  }): Promise<{
    ok: boolean;
    powProof: { nonce: number; zeroBits: number; requiredBits: number; blockHash: string };
    poolResult: { poolId: string; validShare: boolean; reward: string; sharesAccepted: number };
    settlement: {
      provider: string;
      mode: string;
      simulated: boolean;
      chargeId: string;
      status: string;
      amountUsd?: number;
      cryptoAmount?: string;
      note?: string;
    };
    decisionRecord?: DecisionLedgerRecord;
    error?: string;
  }> {
    const res = await fetch('/v1/system/pow-reward-e2e', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
    });
    const data = (await res.json()) as {
      ok: boolean;
      powProof: { nonce: number; zeroBits: number; requiredBits: number; blockHash: string };
      poolResult: { poolId: string; validShare: boolean; reward: string; sharesAccepted: number };
      settlement: {
        provider: string;
        mode: string;
        simulated: boolean;
        chargeId: string;
        status: string;
        amountUsd?: number;
        cryptoAmount?: string;
        note?: string;
      };
      decisionRecord?: DecisionLedgerRecord;
      error?: string;
    };
    if (!res.ok || !data.ok) {
      throw new Error(data.error || `PoW E2E test failed (HTTP ${res.status})`);
    }
    return data;
  }

  public async getPaymentConnectorsStatus(): Promise<{
    ok: boolean;
    stripeMode: string;
    coinbaseMode: string;
    stratumPoolsMode: string;
  }> {
    const res = await fetch('/payments/status');
    return (await res.json()) as {
      ok: boolean;
      stripeMode: string;
      coinbaseMode: string;
      stratumPoolsMode: string;
    };
  }

  public async fetchLocalArchiveCatalog(): Promise<{
    ok: boolean;
    totalFiles: number;
    artifacts: Array<{
      fileName: string;
      sizeBytes: number;
      ext: string;
      relevanceScore: number;
      detectedKeywords: string[];
      excerpt: string;
      extractedCodeBlocks: string[];
    }>;
  }> {
    const res = await fetch('/v1/archive/catalog');
    const data = (await res.json()) as {
      ok: boolean;
      totalFiles: number;
      artifacts: Array<{
        fileName: string;
        sizeBytes: number;
        ext: string;
        relevanceScore: number;
        detectedKeywords: string[];
        excerpt: string;
        extractedCodeBlocks: string[];
      }>;
      error?: string;
    };
    if (!res.ok || !data.ok) {
      throw new Error(data.error || `Archive catalog failed (HTTP ${res.status})`);
    }
    return data;
  }

  public async synthesizeDriveKnowledge(params: {
    source: 'GOOGLE_DRIVE' | 'LOCAL_ARCHIVE' | 'LOCAL_DEVICE';
    artifacts?: Array<Record<string, unknown>>;
    focusGoal?: string;
  }): Promise<{
    ok: boolean;
    source: string;
    artifactsAnalyzed: number;
    synthesis: {
      executiveSummary: string;
      algorithms: Array<{
        name: string;
        sourceFile: string;
        mathematicalCore: string;
        integrationTarget: string;
        gainSummary: string;
      }>;
      concepts: Array<{
        title: string;
        domain: string;
        actionableUpgrade: string;
      }>;
      engramSnippets: Array<{
        title: string;
        rationale: string;
        polyglotStepCode: string;
      }>;
      recommendedParams: {
        difficultyBits: number;
        primeModulus: number;
        sparseMoEThreshold: number;
        note: string;
      };
    };
    decisionRecord?: DecisionLedgerRecord;
    timestamp: string;
  }> {
    const res = await fetch('/ai/drive-synthesize', {
      method: 'POST',
      headers: gaiaAuthSession.getAuthHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(params),
    });
    const data = (await res.json()) as {
      ok: boolean;
      source: string;
      artifactsAnalyzed: number;
      synthesis: {
        executiveSummary: string;
        algorithms: Array<{
          name: string;
          sourceFile: string;
          mathematicalCore: string;
          integrationTarget: string;
          gainSummary: string;
        }>;
        concepts: Array<{
          title: string;
          domain: string;
          actionableUpgrade: string;
        }>;
        engramSnippets: Array<{
          title: string;
          rationale: string;
          polyglotStepCode: string;
        }>;
        recommendedParams: {
          difficultyBits: number;
          primeModulus: number;
          sparseMoEThreshold: number;
          note: string;
        };
      };
      decisionRecord?: DecisionLedgerRecord;
      timestamp: string;
      error?: string;
    };
    if (!res.ok || !data.ok) {
      throw new Error(data.error || `Drive knowledge synthesis failed (HTTP ${res.status})`);
    }
    return data;
  }

  public async resetInstance(instanceId: AiInstanceId): Promise<void> {
    const res = await fetch('/ai/reset', {
      method: 'POST',
      headers: gaiaAuthSession.getAuthHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify({ instanceId }),
    });
    if (!res.ok) {
      throw new Error(`Reset failed (HTTP ${res.status})`);
    }
  }
}

export const aiInstancesCoordinator = new AiInstancesCoordinator();

if (typeof window !== 'undefined') {
  (window as unknown as Record<string, unknown>).GaiaAiInstances = aiInstancesCoordinator;
}
