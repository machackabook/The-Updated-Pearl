/**
 * Client Coordinator for Server-Backed Gemini AI Instances
 * Communicates with Express /ai/* routes (no client-side @google/genai keys).
 */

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

class AiInstancesCoordinator {
  public async listInstances(): Promise<AiInstanceInfo[]> {
    const res = await fetch('/ai/instances');
    const data = (await res.json()) as { ok: boolean; instances?: AiInstanceInfo[]; error?: string };
    if (!res.ok || !data.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data.instances || [];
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
      headers: { 'Content-Type': 'application/json' },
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
      headers: { 'Content-Type': 'application/json' },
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
        try {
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
        } catch (e) {
          if (e instanceof Error && !e.message.includes('JSON')) {
            throw e;
          }
        }
      }
    }

    return { text: accumulated, ...finalMeta };
  }

  public async resetInstance(instanceId: AiInstanceId): Promise<void> {
    const res = await fetch('/ai/reset', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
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
