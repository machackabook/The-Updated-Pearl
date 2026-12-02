/**
 * Linear Computational Workflow Orchestrator (GAIA / NEXUS)
 * Connects Creed Admittance -> ADL Scheduler -> PoW Kernel -> Stratum Pool Submit
 * -> Stake & Reward Accumulator -> Memory Fabric & AI Instance Context in a strict linear chain.
 * Designed so rendering remains untouched while every procedure executes sequentially within
 * the scope and shared context of the next procedure.
 */

export type LinearStageStatus = 'PENDING' | 'RUNNING' | 'COMPLETED' | 'SKIPPED' | 'HALTED';

export interface LinearStageTelemetry {
  id: string;
  order: number;
  label: string;
  status: LinearStageStatus;
  durationMs: number;
  summary: string;
  updatedAt: string;
}

export interface StakeBreakdownMetrics {
  primaryStakeTau: number;
  poolBonusTau: number;
  vDiskFloorTau: number;
  totalTau: number;
}

export interface LinearWorkflowContext {
  runId: string;
  triggerSource: string;
  startedAt: number;
  blockIndex?: number;
  nonce?: number;
  blockHash?: string;
  zeroBits?: number;
  difficultyBits?: number;
  hashRate?: number;
  poolId?: string;
  poolShareAccepted?: boolean;
  poolBonusDelta?: number;
  creedVerdict?: string;
  adlAdmissionId?: string;
  v5NodeId?: number;
  merkleRoot?: string;
  stakeSnapshot?: {
    totalStakedTau: number;
    accumulatedRewardTau: number;
    activeStakesCount: number;
    blocksRemaining: number;
    rewardWeight: number;
    breakdown: StakeBreakdownMetrics;
  };
  aiRecommendation?: string;
  artifacts: Record<string, unknown>;
  halted: boolean;
  haltReason?: string;
}

export type LinearStageHandler = (
  ctx: LinearWorkflowContext,
  next: () => Promise<LinearWorkflowContext> | LinearWorkflowContext
) => Promise<LinearWorkflowContext> | LinearWorkflowContext;

export interface LinearStageDefinition {
  id: string;
  order: number;
  label: string;
  handler: LinearStageHandler;
}

export interface LinearPipelineSnapshot {
  runId: string;
  triggerSource: string;
  totalRuns: number;
  lastRunMs: number;
  halted: boolean;
  haltReason?: string;
  stages: LinearStageTelemetry[];
  lastContext: Partial<LinearWorkflowContext>;
}

type SnapshotListener = (snapshot: LinearPipelineSnapshot) => void;

class GaiaLinearWorkflowEngine {
  private stages: LinearStageDefinition[] = [];
  private telemetry: Map<string, LinearStageTelemetry> = new Map();
  private listeners: Set<SnapshotListener> = new Set();
  private totalRuns = 0;
  private isExecuting = false;
  private lastSnapshot: LinearPipelineSnapshot = {
    runId: 'BOOT',
    triggerSource: 'INIT',
    totalRuns: 0,
    lastRunMs: 0,
    halted: false,
    stages: [],
    lastContext: {},
  };

  public registerStage(def: LinearStageDefinition): void {
    const idx = this.stages.findIndex((s) => s.id === def.id);
    if (idx >= 0) {
      this.stages[idx] = def;
    } else {
      this.stages.push(def);
    }
    this.stages.sort((a, b) => a.order - b.order);
    if (!this.telemetry.has(def.id)) {
      this.telemetry.set(def.id, {
        id: def.id,
        order: def.order,
        label: def.label,
        status: 'PENDING',
        durationMs: 0,
        summary: 'Registered in linear pipeline',
        updatedAt: new Date().toISOString(),
      });
    }
  }

  public setStagesOrder(orderedIds: string[]): void {
    const orderMap = new Map<string, number>();
    orderedIds.forEach((id, i) => orderMap.set(id, i + 1));
    this.stages.forEach((s) => {
      if (orderMap.has(s.id)) {
        s.order = orderMap.get(s.id)!;
      }
    });
    this.stages.sort((a, b) => a.order - b.order);
    this.emitSnapshot(this.lastSnapshot);
  }

  public subscribe(fn: SnapshotListener): () => void {
    this.listeners.add(fn);
    return () => {
      this.listeners.delete(fn);
    };
  }

  public getPipelineSnapshot(): LinearPipelineSnapshot {
    return this.lastSnapshot;
  }

  private emitSnapshot(snap: LinearPipelineSnapshot): void {
    this.lastSnapshot = snap;
    this.listeners.forEach((fn) => {
      try {
        fn(snap);
      } catch {
        // Ignore subscriber errors
      }
    });
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('gaia-linear-workflow-updated', { detail: snap }));
    }
  }

  public async runPipeline(
    triggerSource: string,
    seedContext: Partial<LinearWorkflowContext> = {}
  ): Promise<LinearWorkflowContext> {
    const runId = `WF-${(++this.totalRuns).toString().padStart(5, '0')}`;
    const ctx: LinearWorkflowContext = {
      runId,
      triggerSource,
      startedAt: performance.now(),
      artifacts: {},
      halted: false,
      ...seedContext,
    };

    if (this.stages.length === 0 || this.isExecuting) {
      return ctx;
    }

    this.isExecuting = true;
    const ordered = this.stages.slice().sort((a, b) => a.order - b.order);

    const dispatchAt = async (index: number): Promise<LinearWorkflowContext> => {
      if (index >= ordered.length || ctx.halted) {
        return ctx;
      }
      const stage = ordered[index];
      const t0 = performance.now();
      this.telemetry.set(stage.id, {
        id: stage.id,
        order: stage.order,
        label: stage.label,
        status: 'RUNNING',
        durationMs: 0,
        summary: 'Executing…',
        updatedAt: new Date().toISOString(),
      });

      let nextCalled = false;
      const next = async (): Promise<LinearWorkflowContext> => {
        if (nextCalled) return ctx;
        nextCalled = true;
        return dispatchAt(index + 1);
      };

      try {
        const resultCtx = await stage.handler(ctx, next);
        const dt = Number((performance.now() - t0).toFixed(2));
        const stageNote = typeof ctx.artifacts[`${stage.id}:summary`] === 'string'
          ? String(ctx.artifacts[`${stage.id}:summary`])
          : (ctx.halted ? ctx.haltReason || 'Halted' : 'Completed cleanly');
        this.telemetry.set(stage.id, {
          id: stage.id,
          order: stage.order,
          label: stage.label,
          status: ctx.halted ? 'HALTED' : 'COMPLETED',
          durationMs: dt,
          summary: stageNote,
          updatedAt: new Date().toISOString(),
        });
        if (!nextCalled && !ctx.halted) {
          await dispatchAt(index + 1);
        }
        return resultCtx || ctx;
      } catch (err) {
        const dt = Number((performance.now() - t0).toFixed(2));
        ctx.halted = true;
        ctx.haltReason = err instanceof Error ? err.message : String(err);
        this.telemetry.set(stage.id, {
          id: stage.id,
          order: stage.order,
          label: stage.label,
          status: 'HALTED',
          durationMs: dt,
          summary: ctx.haltReason,
          updatedAt: new Date().toISOString(),
        });
        return ctx;
      }
    };

    try {
      await dispatchAt(0);
    } finally {
      this.isExecuting = false;
      const totalMs = Number((performance.now() - ctx.startedAt).toFixed(2));
      this.emitSnapshot({
        runId: ctx.runId,
        triggerSource: ctx.triggerSource,
        totalRuns: this.totalRuns,
        lastRunMs: totalMs,
        halted: ctx.halted,
        haltReason: ctx.haltReason,
        stages: ordered.map((s) => this.telemetry.get(s.id)!).filter(Boolean),
        lastContext: {
          runId: ctx.runId,
          triggerSource: ctx.triggerSource,
          blockIndex: ctx.blockIndex,
          difficultyBits: ctx.difficultyBits,
          hashRate: ctx.hashRate,
          poolId: ctx.poolId,
          poolShareAccepted: ctx.poolShareAccepted,
          creedVerdict: ctx.creedVerdict,
          stakeSnapshot: ctx.stakeSnapshot,
        },
      });
    }

    return ctx;
  }
}

export const gaiaLinearWorkflow = new GaiaLinearWorkflowEngine();

if (typeof window !== 'undefined') {
  (window as unknown as Record<string, unknown>).GaiaLinearWorkflow = gaiaLinearWorkflow;
  window.dispatchEvent(new CustomEvent('gaia-linear-workflow-ready', { detail: gaiaLinearWorkflow }));
}
