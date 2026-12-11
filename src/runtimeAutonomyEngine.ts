/**
 * GAIA Runtime Autonomy, MCP Endpoint Coordinator & Local Device File Access Bridge
 * - Runs continuous runtime cycles (learningRate = 99 default) integrating Drive, Local Archive,
 *   Mounted Local Device Files, Conductive Arbitrage Spreads, Mining Pool MoE Optimization & MCP tools.
 */
import { gaiaDriveAlgorithms } from './driveAlgorithmsEngine.ts';
import { gaiaAuthSession } from './authSessionClient.ts';
import {
  deepCrawlGoogleDrive,
  extractCompactCodeBlocks,
  getDriveBridgeState,
  scoreArtifactSignal,
  type DriveKnowledgeArtifact,
} from './drivePackageBridge.ts';

export interface AutonomyRuntimeConfig {
  learningRate: number; // 1..99 (default 99)
  crawlDepthPages: number;
  crawlMaxFiles: number;
  signalMinThreshold: number;
  arbitrageMinEdgeBps: number;
  continuousLoopEnabled: boolean;
  loopIntervalSec: number;
  autoMintEngrams: boolean;
  autoApplyPoolArbitrage: boolean;
}

export interface McpEndpointRecord {
  id: string;
  name: string;
  url: string;
  transport: 'http-jsonrpc' | 'sse-jsonrpc';
  enabled: boolean;
  status: 'CONNECTED' | 'UNVERIFIED' | 'ERROR';
  protocolVersion: string;
  tools: Array<{ name: string; description: string }>;
  resources: Array<{ uri: string; name: string }>;
  lastCheckedAt: string | null;
  lastError?: string | null;
}

export interface DeviceKnowledgeArtifact extends DriveKnowledgeArtifact {
  relativePath: string;
  sourceKind: 'DEVICE_DIR' | 'DEVICE_FILES';
}

export interface RuntimeCycleSummary {
  cycleNumber: number;
  timestamp: string;
  learningRate: number;
  sourcesScanned: string[];
  arbitrage: ReturnType<typeof gaiaDriveAlgorithms.runMiningArbitrageStep>;
  newSealedCount: number;
  mcpEndpointsActive: number;
  note: string;
}

class GaiaRuntimeAutonomyCoordinator {
  public config: AutonomyRuntimeConfig = {
    learningRate: 99,
    crawlDepthPages: 8,
    crawlMaxFiles: 40,
    signalMinThreshold: 1,
    arbitrageMinEdgeBps: 1.5,
    continuousLoopEnabled: true,
    loopIntervalSec: 45,
    autoMintEngrams: true,
    autoApplyPoolArbitrage: true,
  };

  public deviceArtifacts: DeviceKnowledgeArtifact[] = [];
  public deviceFolderName = '';
  public deviceFilesTotal = 0;
  public mcpEndpoints: McpEndpointRecord[] = [];
  public cycleHistory: RuntimeCycleSummary[] = [];
  public cycleCount = 0;
  public isRunningCycle = false;
  public nextCycleAtMs = 0;

  private dirHandle: unknown = null;
  private loopTimer: ReturnType<typeof setInterval> | null = null;
  private seenDeviceHashes = new Set<string>();
  private seenDriveHashes = new Set<string>();

  public async init(): Promise<void> {
    await this.syncConfigFromServer();
    await this.refreshMcpEndpoints();
    this.scheduleLoop();
    // Kick off first background convergence cycle cleanly 3.5s after mount
    setTimeout(() => {
      if (this.config.continuousLoopEnabled && this.cycleCount === 0) {
        void this.runContinuousCycle('BOOT_AUTONOMY');
      }
    }, 3500);
  }

  private emitUpdate(eventName = 'gaia-runtime-autonomy-tick'): void {
    window.dispatchEvent(
      new CustomEvent(eventName, {
        detail: {
          config: this.config,
          cycleCount: this.cycleCount,
          latestCycle: this.cycleHistory[0] || null,
          deviceFilesTotal: this.deviceFilesTotal,
          deviceQualifiedCount: this.deviceArtifacts.length,
          deviceFolderName: this.deviceFolderName,
          mcpEndpoints: this.mcpEndpoints,
          nextCycleAtMs: this.nextCycleAtMs,
        },
      })
    );
  }

  public async syncConfigFromServer(): Promise<AutonomyRuntimeConfig> {
    try {
      const tok = gaiaAuthSession.getToken();
      if (!tok) return this.config;
      const res = await fetch('/ai/autonomy-config', {
        headers: gaiaAuthSession.getAuthHeaders(),
      });
      if (res.ok) {
        const data = (await res.json()) as { ok?: boolean; config?: Partial<AutonomyRuntimeConfig> };
        if (data.ok && data.config) {
          this.config = { ...this.config, ...data.config };
        }
      }
    } catch {
      // keep default LR=99
    }
    this.emitUpdate();
    return this.config;
  }

  public async updateConfig(patch: Partial<AutonomyRuntimeConfig>): Promise<AutonomyRuntimeConfig> {
    this.config = {
      ...this.config,
      ...patch,
      learningRate: Math.max(1, Math.min(99, Math.round(patch.learningRate ?? this.config.learningRate))),
      crawlDepthPages: Math.max(1, Math.min(10, Math.round(patch.crawlDepthPages ?? this.config.crawlDepthPages))),
      crawlMaxFiles: Math.max(5, Math.min(60, Math.round(patch.crawlMaxFiles ?? this.config.crawlMaxFiles))),
      signalMinThreshold: Math.max(0, Math.min(20, Number(patch.signalMinThreshold ?? this.config.signalMinThreshold))),
      arbitrageMinEdgeBps: Math.max(0.5, Math.min(50, Number(patch.arbitrageMinEdgeBps ?? this.config.arbitrageMinEdgeBps))),
      loopIntervalSec: Math.max(15, Math.min(300, Math.round(patch.loopIntervalSec ?? this.config.loopIntervalSec))),
    };
    try {
      if (gaiaAuthSession.getToken()) {
        await fetch('/ai/autonomy-config', {
          method: 'POST',
          headers: gaiaAuthSession.getAuthHeaders({ 'Content-Type': 'application/json' }),
          body: JSON.stringify(this.config),
        });
      }
    } catch {
      // non-fatal
    }
    this.scheduleLoop();
    this.emitUpdate();
    return this.config;
  }

  public scheduleLoop(): void {
    if (this.loopTimer) {
      clearInterval(this.loopTimer);
      this.loopTimer = null;
    }
    if (!this.config.continuousLoopEnabled) {
      this.nextCycleAtMs = 0;
      return;
    }
    const intervalMs = this.config.loopIntervalSec * 1000;
    this.nextCycleAtMs = Date.now() + intervalMs;
    this.loopTimer = setInterval(() => {
      if (this.config.continuousLoopEnabled && !this.isRunningCycle) {
        this.nextCycleAtMs = Date.now() + intervalMs;
        void this.runContinuousCycle('SCHEDULED_RUNTIME');
      }
    }, intervalMs);
  }

  // =========================================================================
  // LOCAL DEVICE FILE ACCESS (File System Access API + Iframe-Safe Fallback)
  // =========================================================================
  public async pickLocalDeviceDirectory(): Promise<{
    usedFallback: boolean;
    folderName: string;
    totalFiles: number;
    qualifiedFiles: number;
    error?: string;
  }> {
    const win = window as unknown as {
      showDirectoryPicker?: (opts?: { mode?: string }) => Promise<{
        name: string;
        values: () => AsyncIterable<{
          kind: 'file' | 'directory';
          name: string;
          getFile?: () => Promise<File>;
        }>;
      }>;
    };

    if (typeof win.showDirectoryPicker === 'function') {
      try {
        const handle = await win.showDirectoryPicker({ mode: 'read' });
        this.dirHandle = handle;
        this.deviceFolderName = handle.name || 'DeviceDirectory';
        const files: Array<{ file: File; path: string }> = [];
        await this.collectFromDirectoryHandle(handle, '', files, 120);
        await this.ingestLocalFilesList(files, 'DEVICE_DIR', this.deviceFolderName);
        return {
          usedFallback: false,
          folderName: this.deviceFolderName,
          totalFiles: this.deviceFilesTotal,
          qualifiedFiles: this.deviceArtifacts.length,
        };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (err instanceof DOMException && err.name === 'AbortError') {
          return { usedFallback: false, folderName: '', totalFiles: 0, qualifiedFiles: 0, error: 'Selection cancelled.' };
        }
        // In cross-origin iframe previews, showDirectoryPicker throws SecurityError -> signal fallback input
        if (msg.toLowerCase().includes('cross origin') || msg.toLowerCase().includes('security') || msg.toLowerCase().includes('sub frame')) {
          return { usedFallback: true, folderName: '', totalFiles: 0, qualifiedFiles: 0 };
        }
        return { usedFallback: true, folderName: '', totalFiles: 0, qualifiedFiles: 0 };
      }
    }
    return { usedFallback: true, folderName: '', totalFiles: 0, qualifiedFiles: 0 };
  }

  private async collectFromDirectoryHandle(
    dir: unknown,
    prefix: string,
    out: Array<{ file: File; path: string }>,
    limit: number
  ): Promise<void> {
    if (out.length >= limit) return;
    const d = dir as {
      values: () => AsyncIterable<{ kind: string; name: string; getFile?: () => Promise<File> }>;
    };
    for await (const entry of d.values()) {
      if (out.length >= limit) break;
      const name = entry.name || '';
      if (name.startsWith('.') || name === 'node_modules' || name === 'dist' || name === '__pycache__') continue;
      const relPath = prefix ? `${prefix}/${name}` : name;
      if (entry.kind === 'file' && typeof entry.getFile === 'function') {
        const file = await entry.getFile();
        out.push({ file, path: relPath });
      } else if (entry.kind === 'directory' && prefix.split('/').length < 4) {
        await this.collectFromDirectoryHandle(entry, relPath, out, limit);
      }
    }
  }

  public async ingestBrowserFileList(fileList: FileList | File[]): Promise<{
    folderName: string;
    totalFiles: number;
    qualifiedFiles: number;
  }> {
    const arr = Array.from(fileList || []).slice(0, 120);
    const items = arr.map((file) => {
      const webkitPath = (file as unknown as { webkitRelativePath?: string }).webkitRelativePath;
      return { file, path: webkitPath || file.name };
    });
    const firstRel = items[0]?.path || '';
    const folder = firstRel.includes('/') ? firstRel.split('/')[0] : 'LocalDeviceSelection';
    await this.ingestLocalFilesList(items, 'DEVICE_FILES', folder);
    return {
      folderName: this.deviceFolderName,
      totalFiles: this.deviceFilesTotal,
      qualifiedFiles: this.deviceArtifacts.length,
    };
  }

  private async ingestLocalFilesList(
    items: Array<{ file: File; path: string }>,
    sourceKind: 'DEVICE_DIR' | 'DEVICE_FILES',
    folderName: string
  ): Promise<void> {
    this.deviceFolderName = folderName;
    this.deviceFilesTotal = items.length;
    const parsed: DeviceKnowledgeArtifact[] = [];

    for (const { file, path: relPath } of items) {
      if (file.size === 0 || file.size > 524288) continue;
      const isText =
        file.type.startsWith('text/') ||
        file.type.includes('json') ||
        file.type.includes('javascript') ||
        /\.(py|ts|tsx|js|jsx|rs|c|cpp|h|glsl|wgsl|md|txt|json|yaml|yml|html|sql|sh|csv|sol)$/i.test(file.name);
      if (!isText) continue;

      try {
        const raw = await file.text();
        const body = raw.slice(0, 6000);
        const modIso = file.lastModified ? new Date(file.lastModified).toISOString() : '';
        const { score, keywords, breakdown } = scoreArtifactSignal(file.name, body, modIso);
        if (score < this.config.signalMinThreshold) continue;
        const codeBlocks = extractCompactCodeBlocks(body);
        parsed.push({
          fileId: `dev:${relPath}`,
          fileName: file.name,
          relativePath: relPath,
          sourceKind,
          mimeType: file.type || 'text/plain',
          modifiedTime: modIso,
          sizeBytes: file.size,
          relevanceScore: score,
          discernment: breakdown,
          detectedKeywords: keywords,
          extractedCodeBlocks: codeBlocks,
          excerpt: body.slice(0, 1400),
        });
      } catch {
        // skip binary/unreadable
      }
    }

    parsed.sort((a, b) => b.relevanceScore - a.relevanceScore);
    this.deviceArtifacts = parsed;
    this.emitUpdate();
  }

  // =========================================================================
  // MCP ENDPOINTS ("MCP POINTS") CLIENT COORDINATOR
  // =========================================================================
  public async refreshMcpEndpoints(): Promise<McpEndpointRecord[]> {
    try {
      const res = await fetch('/v1/mcp/endpoints');
      if (res.ok) {
        const data = (await res.json()) as { ok?: boolean; endpoints?: McpEndpointRecord[] };
        if (data.ok && Array.isArray(data.endpoints)) {
          this.mcpEndpoints = data.endpoints;
          this.emitUpdate();
        }
      }
    } catch {
      // non-fatal
    }
    return this.mcpEndpoints;
  }

  public async registerMcpEndpoint(params: { name: string; url: string; authHeader?: string }): Promise<{
    ok: boolean;
    endpoint?: McpEndpointRecord;
    error?: string;
  }> {
    const res = await fetch('/v1/mcp/endpoints', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
    });
    const data = (await res.json()) as {
      ok: boolean;
      endpoint?: McpEndpointRecord;
      endpoints?: McpEndpointRecord[];
      error?: string;
    };
    if (Array.isArray(data.endpoints)) {
      this.mcpEndpoints = data.endpoints;
    }
    this.emitUpdate();
    return data;
  }

  public async removeMcpEndpoint(id: string): Promise<void> {
    const res = await fetch(`/v1/mcp/endpoints/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (res.ok) {
      const data = (await res.json()) as { endpoints?: McpEndpointRecord[] };
      if (Array.isArray(data.endpoints)) this.mcpEndpoints = data.endpoints;
      this.emitUpdate();
    }
  }

  public async callMcpTool(params: {
    endpointId: string;
    toolName: string;
    argumentsObj?: Record<string, unknown>;
  }): Promise<{ ok: boolean; result?: unknown; summary?: string; error?: string }> {
    const res = await fetch('/v1/mcp/call', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(params),
    });
    return (await res.json()) as { ok: boolean; result?: unknown; summary?: string; error?: string };
  }

  // =========================================================================
  // CONTINUOUS RUNTIME OPTIMIZATION + DRIVE/DEVICE/MCP + ARBITRAGE/MINING CYCLE
  // =========================================================================
  public async runContinuousCycle(triggerSource = 'MANUAL'): Promise<RuntimeCycleSummary> {
    if (this.isRunningCycle && this.cycleHistory.length > 0) {
      return this.cycleHistory[0];
    }
    this.isRunningCycle = true;
    this.cycleCount += 1;
    const sourcesScanned: string[] = ['LOCAL_ARCHIVE_39'];
    let newSealedCount = 0;

    try {
      // 1. Refresh directory handle if live FileSystemDirectoryHandle is mounted
      if (this.dirHandle) {
        try {
          const files: Array<{ file: File; path: string }> = [];
          await this.collectFromDirectoryHandle(this.dirHandle, '', files, 120);
          await this.ingestLocalFilesList(files, 'DEVICE_DIR', this.deviceFolderName || 'MountedDir');
        } catch {
          // permission may require user gesture again
        }
      }
      if (this.deviceArtifacts.length > 0) {
        sourcesScanned.push(`DEVICE(${this.deviceArtifacts.length})`);
        for (const art of this.deviceArtifacts.slice(0, 3)) {
          const sigKey = `${art.relativePath}:${art.sizeBytes}:${art.modifiedTime}`;
          if (!this.seenDeviceHashes.has(sigKey)) {
            this.seenDeviceHashes.add(sigKey);
            gaiaDriveAlgorithms.sealDiscoveryIntoMMR(
              art.fileName,
              `DEVICE:${art.relativePath}`,
              `score=${art.relevanceScore}, class=${art.discernment.primaryClass}`
            );
            newSealedCount++;
          }
        }
      }

      // 2. If signed into Google Drive with an active token, run incremental background discernment sweep
      const driveState = getDriveBridgeState();
      if (driveState.signedIn && driveState.hasToken) {
        try {
          const crawl = await deepCrawlGoogleDrive({
            maxPages: Math.min(4, this.config.crawlDepthPages),
            maxContentReads: Math.min(12, this.config.crawlMaxFiles),
            minScore: this.config.signalMinThreshold,
          });
          if (crawl.ok && crawl.artifacts.length > 0) {
            sourcesScanned.push(`GOOGLE_DRIVE(${crawl.artifacts.length})`);
            for (const art of crawl.artifacts.slice(0, 3)) {
              const sigKey = `${art.fileId}:${art.modifiedTime}`;
              if (!this.seenDriveHashes.has(sigKey)) {
                this.seenDriveHashes.add(sigKey);
                gaiaDriveAlgorithms.sealDiscoveryIntoMMR(
                  art.fileName,
                  `DRIVE:${art.discernment.primaryClass}`,
                  `score=${art.relevanceScore}, kw=${art.detectedKeywords.slice(0, 4).join(',')}`
                );
                newSealedCount++;
              }
            }
          }
        } catch {
          // ignore transient token expiry inside background loop
        }
      }

      // 3. Run cross-domain Conductive StableSwap arbitrage + Sparse MoE mining optimization at LR=99
      const arb = gaiaDriveAlgorithms.runMiningArbitrageStep({
        learningRate: this.config.learningRate,
        minArbitrageEdgeBps: this.config.arbitrageMinEdgeBps,
      });

      // 4. Report arbitrage & cycle metrics to server ledger
      try {
        await fetch('/v1/runtime/arbitrage-mining-cycle', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            triggerSource,
            cycleNumber: this.cycleCount,
            learningRate: this.config.learningRate,
            sourcesScanned,
            newSealedCount,
            arbitrage: arb,
          }),
        });
      } catch {
        // non-fatal
      }

      const mcpActive = this.mcpEndpoints.filter((e) => e.enabled && e.status === 'CONNECTED').length;
      if (mcpActive > 0) sourcesScanned.push(`MCP(${mcpActive})`);

      const summary: RuntimeCycleSummary = {
        cycleNumber: this.cycleCount,
        timestamp: new Date().toISOString(),
        learningRate: this.config.learningRate,
        sourcesScanned,
        arbitrage: arb,
        newSealedCount,
        mcpEndpointsActive: mcpActive,
        note: arb.executed
          ? `Arb ${arb.bestPair} (${arb.direction}) +${arb.netArbitrageEdgeBps}bps net -> ${arb.recommendedPoolId} (${arb.primaryMoEExpert})`
          : `Spread ${arb.netArbitrageEdgeBps}bps < ${this.config.arbitrageMinEdgeBps}bps floor · Pool=${arb.recommendedPoolId}`,
      };

      this.cycleHistory.unshift(summary);
      if (this.cycleHistory.length > 24) this.cycleHistory.length = 24;
      this.emitUpdate();
      return summary;
    } finally {
      this.isRunningCycle = false;
    }
  }
}

export const gaiaRuntimeAutonomy = new GaiaRuntimeAutonomyCoordinator();

export function initRuntimeAutonomyEngine(): void {
  if (typeof window !== 'undefined') {
    (window as unknown as Record<string, unknown>).GaiaRuntimeAutonomy = gaiaRuntimeAutonomy;
    void gaiaRuntimeAutonomy.init();
  }
}
