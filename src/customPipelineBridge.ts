/**
 * Anima / Terrestrial Mesh — Custom Pipeline Architecture & Seq2Seq Sparse Bridge (Specification 1.0)
 * TypeScript / Node.js Engine
 */

import crypto from 'node:crypto';

export function sha256Hex(text: string): string {
  return crypto.createHash('sha256').update(text).digest('hex');
}

export function deriveKiWords(payload: unknown): [string, [string, string, string, string]] {
  const canonical = JSON.stringify(payload, Object.keys(payload as object).sort());
  const digest = sha256Hex(canonical);
  const words: [string, string, string, string] = [
    digest.slice(0, 16),
    digest.slice(16, 32),
    digest.slice(32, 48),
    digest.slice(48, 64),
  ];
  return [digest, words];
}

function sigmoid(x: number): number {
  if (x >= 0) {
    const z = Math.exp(-Math.min(x, 60.0));
    return 1.0 / (1.0 + z);
  }
  const z = Math.exp(Math.max(x, -60.0));
  return z / (1.0 + z);
}

function tanh(x: number): number {
  return Math.tanh(Math.max(-60.0, Math.min(60.0, x)));
}

function matvec(mat: number[][], vec: number[], bias?: number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < mat.length; i++) {
    let acc = bias ? bias[i] : 0.0;
    const row = mat[i];
    for (let j = 0; j < row.length; j++) {
      acc += row[j] * vec[j];
    }
    out.push(acc);
  }
  return out;
}

function vecAdd(a: number[], b: number[]): number[] {
  return a.map((val, idx) => val + b[idx]);
}

function vecHadamard(a: number[], b: number[]): number[] {
  return a.map((val, idx) => val * b[idx]);
}

function initMatrix(rows: number, cols: number, seed: number, scale = 0.1): number[][] {
  let s = seed;
  const rnd = () => {
    s = (s * 9301 + 49297) % 233280;
    return (s / 233280) * 2 * scale - scale;
  };
  const mat: number[][] = [];
  for (let i = 0; i < rows; i++) {
    const row: number[] = [];
    for (let j = 0; j < cols; j++) {
      row.push(rnd());
    }
    mat.push(row);
  }
  return mat;
}

export class CustomPipelineArchitecture {
  public subMeshId: string;
  public embeddingDim: number;
  public hiddenDim: number;
  public channels: number;
  public sparsityThreshold: number;
  public l2Reg: number;
  public E_K: Record<string, number[]> = {};
  public thetaEnc: number[][];
  public thetaPool: number[][];
  public thetaDense: number[][];
  public prunedParameterCount = 0;
  public compressionHistory: Array<any> = [];

  constructor(
    subMeshId: string,
    embeddingDim = 8,
    hiddenDim = 16,
    channels = 4,
    sparsityThreshold = 0.05,
    l2Reg = 1e-3,
    seed = 42
  ) {
    this.subMeshId = subMeshId;
    this.embeddingDim = embeddingDim;
    this.hiddenDim = hiddenDim;
    this.channels = channels;
    this.sparsityThreshold = sparsityThreshold;
    this.l2Reg = l2Reg;
    this.thetaEnc = initMatrix(hiddenDim, embeddingDim * 3, seed, 0.1);
    this.thetaPool = initMatrix(hiddenDim, hiddenDim, seed + 1, 0.1);
    this.thetaDense = initMatrix(channels, hiddenDim, seed + 2, 0.1);
  }

  public registerVertices(vertices: string[]): void {
    let s = 1337;
    const rnd = () => {
      s = (s * 9301 + 49297) % 233280;
      return (s / 233280) * 0.5 - 0.25;
    };
    for (const v of new Set(vertices).values()) {
      if (!this.E_K[v]) {
        const emb: number[] = [];
        for (let i = 0; i < this.embeddingDim; i++) emb.push(rnd());
        this.E_K[v] = emb;
      }
    }
  }

  public forwardTriplet(a: string, b: string, c: string): number[] {
    if (!this.E_K[a] || !this.E_K[b] || !this.E_K[c]) {
      throw new Error(`Triplet (${a}, ${b}, ${c}) outside V_K`);
    }
    const concat = [...this.E_K[a], ...this.E_K[b], ...this.E_K[c]];
    const enc = matvec(this.thetaEnc, concat).map((v) => Math.max(0.0, v));
    const pooled = matvec(this.thetaPool, enc).map((v) => Math.max(0.0, v));
    return matvec(this.thetaDense, pooled);
  }

  public hatchetChopmanRoutine(magnitudeFloor?: number, decayFactor = 0.95): Record<string, unknown> {
    const threshold = magnitudeFloor !== undefined ? magnitudeFloor : this.sparsityThreshold;
    let chopped = 0;
    let total = 0;

    const pruneMat = (mat: number[][]) => {
      for (let r = 0; r < mat.length; r++) {
        for (let c = 0; c < mat[r].length; c++) {
          total++;
          const w = mat[r][c];
          if (Math.abs(w) < threshold) {
            if (w !== 0.0) chopped++;
            mat[r][c] = 0.0;
          } else {
            mat[r][c] = w * decayFactor;
          }
        }
      }
    };

    pruneMat(this.thetaEnc);
    pruneMat(this.thetaPool);
    pruneMat(this.thetaDense);

    this.prunedParameterCount += chopped;
    let nonZero = 0;
    for (const mat of [this.thetaEnc, this.thetaPool, this.thetaDense]) {
      for (const row of mat) {
        for (const val of row) {
          if (val !== 0.0) nonZero++;
        }
      }
    }

    return {
      routine: 'hatchetchopman_routine',
      threshold_applied: threshold,
      weights_chopped_this_pass: chopped,
      total_weights: total,
      active_non_zero_weights: nonZero,
      density_ratio: Number((nonZero / Math.max(1, total)).toFixed(6)),
    };
  }

  public objectiveFunction(relations: Array<[string, string, string]>, targets?: number[][]): Record<string, number> {
    if (relations.length === 0) {
      return { total_loss: 0, reconstruction_loss: 0, l2_penalty: 0, l1_penalty: 0 };
    }
    let reconLoss = 0;
    for (let i = 0; i < relations.length; i++) {
      const [a, b, c] = relations[i];
      const pred = this.forwardTriplet(a, b, c);
      const tgt = targets && targets[i] ? targets[i] : new Array(this.channels).fill(1.0);
      for (let j = 0; j < pred.length; j++) {
        const diff = pred[j] - tgt[j];
        reconLoss += diff * diff;
      }
    }
    reconLoss /= Math.max(1, relations.length * this.channels);

    let l2Sum = 0;
    let l1Sum = 0;
    for (const mat of [this.thetaEnc, this.thetaPool, this.thetaDense]) {
      for (const row of mat) {
        for (const w of row) {
          l2Sum += w * w;
          l1Sum += Math.abs(w);
        }
      }
    }

    const l2Penalty = 0.5 * this.l2Reg * l2Sum;
    const l1Penalty = 0.1 * this.l2Reg * l1Sum;
    return {
      total_loss: reconLoss + l2Penalty + l1Penalty,
      reconstruction_loss: reconLoss,
      l2_penalty: l2Penalty,
      l1_penalty: l1Penalty,
    };
  }

  public kompressorLoop(
    relations: Array<[string, string, string]>,
    maxIterations = 5,
    learningRate = 0.02,
    targetLoss = 1e-3
  ): Record<string, unknown> {
    if (relations.length === 0) {
      return { iterations_run: 0, converged: true, final_objective: this.objectiveFunction(relations), sparse_coordinates: [] };
    }
    for (const [a, b, c] of relations) {
      this.registerVertices([a, b, c]);
    }

    let bestObj = this.objectiveFunction(relations);
    let converged = bestObj.total_loss <= targetLoss;
    let iterationsRun = 0;

    for (let step = 1; step <= maxIterations; step++) {
      if (converged) break;
      iterationsRun = step;

      for (let r = 0; r < this.thetaDense.length; r++) {
        for (let c = 0; c < this.thetaDense[r].length; c++) {
          const orig = this.thetaDense[r][c];
          this.thetaDense[r][c] = orig + learningRate;
          const plusObj = this.objectiveFunction(relations);
          if (plusObj.total_loss < bestObj.total_loss) {
            bestObj = plusObj;
            continue;
          }
          this.thetaDense[r][c] = orig - learningRate;
          const minusObj = this.objectiveFunction(relations);
          if (minusObj.total_loss < bestObj.total_loss) {
            bestObj = minusObj;
          } else {
            this.thetaDense[r][c] = orig;
          }
        }
      }

      let pruneStats = null;
      if (step % 2 === 0) {
        pruneStats = this.hatchetChopmanRoutine();
        bestObj = this.objectiveFunction(relations);
      }

      this.compressionHistory.push({ iteration: step, total_loss: Number(bestObj.total_loss.toFixed(6)), prune_stats: pruneStats });
      if (bestObj.total_loss <= targetLoss) converged = true;
    }

    const orderedVertices = Object.keys(this.E_K).sort();
    const vIdx: Record<string, number> = {};
    orderedVertices.forEach((v, idx) => (vIdx[v] = idx));
    const sparseCoordinates: Array<any> = [];

    for (const [a, b, c] of relations) {
      const weights = this.forwardTriplet(a, b, c);
      weights.forEach((w, ch) => {
        if (Math.abs(w) >= this.sparsityThreshold) {
          sparseCoordinates.push({
            channel: ch,
            row_idx: vIdx[a],
            col_idx: vIdx[b],
            target_idx: vIdx[c],
            tuple_K_i: [ch, vIdx[a], vIdx[b], vIdx[c]],
            value: Number(w.toFixed(6)),
          });
        }
      });
    }

    return {
      iterations_run: iterationsRun,
      converged,
      final_objective: bestObj,
      sparse_coordinates: sparseCoordinates,
    };
  }
}

export class EncoderLSTM {
  public inputDim: number;
  public hiddenDim: number;
  public W_f: number[][];
  public b_f: number[];
  public W_i: number[][];
  public b_i: number[];
  public W_c: number[][];
  public b_c: number[];
  public W_o: number[][];
  public b_o: number[];

  constructor(inputDim: number, hiddenDim: number, seed = 101) {
    this.inputDim = inputDim;
    this.hiddenDim = hiddenDim;
    const concatDim = inputDim + hiddenDim;
    this.W_f = initMatrix(hiddenDim, concatDim, seed, 0.1);
    this.b_f = new Array(hiddenDim).fill(1.0);
    this.W_i = initMatrix(hiddenDim, concatDim, seed + 1, 0.1);
    this.b_i = new Array(hiddenDim).fill(0.0);
    this.W_c = initMatrix(hiddenDim, concatDim, seed + 2, 0.1);
    this.b_c = new Array(hiddenDim).fill(0.0);
    this.W_o = initMatrix(hiddenDim, concatDim, seed + 3, 0.1);
    this.b_o = new Array(hiddenDim).fill(0.0);
  }

  public step(x_t: number[], h_prev: number[], c_prev: number[]): [number[], number[]] {
    const xh = [...x_t, ...h_prev];
    const f_t = matvec(this.W_f, xh, this.b_f).map(sigmoid);
    const i_t = matvec(this.W_i, xh, this.b_i).map(sigmoid);
    const c_tilde = matvec(this.W_c, xh, this.b_c).map(tanh);
    const o_t = matvec(this.W_o, xh, this.b_o).map(sigmoid);

    const c_t = vecAdd(vecHadamard(f_t, c_prev), vecHadamard(i_t, c_tilde));
    const h_t = vecHadamard(o_t, c_t.map(tanh));
    return [h_t, c_t];
  }

  public encodeSequence(sequence: number[][]): [number[][], number[], number[]] {
    let h_t = new Array(this.hiddenDim).fill(0.0);
    let c_t = new Array(this.hiddenDim).fill(0.0);
    const states: number[][] = [];
    for (const x_t of sequence) {
      const res = this.step(x_t, h_t, c_t);
      h_t = res[0];
      c_t = res[1];
      states.push(h_t);
    }
    return [states, h_t, c_t];
  }
}

export class DecoderLSTM {
  public outputDim: number;
  public hiddenDim: number;
  public W_f: number[][];
  public b_f: number[];
  public W_i: number[][];
  public b_i: number[];
  public W_c: number[][];
  public b_c: number[];
  public W_o: number[][];
  public b_o: number[];
  public W_proj: number[][];
  public b_proj: number[];

  constructor(outputDim: number, hiddenDim: number, seed = 202) {
    this.outputDim = outputDim;
    this.hiddenDim = hiddenDim;
    const concatDim = outputDim + hiddenDim;
    this.W_f = initMatrix(hiddenDim, concatDim, seed, 0.1);
    this.b_f = new Array(hiddenDim).fill(1.0);
    this.W_i = initMatrix(hiddenDim, concatDim, seed + 1, 0.1);
    this.b_i = new Array(hiddenDim).fill(0.0);
    this.W_c = initMatrix(hiddenDim, concatDim, seed + 2, 0.1);
    this.b_c = new Array(hiddenDim).fill(0.0);
    this.W_o = initMatrix(hiddenDim, concatDim, seed + 3, 0.1);
    this.b_o = new Array(hiddenDim).fill(0.0);
    this.W_proj = initMatrix(outputDim, hiddenDim, seed + 4, 0.1);
    this.b_proj = new Array(outputDim).fill(0.0);
  }

  public step(y_prev: number[], h_prev: number[], c_prev: number[]): [number[], number[], number[]] {
    const yh = [...y_prev, ...h_prev];
    const f_t = matvec(this.W_f, yh, this.b_f).map(sigmoid);
    const i_t = matvec(this.W_i, yh, this.b_i).map(sigmoid);
    const c_tilde = matvec(this.W_c, yh, this.b_c).map(tanh);
    const o_t = matvec(this.W_o, yh, this.b_o).map(sigmoid);

    const c_t = vecAdd(vecHadamard(f_t, c_prev), vecHadamard(i_t, c_tilde));
    const h_t = vecHadamard(o_t, c_t.map(tanh));
    const y_t = matvec(this.W_proj, h_t, this.b_proj);
    return [y_t, h_t, c_t];
  }

  public decodeSequence(steps: number, init_h: number[], init_c: number[], seedToken?: number[]): number[][] {
    let h_t = [...init_h];
    let c_t = [...init_c];
    let y_t = seedToken ? [...seedToken] : new Array(this.outputDim).fill(0.0);
    const outputs: number[][] = [];
    for (let i = 0; i < steps; i++) {
      const res = this.step(y_t, h_t, c_t);
      y_t = res[0];
      h_t = res[1];
      c_t = res[2];
      outputs.push(y_t);
    }
    return outputs;
  }
}

export class Seq2SeqSparseBridge {
  public inputDim: number;
  public hiddenDim: number;
  public outputDim: number;
  public gateThreshold: number;
  public encoder: EncoderLSTM;
  public decoder: DecoderLSTM;
  public ledger: Array<any> = [];

  constructor(inputDim = 4, hiddenDim = 16, outputDim = 4, gateThreshold = 0.02, seed = 303) {
    this.inputDim = inputDim;
    this.hiddenDim = hiddenDim;
    this.outputDim = outputDim;
    this.gateThreshold = gateThreshold;
    this.encoder = new EncoderLSTM(inputDim, hiddenDim, seed);
    this.decoder = new DecoderLSTM(outputDim, hiddenDim, seed + 1);
  }

  public forward(
    sequence: number[][],
    decodeSteps?: number,
    epoch = 0,
    subMeshId = 'A',
    recordLedger = true
  ): Record<string, unknown> {
    const steps = decodeSteps !== undefined ? decodeSteps : sequence.length;
    const [, h_T] = this.encoder.encodeSequence(sequence);
    const rawDecoded = this.decoder.decodeSequence(steps, h_T, new Array(this.hiddenDim).fill(0.0));

    const sparseOutputs: number[][] = [];
    let nonZeroCount = 0;
    let totalElements = 0;

    for (const stepVec of rawDecoded) {
      const gatedVec: number[] = [];
      for (const val of stepVec) {
        totalElements++;
        if (Math.abs(val) >= this.gateThreshold) {
          const gated = Number(val.toFixed(6));
          gatedVec.push(gated);
          nonZeroCount++;
        } else {
          gatedVec.push(0.0);
        }
      }
      sparseOutputs.push(gatedVec);
    }

    const sparsityRatio = 1.0 - nonZeroCount / Math.max(1, totalElements);
    const result: Record<string, unknown> = {
      sub_mesh_id: subMeshId,
      epoch,
      steps_decoded: steps,
      non_zero_elements: nonZeroCount,
      sparsity_ratio: Number(sparsityRatio.toFixed(6)),
      sparse_outputs: sparseOutputs,
    };

    if (recordLedger) {
      const termNorm = Math.sqrt(h_T.reduce((acc, v) => acc + v * v, 0));
      const entry = this.appendLedgerEntry('FORWARD_PASS', epoch, subMeshId, {
        steps_decoded: steps,
        non_zero_elements: nonZeroCount,
        sparsity_ratio: Number(sparsityRatio.toFixed(6)),
        terminal_h_norm: Number(termNorm.toFixed(6)),
      });
      result.ledger_commitment_K_i = entry.commitment_K_i;
    }

    return result;
  }

  public appendLedgerEntry(eventType: string, epoch: number, subMeshId: string, metrics: Record<string, unknown>): any {
    const index = this.ledger.length;
    const prevDigest = index > 0 ? this.ledger[index - 1].digest_sha256 : '0'.repeat(64);
    const body = { index, prev_digest: prevDigest, event_type: eventType, sub_mesh_id: subMeshId, epoch, metrics };
    const [digest, words] = deriveKiWords(body);
    const entry = { ...body, digest_sha256: digest, commitment_K_i: words };
    this.ledger.push(entry);
    return entry;
  }

  public selfEvaluateStateHistory(): Record<string, unknown> {
    const errors: string[] = [];
    const sparsitySeries: number[] = [];
    let expectedPrev = '0'.repeat(64);

    this.ledger.forEach((entry, idx) => {
      if (entry.index !== idx) errors.push(`Entry ${idx}: index mismatch`);
      if (entry.prev_digest !== expectedPrev) errors.push(`Entry ${idx}: broken prev_digest link`);
      const body = {
        index: entry.index,
        prev_digest: entry.prev_digest,
        event_type: entry.event_type,
        sub_mesh_id: entry.sub_mesh_id,
        epoch: entry.epoch,
        metrics: entry.metrics,
      };
      const [recomputedDigest] = deriveKiWords(body);
      if (recomputedDigest !== entry.digest_sha256) errors.push(`Entry ${idx}: digest mismatch`);
      expectedPrev = entry.digest_sha256;
      if (typeof entry.metrics.sparsity_ratio === 'number') {
        sparsitySeries.push(entry.metrics.sparsity_ratio);
      }
    });

    const meanSparsity = sparsitySeries.length > 0 ? sparsitySeries.reduce((a, b) => a + b, 0) / sparsitySeries.length : 0;
    const sparsityDrift = sparsitySeries.length >= 2 ? sparsitySeries[sparsitySeries.length - 1] - sparsitySeries[0] : 0;

    return {
      chain_valid: errors.length === 0,
      total_entries: this.ledger.length,
      errors,
      mean_sparsity_ratio: Number(meanSparsity.toFixed(6)),
      sparsity_drift: Number(sparsityDrift.toFixed(6)),
      latest_commitment_K_i: this.ledger.length > 0 ? this.ledger[this.ledger.length - 1].commitment_K_i : null,
    };
  }

  public exportCheckpoint(): string {
    const payload = {
      schema_version: '1.0.0',
      config: {
        input_dim: this.inputDim,
        hidden_dim: this.hiddenDim,
        output_dim: this.outputDim,
        gate_threshold: this.gateThreshold,
      },
      encoder: {
        W_f: this.encoder.W_f,
        b_f: this.encoder.b_f,
        W_i: this.encoder.W_i,
        b_i: this.encoder.b_i,
        W_c: this.encoder.W_c,
        b_c: this.encoder.b_c,
        W_o: this.encoder.W_o,
        b_o: this.encoder.b_o,
      },
      decoder: {
        W_f: this.decoder.W_f,
        b_f: this.decoder.b_f,
        W_i: this.decoder.W_i,
        b_i: this.decoder.b_i,
        W_c: this.decoder.W_c,
        b_c: this.decoder.b_c,
        W_o: this.decoder.W_o,
        b_o: this.decoder.b_o,
        W_proj: this.decoder.W_proj,
        b_proj: this.decoder.b_proj,
      },
      ledger: this.ledger,
    };
    const [digest, words] = deriveKiWords(payload);
    const finalized = { ...payload, checkpoint_sha256: digest, checkpoint_K_i: words };
    return JSON.stringify(finalized, null, 2);
  }

  public importCheckpoint(checkpointJson: string): Record<string, unknown> {
    const data = JSON.parse(checkpointJson);
    const expectedDigest = data.checkpoint_sha256;
    delete data.checkpoint_sha256;
    delete data.checkpoint_K_i;

    const [actualDigest, actualWords] = deriveKiWords(data);
    if (expectedDigest && expectedDigest !== actualDigest) {
      throw new Error('Checkpoint integrity check failed: SHA-256 mismatch');
    }

    const cfg = data.config;
    this.inputDim = cfg.input_dim;
    this.hiddenDim = cfg.hidden_dim;
    this.outputDim = cfg.output_dim;
    this.gateThreshold = cfg.gate_threshold;

    this.encoder = new EncoderLSTM(this.inputDim, this.hiddenDim, 101);
    for (const [k, v] of Object.entries(data.encoder)) {
      (this.encoder as any)[k] = JSON.parse(JSON.stringify(v));
    }

    this.decoder = new DecoderLSTM(this.outputDim, this.hiddenDim, 202);
    for (const [k, v] of Object.entries(data.decoder)) {
      (this.decoder as any)[k] = JSON.parse(JSON.stringify(v));
    }

    this.ledger = JSON.parse(JSON.stringify(data.ledger));
    const audit = this.selfEvaluateStateHistory();
    if (!audit.chain_valid) {
      throw new Error(`Imported ledger failed hash-chain verification: ${JSON.stringify(audit.errors)}`);
    }

    return {
      imported: true,
      checkpoint_sha256: actualDigest,
      checkpoint_K_i: actualWords,
      ledger_entries: this.ledger.length,
    };
  }
}
