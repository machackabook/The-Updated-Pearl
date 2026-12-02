import React, { useEffect, useState, useRef } from 'react';
import { createRoot } from 'react-dom/client';
import {
  AreaChart,
  Area,
  LineChart,
  Line,
  PieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
} from 'recharts';

interface HashRateSample {
  timeLabel: string;
  hashRate: number;
  timestamp: number;
}

interface RewardSample {
  blockNum: number;
  reward: number;
}

interface StakeSourceSlice {
  name: 'Primary Stake' | 'Pool Bonus' | 'V-Disk Floor';
  value: number;
  pct: number;
  color: string;
}

export interface StakeTelemetryDetail {
  blockNum?: number;
  windowProgress?: number;
  windowNumber?: number;
  totalWeightedReward?: number;
  windowAccumulatedReward?: number;
  totalStakedTau?: number;
  primaryStakeReward?: number;
  poolBonusReward?: number;
  vDiskFloorReward?: number;
  activePoolId?: string;
}

function saveReceiptToIndexedDB(rewardVal: number, stakedVal: number, windowLabel = 'WINDOW-#48') {
  try {
    if (!window.indexedDB) return;
    const req = indexedDB.open('gaia_nexus_prod_v1', 4);
    req.onsuccess = (e) => {
      const db = (e.target as IDBOpenDBRequest).result;
      try {
        if (!db.objectStoreNames.contains('receipts')) return;
        const tx = db.transaction('receipts', 'readwrite');
        const receipt = {
          receiptId: `STAKE-WINDOW-${Date.now()}-${Math.floor(Math.random() * 100000)}`,
          timestamp: new Date().toISOString(),
          category: 'STAKE_REWARD_ACCUMULATION_WINDOW',
          reward: Number(rewardVal.toFixed(6)),
          totalStaked: Number(stakedVal.toFixed(4)),
          windowId: windowLabel,
          status: 'AUTO_EXPORTED',
        };
        tx.objectStore('receipts').put(receipt);
      } catch {
        // Ignore transaction error if store closed
      }
    };
  } catch {
    // Ignore IndexedDB error
  }
}

export function MiningRechartsWidget() {
  const [data, setData] = useState<HashRateSample[]>([]);

  useEffect(() => {
    const initial: HashRateSample[] = [];
    const now = Date.now();
    for (let i = 59; i >= 0; i--) {
      const ts = now - i * 60000;
      const d = new Date(ts);
      const timeLabel = `${d.getHours().toString().padStart(2, '0')}:${d.getMinutes().toString().padStart(2, '0')}`;
      const baseRate = 2097152 + Math.sin(i * 0.2) * 280000 + Math.random() * 90000;
      initial.push({ timeLabel, hashRate: Math.round(baseRate), timestamp: ts });
    }
    setData(initial);

    const handleShare = (ev: Event) => {
      const custom = ev as CustomEvent<{ hashRate?: number }>;
      const rawHr = custom.detail?.hashRate;
      const hr = typeof rawHr === 'number' && rawHr > 0 ? rawHr : 2097152 + Math.random() * 250000;
      setData((prev) => {
        const next = [...prev];
        if (next.length >= 60) next.shift();
        const nowDt = new Date();
        const timeLabel = `${nowDt.getHours().toString().padStart(2, '0')}:${nowDt.getMinutes().toString().padStart(2, '0')}`;
        next.push({ timeLabel, hashRate: Math.round(hr), timestamp: Date.now() });
        return next;
      });
    };

    window.addEventListener('gaia-share-submitted', handleShare);
    const interval = window.setInterval(() => {
      setData((prev) => {
        if (prev.length === 0) return prev;
        const lastRate = prev[prev.length - 1].hashRate || 2097152;
        const nextRate = Math.max(512000, Math.round(lastRate * 0.85 + (2097152 + Math.random() * 220000) * 0.15));
        const next = [...prev.slice(1)];
        const nowDt = new Date();
        const timeLabel = `${nowDt.getHours().toString().padStart(2, '0')}:${nowDt.getMinutes().toString().padStart(2, '0')}`;
        next.push({ timeLabel, hashRate: nextRate, timestamp: Date.now() });
        return next;
      });
    }, 10000);

    return () => {
      window.removeEventListener('gaia-share-submitted', handleShare);
      clearInterval(interval);
    };
  }, []);

  return (
    <div className="w-full h-32">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 5, right: 5, left: -20, bottom: 0 }}>
          <defs>
            <linearGradient id="hashRateGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.65} />
              <stop offset="95%" stopColor="#38bdf8" stopOpacity={0.05} />
            </linearGradient>
          </defs>
          <XAxis dataKey="timeLabel" stroke="#64748b" tick={{ fontSize: 8, fill: '#94a3b8' }} interval={14} />
          <YAxis stroke="#64748b" tick={{ fontSize: 8, fill: '#94a3b8' }} tickFormatter={(v) => `${(Number(v) / 1000000).toFixed(1)}M`} />
          <Tooltip contentStyle={{ backgroundColor: '#020617', borderColor: '#38bdf8', borderRadius: '6px', fontSize: '10px', color: '#e2e8f0' }} />
          <Area type="monotone" dataKey="hashRate" stroke="#38bdf8" strokeWidth={1.5} fillOpacity={1} fill="url(#hashRateGrad)" />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

export function StakeRewardLineChartWidget() {
  const [data, setData] = useState<RewardSample[]>(() => {
    const points: RewardSample[] = [];
    let cum = 0.12;
    for (let b = 0; b <= 184; b += 8) {
      cum += 0.032 + (b % 16 === 0 ? 0.025 : 0.01);
      points.push({ blockNum: 12032 + b, reward: Number(cum.toFixed(4)) });
    }
    return points;
  });
  const [currentReward, setCurrentReward] = useState<number>(1.045);
  const [totalStaked, setTotalStaked] = useState<number>(1792.5);
  const [hasSurpassed1Tau, setHasSurpassed1Tau] = useState<boolean>(true);
  const [autoStakedLogged, setAutoStakedLogged] = useState<boolean>(false);
  const [autoExportedLogged, setAutoExportedLogged] = useState<boolean>(false);

  const exportedAtHalfRef = useRef<boolean>(false);
  const totalStakedRef = useRef<number>(1792.5);
  totalStakedRef.current = totalStaked;

  useEffect(() => {
    const handleStakeUpdate = (ev: Event) => {
      const detail = (ev as CustomEvent<StakeTelemetryDetail>).detail || {};
      const nextStaked = typeof detail.totalStakedTau === 'number' ? detail.totalStakedTau : totalStakedRef.current;
      const incomingAcc = typeof detail.windowAccumulatedReward === 'number'
        ? detail.windowAccumulatedReward
        : (typeof detail.totalWeightedReward === 'number' ? detail.totalWeightedReward : null);
      if (incomingAcc === null) return;

      const autoStakeCheckbox = document.getElementById('chk-auto-stake') as HTMLInputElement | null;
      const isAutoStakeActive = autoStakeCheckbox ? autoStakeCheckbox.checked : true;

      let displayReward = incomingAcc;
      if (displayReward >= 0.5 && !exportedAtHalfRef.current) {
        exportedAtHalfRef.current = true;
        setAutoExportedLogged(true);
        saveReceiptToIndexedDB(displayReward, nextStaked, `WINDOW-#${detail.windowNumber || 48}`);
      }

      if (displayReward >= 1.0) {
        setHasSurpassed1Tau(true);
        if (isAutoStakeActive) {
          const compounded = Math.floor(displayReward);
          const updatedStaked = Number((nextStaked + compounded).toFixed(2));
          setTotalStaked(updatedStaked);
          setAutoStakedLogged(true);
          window.dispatchEvent(new CustomEvent('gaia-auto-stake-compounded', { detail: { compoundedTau: compounded } }));
          displayReward = Number((displayReward - compounded).toFixed(4));
          exportedAtHalfRef.current = false;
        }
      } else {
        setTotalStaked(Number(nextStaked.toFixed(2)));
        setHasSurpassed1Tau(false);
      }

      setCurrentReward(displayReward);
      setData((prev) => {
        const lastBlock = prev.length > 0 ? prev[prev.length - 1].blockNum : 12216;
        const nextBlock = typeof detail.blockNum === 'number' && detail.blockNum > lastBlock
          ? detail.blockNum
          : lastBlock + 1;
        const appended = [...prev, { blockNum: nextBlock, reward: Number(displayReward.toFixed(4)) }];
        return appended.length > 48 ? appended.slice(appended.length - 48) : appended;
      });
    };

    window.addEventListener('gaia-stake-updated', handleStakeUpdate);
    return () => window.removeEventListener('gaia-stake-updated', handleStakeUpdate);
  }, []);

  useEffect(() => {
    const toastEl = document.getElementById('stake-reward-toast');
    const toastValEl = document.getElementById('stake-reward-toast-val');
    const accEl = document.getElementById('stake-explorer-accumulated');
    const stakedEl = document.getElementById('stake-explorer-total-staked');
    const autoLogEl = document.getElementById('auto-stake-log-ui');
    const exportLogEl = document.getElementById('auto-export-log-ui');

    if (toastEl) toastEl.classList.toggle('hidden', !hasSurpassed1Tau);
    if (toastValEl) toastValEl.textContent = `${currentReward.toFixed(4)} τ`;
    if (accEl) accEl.textContent = `${currentReward.toFixed(4)} τ`;
    if (stakedEl) stakedEl.textContent = `${totalStaked.toFixed(2)} τ`;
    if (autoLogEl) autoLogEl.classList.toggle('hidden', !autoStakedLogged);
    if (exportLogEl) exportLogEl.classList.toggle('hidden', !autoExportedLogged);
  }, [hasSurpassed1Tau, currentReward, totalStaked, autoStakedLogged, autoExportedLogged]);

  return (
    <div className="w-full h-28">
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={data} margin={{ top: 5, right: 5, left: -25, bottom: 0 }}>
          <XAxis dataKey="blockNum" stroke="#64748b" tick={{ fontSize: 7.5, fill: '#94a3b8' }} interval={7} />
          <YAxis stroke="#64748b" tick={{ fontSize: 7.5, fill: '#94a3b8' }} />
          <Tooltip contentStyle={{ backgroundColor: '#020617', borderColor: '#f59e0b', borderRadius: '6px', fontSize: '9.5px', color: '#e2e8f0' }} />
          <Line type="monotone" dataKey="reward" stroke="#f59e0b" strokeWidth={1.5} dot={false} />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

export function StakeSourceBreakdownWidget() {
  const [breakdown, setBreakdown] = useState<{
    primary: number;
    pool: number;
    vdisk: number;
  }>({
    primary: 0.62,
    pool: 0.24,
    vdisk: 0.14,
  });

  useEffect(() => {
    const syncFromDetail = (detail?: StakeTelemetryDetail) => {
      if (!detail) return;
      const p = typeof detail.primaryStakeReward === 'number' ? detail.primaryStakeReward : undefined;
      const b = typeof detail.poolBonusReward === 'number' ? detail.poolBonusReward : undefined;
      const v = typeof detail.vDiskFloorReward === 'number' ? detail.vDiskFloorReward : undefined;
      if (p !== undefined || b !== undefined || v !== undefined) {
        setBreakdown((prev) => ({
          primary: p !== undefined ? Math.max(0.0001, p) : prev.primary,
          pool: b !== undefined ? Math.max(0.0001, b) : prev.pool,
          vdisk: v !== undefined ? Math.max(0.0001, v) : prev.vdisk,
        }));
      }
    };

    const onStake = (ev: Event) => {
      syncFromDetail((ev as CustomEvent<StakeTelemetryDetail>).detail);
    };
    const onLinear = (ev: Event) => {
      const snap = (ev as CustomEvent<{ lastContext?: { stakeSnapshot?: { breakdown?: { primaryStakeTau: number; poolBonusTau: number; vDiskFloorTau: number } } } }>).detail;
      const bd = snap?.lastContext?.stakeSnapshot?.breakdown;
      if (bd) {
        syncFromDetail({
          primaryStakeReward: bd.primaryStakeTau,
          poolBonusReward: bd.poolBonusTau,
          vDiskFloorReward: bd.vDiskFloorTau,
        });
      }
    };

    window.addEventListener('gaia-stake-updated', onStake);
    window.addEventListener('gaia-linear-workflow-updated', onLinear);
    return () => {
      window.removeEventListener('gaia-stake-updated', onStake);
      window.removeEventListener('gaia-linear-workflow-updated', onLinear);
    };
  }, []);

  const total = Math.max(0.0001, breakdown.primary + breakdown.pool + breakdown.vdisk);
  const slices: StakeSourceSlice[] = [
    {
      name: 'Primary Stake',
      value: Number(breakdown.primary.toFixed(4)),
      pct: Number(((breakdown.primary / total) * 100).toFixed(1)),
      color: '#f59e0b',
    },
    {
      name: 'Pool Bonus',
      value: Number(breakdown.pool.toFixed(4)),
      pct: Number(((breakdown.pool / total) * 100).toFixed(1)),
      color: '#38bdf8',
    },
    {
      name: 'V-Disk Floor',
      value: Number(breakdown.vdisk.toFixed(4)),
      pct: Number(((breakdown.vdisk / total) * 100).toFixed(1)),
      color: '#10b981',
    },
  ];

  return (
    <div className="space-y-1.5 bg-slate-950 p-2 rounded border border-slate-800">
      <div className="flex justify-between items-center text-[9px]">
        <span className="text-emerald-300 font-semibold uppercase">Reward Source Breakdown</span>
        <span className="text-slate-400 tabular-nums">{total.toFixed(4)} τ TOTAL</span>
      </div>
      <div className="flex items-center gap-2">
        <div className="w-20 h-20 shrink-0">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={slices}
                dataKey="value"
                nameKey="name"
                innerRadius={18}
                outerRadius={34}
                paddingAngle={2}
                stroke="none"
              >
                {slices.map((s) => (
                  <Cell key={s.name} fill={s.color} />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{
                  backgroundColor: '#020617',
                  borderColor: '#334155',
                  borderRadius: '6px',
                  fontSize: '9px',
                  color: '#e2e8f0',
                }}
                formatter={(val: unknown) => [`${Number(val).toFixed(4)} τ`, 'Reward']}
              />
            </PieChart>
          </ResponsiveContainer>
        </div>
        <table className="flex-1 text-[8.5px] tabular-nums border-collapse">
          <thead>
            <tr className="text-slate-500 border-b border-slate-800/80 text-left">
              <th className="pb-0.5 font-normal">Source</th>
              <th className="pb-0.5 font-normal text-right">Share</th>
              <th className="pb-0.5 font-normal text-right">Reward</th>
            </tr>
          </thead>
          <tbody>
            {slices.map((s) => (
              <tr key={s.name} className="border-b border-slate-900/80 last:border-b-0">
                <td className="py-0.5 flex items-center gap-1 text-slate-200">
                  <span className="inline-block w-1.5 h-1.5 rounded-full shrink-0" style={{ backgroundColor: s.color }} />
                  <span className="truncate">{s.name}</span>
                </td>
                <td className="py-0.5 text-right text-slate-400">{s.pct}%</td>
                <td className="py-0.5 text-right font-semibold text-slate-100">{s.value.toFixed(4)} τ</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default function App() {
  useEffect(() => {
    const rootEl = document.getElementById('mining-recharts-root');
    if (rootEl) {
      createRoot(rootEl).render(<MiningRechartsWidget />);
    }
    const stakeRootEl = document.getElementById('stake-reward-recharts-root');
    if (stakeRootEl) {
      createRoot(stakeRootEl).render(<StakeRewardLineChartWidget />);
    }
    const breakdownRootEl = document.getElementById('stake-source-breakdown-root');
    if (breakdownRootEl) {
      createRoot(breakdownRootEl).render(<StakeSourceBreakdownWidget />);
    }
  }, []);
  return null;
}
