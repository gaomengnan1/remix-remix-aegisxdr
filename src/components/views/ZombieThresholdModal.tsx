import React, { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Info, SlidersHorizontal } from 'lucide-react';
import {
  AssetListRecord,
  evaluateZombieFields,
  ZombieConfig,
} from '../../data/assetListData';
import { AegisButton, AegisModal } from '../ui';

interface ZombieThresholdModalProps {
  open: boolean;
  config: ZombieConfig;
  assetList: AssetListRecord[];
  onClose: () => void;
  onSave: (nextConfig: ZombieConfig) => void;
}

export function ZombieThresholdModal({
  open,
  config,
  assetList,
  onClose,
  onSave,
}: ZombieThresholdModalProps) {
  const [noAccessDays, setNoAccessDays] = useState<number>(config.noAccessThresholdDays);
  const [inactivePortDays, setInactivePortDays] = useState<number>(config.inactivePortThresholdDays);
  const [probeEnabled, setProbeEnabled] = useState<boolean>(config.probeEnabled);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setNoAccessDays(config.noAccessThresholdDays);
    setInactivePortDays(config.inactivePortThresholdDays);
    setProbeEnabled(config.probeEnabled);
    setError(null);
  }, [open, config]);

  const previewStats = useMemo(() => {
    const safeNoAccess = Math.max(1, Number(noAccessDays) || 1);
    const safeInactive = Math.max(3, Number(inactivePortDays) || 3);
    const draftConfig: ZombieConfig = {
      noAccessThresholdDays: safeNoAccess,
      inactivePortThresholdDays: safeInactive,
      probeEnabled,
    };

    let totalZombie = 0;
    let noAccessOnly = 0;
    let inactivePortCount = 0;

    assetList.forEach((asset) => {
      const evaluated = evaluateZombieFields(
        {
          noAccessDays: asset.noAccessDays,
          probeFailDays: asset.probeFailDays,
          baseRiskScore: asset.baseRiskScore,
        },
        draftConfig
      );
      if (evaluated.isZombie === 1) totalZombie += 1;
      if (evaluated.noAccessZombie === 1 && evaluated.inactivePortZombie === 0) {
        noAccessOnly += 1;
      }
      if (evaluated.inactivePortZombie === 1) {
        inactivePortCount += 1;
      }
    });

    return { totalZombie, noAccessOnly, inactivePortCount };
  }, [assetList, noAccessDays, inactivePortDays, probeEnabled]);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!Number.isFinite(noAccessDays) || noAccessDays < 1) {
      setError('连续无访问天数阈值需为正整数');
      return;
    }
    if (!Number.isFinite(inactivePortDays) || inactivePortDays < 3) {
      setError('连续探活失败天数阈值最低不得低于 3 天');
      return;
    }
    onSave({
      noAccessThresholdDays: Math.round(noAccessDays),
      inactivePortThresholdDays: Math.round(inactivePortDays),
      probeEnabled,
    });
  };

  return (
    <AegisModal
      open={open}
      onClose={onClose}
      size="standard"
      title="僵尸资产判定配置"
      subtitle="修改阈值后立即使用已有累计天数重算标记，不清零累计天数，不重新扫描历史流量"
      footer={
        <>
          <AegisButton variant="default" onClick={onClose}>
            取消
          </AegisButton>
          <AegisButton
            variant="primary"
            type="submit"
            form="zombie-threshold-form"
            leftIcon={<SlidersHorizontal className="w-3.5 h-3.5" />}
          >
            保存并立即重算
          </AegisButton>
        </>
      }
    >
      <form id="zombie-threshold-form" onSubmit={handleSubmit} className="space-y-4">
        {/* 连续无访问天数阈值 */}
        <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-white/75 dark:bg-white/[0.02] p-3.5 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <label
              htmlFor="zombie-no-access-days"
              className="text-xs font-semibold text-slate-800 dark:text-slate-100"
            >
              连续无访问天数阈值
            </label>
            <span className="text-[11px] text-slate-500 dark:text-slate-400">
              触发「无访问流量」（仍计分、留在攻击面）
            </span>
          </div>
          <div className="flex items-center gap-2.5">
            <input
              id="zombie-no-access-days"
              type="number"
              min={1}
              max={365}
              value={noAccessDays}
              onChange={(e) => {
                setNoAccessDays(Number(e.target.value));
                setError(null);
              }}
              className="w-28 h-9 px-3 rounded-xl border border-slate-200/90 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono text-sm font-semibold text-slate-900 dark:text-white focus:outline-none focus:border-violet-500 tabular-nums"
            />
            <span className="text-xs text-slate-500 dark:text-slate-400">天</span>
            <div className="ml-auto flex items-center gap-1.5">
              {[7, 14, 30].map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => {
                    setNoAccessDays(preset);
                    setError(null);
                  }}
                  className={`h-7 px-2 rounded-lg text-[11px] font-mono border transition-colors ${
                    noAccessDays === preset
                      ? 'border-violet-400/70 bg-violet-500/12 text-violet-700 dark:text-violet-300 font-semibold'
                      : 'border-slate-200/80 dark:border-white/[0.08] text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
                  }`}
                >
                  {preset}天
                </button>
              ))}
            </div>
          </div>
          {noAccessDays < 7 ? (
            <p className="text-[11px] text-amber-600 dark:text-amber-400 flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
              <span>建议 ≥ 7 天，阈值过低容易因周末或批处理间隙产生误报。</span>
            </p>
          ) : (
            <p className="text-[11px] text-slate-400 dark:text-slate-500">
              建议 ≥ 7 天；需资产全部端口连续无访问天数均达到该阈值才打标。
            </p>
          )}
        </div>

        {/* 连续探活失败天数阈值 */}
        <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-white/75 dark:bg-white/[0.02] p-3.5 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <label
              htmlFor="zombie-inactive-port-days"
              className="text-xs font-semibold text-slate-800 dark:text-slate-100"
            >
              连续探活失败天数阈值
            </label>
            <span className="text-[11px] text-slate-500 dark:text-slate-400">
              触发「无活跃端口」（风险清零、移出攻击面）
            </span>
          </div>
          <div className="flex items-center gap-2.5">
            <input
              id="zombie-inactive-port-days"
              type="number"
              min={3}
              max={365}
              value={inactivePortDays}
              onChange={(e) => {
                setInactivePortDays(Number(e.target.value));
                setError(null);
              }}
              className="w-28 h-9 px-3 rounded-xl border border-slate-200/90 dark:border-slate-700 bg-white dark:bg-slate-900 font-mono text-sm font-semibold text-slate-900 dark:text-white focus:outline-none focus:border-violet-500 tabular-nums"
            />
            <span className="text-xs text-slate-500 dark:text-slate-400">天</span>
            <div className="ml-auto flex items-center gap-1.5">
              {[7, 14, 30].map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => {
                    setInactivePortDays(preset);
                    setError(null);
                  }}
                  className={`h-7 px-2 rounded-lg text-[11px] font-mono border transition-colors ${
                    inactivePortDays === preset
                      ? 'border-violet-400/70 bg-violet-500/12 text-violet-700 dark:text-violet-300 font-semibold'
                      : 'border-slate-200/80 dark:border-white/[0.08] text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
                  }`}
                >
                  {preset}天
                </button>
              ))}
            </div>
          </div>
          {inactivePortDays < 7 ? (
            <p className="text-[11px] text-amber-600 dark:text-amber-400 flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
              <span>建议 ≥ 7 天，最低不宜低于 3 天（带该原因时会自动清零风险分并移出攻击面）。</span>
            </p>
          ) : (
            <p className="text-[11px] text-slate-400 dark:text-slate-500">
              建议 ≥ 7 天，最低不得低于 3 天。
            </p>
          )}
        </div>

        {/* 探活开关 */}
        <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-white/75 dark:bg-white/[0.02] p-3.5 flex items-center justify-between gap-4">
          <div className="space-y-0.5 min-w-0">
            <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">
              定时端口探活开关
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
              {probeEnabled
                ? '已开启：探活不通继续累加失败天数，任意端口探通后失败天数清零。'
                : '已关闭：所有资产连续探活失败天数冻结，不再递增也不清零。'}
            </p>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={probeEnabled}
            onClick={() => setProbeEnabled((v) => !v)}
            className={`relative inline-flex h-6 w-11 shrink-0 cursor-pointer items-center rounded-full border transition-colors ${
              probeEnabled
                ? 'border-violet-600 bg-violet-600'
                : 'border-slate-300 dark:border-slate-600 bg-slate-200 dark:bg-slate-700'
            }`}
          >
            <span
              className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform ${
                probeEnabled ? 'translate-x-5' : 'translate-x-1'
              }`}
            />
          </button>
        </div>

        {/* 即时重算效果预览 */}
        <div className="rounded-xl border border-violet-200/80 dark:border-violet-500/25 bg-violet-50/55 dark:bg-violet-500/[0.06] px-3.5 py-2.5 space-y-1">
          <div className="flex items-center justify-between gap-2 text-xs">
            <span className="inline-flex items-center gap-1.5 font-semibold text-slate-800 dark:text-slate-100">
              <Info className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300" />
              <span>按当前累计天数即时重算预计</span>
            </span>
            <span className="font-mono font-semibold text-violet-700 dark:text-violet-300 tabular-nums">
              僵尸 {previewStats.totalZombie} 台
            </span>
          </div>
          <p className="text-[11px] text-slate-600 dark:text-slate-300 font-mono tabular-nums">
            仅无访问流量 {previewStats.noAccessOnly} 台 · 含无活跃端口（清零并移出攻击面）{previewStats.inactivePortCount} 台
          </p>
        </div>

        {error && (
          <p className="text-xs text-rose-600 dark:text-rose-400">{error}</p>
        )}
      </form>
    </AegisModal>
  );
}
