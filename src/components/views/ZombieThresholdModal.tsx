import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ChevronDown,
  ChevronUp,
  HelpCircle,
  Info,
  Skull,
} from 'lucide-react';
import {
  AssetListRecord,
  evaluateZombieFields,
  ZombieConfig,
} from '../../data/assetListData';
import { AegisButton, AegisModal, AegisSwitch } from '../ui';

interface ZombieThresholdModalProps {
  open: boolean;
  config: ZombieConfig;
  assetList: AssetListRecord[];
  onClose: () => void;
  onSave: (nextConfig: ZombieConfig) => void;
}

function StepperThresholdField({
  id,
  label,
  value,
  min,
  max,
  tip,
  tooltipAlign = 'left',
  rangeHint,
  onChange,
}: {
  id: string;
  label: string;
  value: number;
  min: number;
  max: number;
  tip: string;
  tooltipAlign?: 'left' | 'right';
  rangeHint: string;
  onChange: (next: number) => void;
}) {
  const [tooltipOpen, setTooltipOpen] = useState(false);
  const tipRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!tooltipOpen) return;
    const close = (e: MouseEvent) => {
      if (tipRef.current?.contains(e.target as Node)) return;
      setTooltipOpen(false);
    };
    document.addEventListener('mousedown', close);
    return () => document.removeEventListener('mousedown', close);
  }, [tooltipOpen]);

  const clamp = (n: number) => Math.min(max, Math.max(min, n));

  return (
    <div className="space-y-1.5 relative">
      <div className="flex items-center gap-1.5">
        <label htmlFor={id} className="text-[13px] font-medium text-slate-800 dark:text-slate-100">
          {label}
        </label>
        <button
          ref={tipRef}
          type="button"
          aria-label={`${label}说明`}
          onClick={() => setTooltipOpen((v) => !v)}
          className={`inline-flex items-center justify-center w-4 h-4 rounded-full transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/40 ${
            tooltipOpen
              ? 'bg-violet-600 text-white'
              : 'bg-slate-300/90 dark:bg-slate-600 text-white hover:bg-violet-500'
          }`}
        >
          <HelpCircle className="w-3 h-3 stroke-[2.2]" />
        </button>
        <span className="text-rose-500 text-xs font-semibold leading-none">*</span>

        {tooltipOpen && (
          <div
            className={`absolute bottom-[calc(100%+10px)] z-30 w-[268px] rounded-xl border border-slate-200/95 dark:border-white/[0.12] bg-white dark:bg-[#192338] px-3.5 py-2.5 text-xs text-slate-700 dark:text-slate-200 leading-relaxed shadow-[0_14px_34px_-8px_rgba(15,23,42,0.22)] dark:shadow-[0_16px_38px_-8px_rgba(0,0,0,0.75)] ${
              tooltipAlign === 'right' ? 'right-0' : 'left-0'
            }`}
          >
            {tip}
            <span
              aria-hidden="true"
              className={`absolute -bottom-[5px] w-2.5 h-2.5 rotate-45 border-r border-b border-slate-200/95 dark:border-white/[0.12] bg-white dark:bg-[#192338] ${
                tooltipAlign === 'right' ? 'right-1.5' : 'left-1.5'
              }`}
            />
          </div>
        )}
      </div>

      <div className="flex items-center gap-2">
        <div className="flex-1 h-9 rounded-lg border border-slate-200/90 dark:border-white/[0.12] bg-slate-50/80 dark:bg-slate-900/75 focus-within:bg-white dark:focus-within:bg-slate-900 focus-within:border-violet-500 focus-within:ring-2 focus-within:ring-violet-500/15 flex items-center overflow-hidden transition-all">
          <input
            id={id}
            type="number"
            min={min}
            max={max}
            value={value}
            onChange={(e) => onChange(Number(e.target.value))}
            className="flex-1 min-w-0 h-full bg-transparent px-3 text-center font-mono text-[13.5px] font-semibold text-slate-900 dark:text-white focus:outline-none tabular-nums [appearance:textfield] [&::-webkit-outer-spin-button]:appearance-none [&::-webkit-inner-spin-button]:appearance-none"
          />
          <div className="w-7 h-full shrink-0 border-l border-slate-200/85 dark:border-white/[0.1] bg-slate-100/75 dark:bg-white/[0.04] flex flex-col divide-y divide-slate-200/85 dark:divide-white/[0.1]">
            <button
              type="button"
              aria-label="增加一天"
              disabled={value >= max}
              onClick={() => onChange(clamp(value + 1))}
              className="flex-1 flex items-center justify-center text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-white/70 dark:hover:bg-white/[0.08] disabled:opacity-35 disabled:pointer-events-none transition-colors cursor-pointer"
            >
              <ChevronUp className="w-3 h-3" />
            </button>
            <button
              type="button"
              aria-label="减少一天"
              disabled={value <= min}
              onClick={() => onChange(clamp(value - 1))}
              className="flex-1 flex items-center justify-center text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-white/70 dark:hover:bg-white/[0.08] disabled:opacity-35 disabled:pointer-events-none transition-colors cursor-pointer"
            >
              <ChevronDown className="w-3 h-3" />
            </button>
          </div>
        </div>
        <span className="text-[13px] font-medium text-slate-600 dark:text-slate-300 shrink-0">天</span>
      </div>

      <p className="text-[11px] text-slate-400 dark:text-slate-500 leading-4">{rangeHint}</p>
    </div>
  );
}

export function ZombieThresholdModal({
  open,
  config,
  assetList,
  onClose,
  onSave,
}: ZombieThresholdModalProps) {
  const [noAccessDays, setNoAccessDays] = useState<number>(config.noAccessThresholdDays);
  const [inactivePortDays, setInactivePortDays] = useState<number>(
    config.inactivePortThresholdDays
  );
  const [probeEnabled, setProbeEnabled] = useState<boolean>(config.probeEnabled);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setNoAccessDays(config.noAccessThresholdDays);
    setInactivePortDays(config.inactivePortThresholdDays);
    setProbeEnabled(config.probeEnabled);
    setError(null);
  }, [open, config]);

  const previewCount = useMemo(() => {
    const safeNoAccess = Math.max(1, Number(noAccessDays) || 1);
    const safeInactive = Math.max(3, Number(inactivePortDays) || 3);
    const draftConfig: ZombieConfig = {
      noAccessThresholdDays: safeNoAccess,
      inactivePortThresholdDays: safeInactive,
      probeEnabled,
    };

    let totalZombie = 0;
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
    });
    return totalZombie;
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
      variant="glass"
      title="僵尸判定配置"
      footerLeft={
        <span className="text-[11px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
          当前参数预计识别 {previewCount} / {assetList.length} 台僵尸资产
        </span>
      }
      footer={
        <>
          <AegisButton variant="default" size="default" onClick={onClose}>
            取消
          </AegisButton>
          <AegisButton variant="primary" size="default" type="submit" form="zombie-threshold-form">
            保存
          </AegisButton>
        </>
      }
    >
      <form id="zombie-threshold-form" onSubmit={handleSubmit} className="space-y-4">
        {/* 区域一：判定规则说明 */}
        <div className="rounded-2xl border border-amber-200/85 dark:border-amber-500/25 bg-[#FDF9EE] dark:bg-amber-500/[0.06] p-4 space-y-3.5">
          <div className="flex items-start gap-3">
            <span className="w-8 h-8 rounded-lg bg-amber-100/90 dark:bg-amber-500/18 border border-amber-200/80 dark:border-amber-400/25 text-amber-600 dark:text-amber-300 flex items-center justify-center shrink-0">
              <Skull className="w-4 h-4" />
            </span>
            <div className="min-w-0">
              <h4 className="text-[13.5px] font-semibold text-slate-800 dark:text-slate-100 leading-snug">
                僵尸资产判定规则
              </h4>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                满足任一原因即标记为僵尸资产；带「无活跃端口」时风险分清零并移出攻击面。修改阈值后立即按已有累计天数重算，不清零累计天数。
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="rounded-xl border border-amber-200/70 dark:border-amber-500/20 bg-white/95 dark:bg-[#131C30]/85 p-3.5 space-y-2">
              <span className="inline-flex items-center px-2.5 py-0.5 rounded-full bg-amber-100/80 dark:bg-amber-500/18 text-amber-800 dark:text-amber-200 text-xs font-semibold">
                无访问流量
              </span>
              <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                全部端口连续无访问天数达到阈值后触发。仍保留风险评分，并继续留在攻击面中。
              </p>
            </div>
            <div className="rounded-xl border border-amber-200/70 dark:border-amber-500/20 bg-white/95 dark:bg-[#131C30]/85 p-3.5 space-y-2">
              <span className="inline-flex items-center px-2.5 py-0.5 rounded-full bg-amber-100/80 dark:bg-amber-500/18 text-amber-800 dark:text-amber-200 text-xs font-semibold">
                无活跃端口
              </span>
              <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                全部端口连续探活失败天数达到阈值后触发。风险分清零，并移出攻击面。
              </p>
            </div>
          </div>
        </div>

        {/* 区域二：探活开关 */}
        <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.1] bg-white dark:bg-white/[0.03] px-4 py-3.5 flex items-center justify-between gap-4">
          <div className="min-w-0">
            <div className="text-[13.5px] font-semibold text-slate-900 dark:text-white leading-snug">
              探活开关
            </div>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
              {probeEnabled
                ? '已开启：探活不通继续累加失败天数，任意端口探通后失败天数清零。'
                : '已关闭：所有资产连续探活失败天数冻结，不再递增也不清零。'}
            </p>
          </div>
          <div className="flex items-center gap-2.5 shrink-0">
            <span
              className={`text-xs font-medium whitespace-nowrap ${
                probeEnabled
                  ? 'text-amber-600 dark:text-amber-400'
                  : 'text-slate-400 dark:text-slate-500'
              }`}
            >
              {probeEnabled ? '已开启' : '已关闭'}
            </span>
            <AegisSwitch
              size="md"
              checked={probeEnabled}
              onChange={(checked) => {
                setProbeEnabled(checked);
                setError(null);
              }}
            />
          </div>
        </div>

        {/* 区域三：双列天数阈值 */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-0.5">
          <StepperThresholdField
            id="zombie-no-access-days"
            label="连续无访问天数"
            value={noAccessDays}
            min={1}
            max={365}
            tip="资产全部端口连续无访问天数均达到该阈值后，标记为「无访问流量」僵尸。仍计风险分并留在攻击面。建议 ≥ 7 天。"
            tooltipAlign="left"
            rangeHint="范围 1–365 天，建议 ≥ 7 天"
            onChange={(next) => {
              setNoAccessDays(next);
              setError(null);
            }}
          />
          <StepperThresholdField
            id="zombie-inactive-port-days"
            label="连续探活失败天数"
            value={inactivePortDays}
            min={3}
            max={365}
            tip="资产全部端口连续探活失败天数达到该阈值后，标记为「无活跃端口」僵尸。风险分清零并移出攻击面。最低不得低于 3 天，建议 ≥ 7 天。"
            tooltipAlign="right"
            rangeHint="范围 3–365 天，建议 ≥ 7 天"
            onChange={(next) => {
              setInactivePortDays(next);
              setError(null);
            }}
          />
        </div>

        {/* 区域四：错误与生效提示 */}
        {error && (
          <p className="text-xs text-rose-600 dark:text-rose-400 px-0.5">{error}</p>
        )}

        <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/90 dark:bg-white/[0.03] px-3.5 py-3 flex items-start gap-2.5 text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
          <Info className="w-4 h-4 text-amber-500 dark:text-amber-400 shrink-0 mt-0.5" />
          <span>
            保存后立即使用已有累计天数重算僵尸标记，不会清零累计天数，也不会重新扫描历史流量。
          </span>
        </div>
      </form>
    </AegisModal>
  );
}
