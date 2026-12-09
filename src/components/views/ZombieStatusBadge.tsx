import React from 'react';
import { Ghost } from 'lucide-react';
import { AssetListRecord, formatZombieReasons, getZombieReasonLabels } from '../../data/assetListData';

interface ZombieStatusBadgeProps {
  asset: Pick<
    AssetListRecord,
    'isZombie' | 'noAccessZombie' | 'inactivePortZombie'
  >;
  variant?: 'inline' | 'compact' | 'detail';
  showOutOfSurfaceNote?: boolean;
  className?: string;
}

/**
 * 统一僵尸资产标识组件（列表、专属面板、详情、攻击路径通用）
 * 仅消费后端计算好的三个字段：isZombie / noAccessZombie / inactivePortZombie
 * isZombie === 0 时不渲染任何僵尸 UI。
 */
export function ZombieStatusBadge({
  asset,
  variant = 'inline',
  showOutOfSurfaceNote = false,
  className = '',
}: ZombieStatusBadgeProps) {
  if (asset.isZombie !== 1) return null;

  const reasons = getZombieReasonLabels(asset);
  const reasonsText = formatZombieReasons(asset, ' · ');

  if (variant === 'inline') {
    return (
      <span
        title={reasonsText ? `僵尸资产：${reasonsText}` : '僵尸资产'}
        className={`inline-flex items-center gap-1 rounded-md border border-slate-300/90 dark:border-slate-600/80 bg-slate-200/75 dark:bg-slate-700/60 px-1.5 py-[1px] text-[10.5px] font-medium text-slate-700 dark:text-slate-200 whitespace-nowrap ${className}`}
      >
        <Ghost className="w-3 h-3 text-slate-500 dark:text-slate-300 shrink-0" />
        <span>僵尸</span>
        {reasonsText && (
          <span className="text-slate-500 dark:text-slate-300/90 font-normal">
            · {reasonsText}
          </span>
        )}
      </span>
    );
  }

  if (variant === 'compact') {
    return (
      <div className={`inline-flex flex-wrap items-center gap-1 ${className}`}>
        <span className="inline-flex items-center gap-1 rounded-md border border-slate-300/90 dark:border-slate-600/80 bg-slate-200/80 dark:bg-slate-700/65 px-1.5 py-[1px] text-[10.5px] font-medium text-slate-700 dark:text-slate-200 whitespace-nowrap">
          <Ghost className="w-3 h-3 text-slate-500 dark:text-slate-300 shrink-0" />
          <span>僵尸资产</span>
        </span>
        {reasons.map((reason) => (
          <span
            key={reason}
            className={`inline-flex items-center rounded-md px-1.5 py-[1px] text-[10.5px] font-medium whitespace-nowrap ${
              reason === '无活跃端口'
                ? 'bg-amber-500/10 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300 border border-amber-500/20'
                : 'bg-slate-500/10 text-slate-600 dark:bg-white/[0.06] dark:text-slate-300 border border-slate-300/60 dark:border-white/[0.08]'
            }`}
          >
            {reason}
          </span>
        ))}
      </div>
    );
  }

  return (
    <div className={`flex flex-wrap items-center gap-1.5 ${className}`}>
      <span className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300/90 dark:border-slate-600/80 bg-slate-100 dark:bg-slate-800/85 px-2 py-0.5 text-[11px] font-semibold text-slate-700 dark:text-slate-100 whitespace-nowrap">
        <Ghost className="w-3.5 h-3.5 text-slate-500 dark:text-slate-300 shrink-0" />
        <span>僵尸资产</span>
      </span>
      {reasons.map((reason) => (
        <span
          key={reason}
          className={`inline-flex items-center rounded-lg px-2 py-0.5 text-[11px] font-medium whitespace-nowrap ${
            reason === '无活跃端口'
              ? 'bg-amber-500/12 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300 border border-amber-500/25'
              : 'bg-slate-500/10 text-slate-600 dark:bg-white/[0.07] dark:text-slate-300 border border-slate-300/70 dark:border-white/[0.1]'
          }`}
        >
          {reason}
        </span>
      ))}
      {showOutOfSurfaceNote && asset.inactivePortZombie === 1 && (
        <span className="inline-flex items-center rounded-lg bg-slate-100 dark:bg-white/[0.05] border border-slate-200/80 dark:border-white/[0.08] px-2 py-0.5 text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
          风险分清零 · 已移出攻击面
        </span>
      )}
    </div>
  );
}
