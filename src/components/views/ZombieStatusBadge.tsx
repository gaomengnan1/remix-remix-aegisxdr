import React from 'react';
import { Ghost } from 'lucide-react';
import { AssetListRecord, getZombieReasonLabels } from '../../data/assetListData';

type BadgeMode = 'all' | 'badge' | 'causes';
type BadgeSize = 'compact' | 'header';
/** @deprecated 使用 size；保留兼容旧调用 */
type LegacyVariant = 'inline' | 'compact' | 'detail';

interface ZombieStatusBadgeProps {
  asset: Pick<
    AssetListRecord,
    'isZombie' | 'noAccessZombie' | 'inactivePortZombie'
  >;
  /** 展示内容：图标+原因 / 仅图标 / 仅原因 */
  mode?: BadgeMode;
  /** compact=卡片/列表，header=详情标题 */
  size?: BadgeSize;
  /** 禁止换行、不收缩 */
  nowrap?: boolean;
  showOutOfSurfaceNote?: boolean;
  /** @deprecated 映射到 size */
  variant?: LegacyVariant;
  className?: string;
}

function resolveSize(size: BadgeSize | undefined, variant: LegacyVariant | undefined): BadgeSize {
  if (size) return size;
  if (variant === 'detail') return 'header';
  return 'compact';
}

/**
 * 统一僵尸资产标识：无访问流量 / 无活跃端口共用灰色渐变胶囊。
 * 仅消费后端字段 isZombie / noAccessZombie / inactivePortZombie；isZombie !== 1 时不渲染。
 */
export function ZombieStatusBadge({
  asset,
  mode = 'all',
  size,
  nowrap = false,
  showOutOfSurfaceNote = false,
  variant,
  className = '',
}: ZombieStatusBadgeProps) {
  if (asset.isZombie !== 1) return null;

  const resolvedSize = resolveSize(size, variant);
  const reasons = getZombieReasonLabels(asset);
  const resolvedNoActivePort = asset.inactivePortZombie === 1;
  const showMark = mode === 'all' || mode === 'badge';
  const showCauses = (mode === 'all' || mode === 'causes') && reasons.length > 0;
  const isHeader = resolvedSize === 'header';

  const tagSizeClass =
    mode === 'badge'
      ? isHeader
        ? 'w-[22px] h-[22px] p-0 justify-center text-[12px]'
        : 'w-[20px] h-[20px] p-0 justify-center text-[11px]'
      : mode === 'causes'
        ? isHeader
          ? 'h-[22px] px-[10px] text-[12px]'
          : 'h-[20px] px-[8px] text-[11px]'
        : isHeader
          ? 'h-[22px] pl-[3px] pr-[10px] text-[12px]'
          : 'h-[20px] pl-[3px] pr-[8px] text-[11px]';

  const tag = (
    <span
      className={[
        'inline-flex items-center overflow-hidden rounded-full border font-medium leading-none tracking-[0.01em] cursor-default select-none transition-none',
        'text-slate-600 border-slate-300/70 bg-[linear-gradient(180deg,rgba(148,163,184,0.28)_0%,rgba(148,163,184,0.1)_100%)]',
        'dark:text-slate-200 dark:border-white/16 dark:bg-[linear-gradient(180deg,rgba(148,163,184,0.22)_0%,rgba(100,116,139,0.1)_100%)]',
        tagSizeClass,
      ].join(' ')}
      title={reasons.length > 0 ? `僵尸资产：${reasons.join(' · ')}` : '僵尸资产'}
    >
      {showMark && (
        <span
          className={[
            'inline-flex flex-none items-center justify-center rounded-full border',
            'text-slate-600 bg-slate-300/70 border-slate-400/35 shadow-[inset_0_1px_0_rgba(255,255,255,0.45)]',
            'dark:text-slate-100 dark:bg-slate-500/35 dark:border-white/18 dark:shadow-none',
            isHeader ? 'w-[18px] h-[18px]' : 'w-[16px] h-[16px]',
          ].join(' ')}
        >
          <Ghost className={isHeader ? 'w-[11px] h-[11px]' : 'w-[10px] h-[10px]'} />
        </span>
      )}

      {showMark && showCauses && (
        <span className="flex-none w-px h-[10px] mx-[6px] bg-slate-400/40 dark:bg-white/20" />
      )}

      {showCauses && (
        <span
          className={[
            'inline-flex items-center min-w-0 text-slate-600 dark:text-slate-200',
            isHeader ? 'text-[12px]' : 'text-[11px]',
          ].join(' ')}
        >
          {reasons.map((reason, index) => (
            <React.Fragment key={reason}>
              {index > 0 && (
                <span className="mx-[5px] font-bold leading-none text-slate-400/70 dark:text-slate-400/60">
                  ·
                </span>
              )}
              <span className="font-medium leading-none whitespace-nowrap">{reason}</span>
            </React.Fragment>
          ))}
        </span>
      )}
    </span>
  );

  if (showOutOfSurfaceNote && resolvedNoActivePort) {
    return (
      <span
        className={[
          'inline-flex flex-wrap items-center gap-2',
          nowrap ? 'flex-none shrink-0' : '',
          className,
        ]
          .filter(Boolean)
          .join(' ')}
      >
        {tag}
        <span className="text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
          风险分已清零，已移出攻击面
        </span>
      </span>
    );
  }

  return (
    <span
      className={[
        'inline-flex items-center min-w-0 leading-none align-middle',
        nowrap ? 'flex-none shrink-0' : '',
        className,
      ]
        .filter(Boolean)
        .join(' ')}
    >
      {tag}
    </span>
  );
}
