import React from 'react';
import {
  ShieldAlert,
  AlertTriangle,
  Info,
  ArrowDown,
  CheckCircle2,
  Clock,
  XCircle,
  ShieldCheck,
  MinusCircle,
} from 'lucide-react';
import {
  PriorityLevel,
  RiskStatus,
  ScanTaskStatus,
  SeverityLevel,
} from '../../types/aegis';

/* ==========================================================================
   1. Risk Level Badge (--rs-level-*) — 4 Levels: 紧急 / 高危 / 中危 / 低危
   ========================================================================== */
export interface AegisSeverityBadgeProps {
  severity: SeverityLevel;
  showIcon?: boolean;
  size?: 'sm' | 'md';
  className?: string;
}

const SEVERITY_MAP: Record<
  SeverityLevel,
  {
    label: string;
    colorVar: string;
    bgVar: string;
    icon: React.ComponentType<{ className?: string }>;
  }
> = {
  critical: {
    label: '紧急',
    colorVar: 'var(--rs-level-critical)',
    bgVar: 'var(--rs-level-critical-bg)',
    icon: ShieldAlert,
  },
  high: {
    label: '高危',
    colorVar: 'var(--rs-level-high)',
    bgVar: 'var(--rs-level-high-bg)',
    icon: AlertTriangle,
  },
  medium: {
    label: '中危',
    colorVar: 'var(--rs-level-medium)',
    bgVar: 'var(--rs-level-medium-bg)',
    icon: Info,
  },
  low: {
    label: '低危',
    colorVar: 'var(--rs-level-low)',
    bgVar: 'var(--rs-level-low-bg)',
    icon: ArrowDown,
  },
};

export function AegisSeverityBadge({
  severity,
  showIcon = true,
  size = 'md',
  className = '',
}: AegisSeverityBadgeProps) {
  const cfg = SEVERITY_MAP[severity];
  const Icon = cfg.icon;
  const pad = size === 'sm' ? 'px-1.5 py-0.5 text-[11px] gap-1' : 'px-2 py-0.5 text-[12px] gap-1.5';

  return (
    <span
      style={{
        color: cfg.colorVar,
        backgroundColor: cfg.bgVar,
        borderColor: `color-mix(in srgb, ${cfg.colorVar} 24%, transparent)`,
      }}
      className={`inline-flex items-center font-semibold rounded-[var(--r-sm)] border whitespace-nowrap shrink-0 leading-4 ${pad} ${className}`}
    >
      {showIcon && <Icon className={size === 'sm' ? 'w-3 h-3 shrink-0' : 'w-3.5 h-3.5 shrink-0'} />}
      <span>{cfg.label}</span>
    </span>
  );
}

/* ==========================================================================
   2. Risk Status Badge (--rs-status-*) — 5 Statuses: 已修复/待验证/未修复/已收敛/忽略
   ========================================================================== */
export interface AegisStatusBadgeProps {
  status: RiskStatus;
  showIcon?: boolean;
  className?: string;
}

const STATUS_MAP: Record<
  RiskStatus,
  {
    label: string;
    colorVar: string;
    bgVar: string;
    icon: React.ComponentType<{ className?: string }>;
  }
> = {
  fixed: {
    label: '已修复',
    colorVar: 'var(--rs-status-fixed)',
    bgVar: 'var(--rs-status-fixed-bg)',
    icon: CheckCircle2,
  },
  pending: {
    label: '待验证',
    colorVar: 'var(--rs-status-pending)',
    bgVar: 'var(--rs-status-pending-bg)',
    icon: Clock,
  },
  unfixed: {
    label: '未修复',
    colorVar: 'var(--rs-status-unfixed)',
    bgVar: 'var(--rs-status-unfixed-bg)',
    icon: XCircle,
  },
  contained: {
    label: '已收敛',
    colorVar: 'var(--rs-status-contained)',
    bgVar: 'var(--rs-status-contained-bg)',
    icon: ShieldCheck,
  },
  ignored: {
    label: '已忽略',
    colorVar: 'var(--rs-status-ignored)',
    bgVar: 'var(--rs-status-ignored-bg)',
    icon: MinusCircle,
  },
};

export function AegisStatusBadge({
  status,
  showIcon = true,
  className = '',
}: AegisStatusBadgeProps) {
  const cfg = STATUS_MAP[status];
  const Icon = cfg.icon;

  return (
    <span
      style={{
        color: cfg.colorVar,
        backgroundColor: cfg.bgVar,
        borderColor: `color-mix(in srgb, ${cfg.colorVar} 28%, transparent)`,
      }}
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-[12px] font-semibold rounded-[var(--r-sm)] border whitespace-nowrap shrink-0 leading-4 ${className}`}
    >
      {showIcon && <Icon className="w-3 h-3 shrink-0" />}
      <span>{cfg.label}</span>
    </span>
  );
}

/* ==========================================================================
   3. Priority Tags (--rs-priority-*) — Solid Background + White Text
   ========================================================================== */
export interface AegisPriorityTagProps {
  priority: PriorityLevel;
  className?: string;
}

const PRIORITY_MAP: Record<PriorityLevel, { label: string; bgVar: string }> = {
  urgent: { label: '立即修复', bgVar: 'var(--rs-priority-urgent)' },
  high: { label: '优先处理', bgVar: 'var(--rs-priority-high)' },
  track: { label: '跟踪', bgVar: 'var(--rs-priority-track)' },
};

export function AegisPriorityTag({ priority, className = '' }: AegisPriorityTagProps) {
  const cfg = PRIORITY_MAP[priority];
  return (
    <span
      style={{ backgroundColor: cfg.bgVar, color: '#ffffff' }}
      className={`inline-flex items-center px-2 py-0.5 text-[11px] font-bold rounded-[var(--r-sm)] whitespace-nowrap shrink-0 leading-4 ${className}`}
    >
      {cfg.label}
    </span>
  );
}

/* ==========================================================================
   4. Risk Score Progress Bar (--rs-score-*) — 0-10 Scale, Bar + Same-Color Text
   ========================================================================== */
export interface AegisRiskScoreBarProps {
  score: number;
  showLabel?: boolean;
  compact?: boolean;
  className?: string;
}

export function AegisRiskScoreBar({
  score,
  showLabel = true,
  compact = false,
  className = '',
}: AegisRiskScoreBarProps) {
  const clamped = Math.max(0, Math.min(10, score));
  const pct = (clamped / 10) * 100;

  const band =
    clamped >= 9
      ? { label: '紧急', colorVar: 'var(--rs-score-critical)' }
      : clamped >= 7
        ? { label: '高危', colorVar: 'var(--rs-score-high)' }
        : clamped >= 4
          ? { label: '中危', colorVar: 'var(--rs-score-medium)' }
          : { label: '低危', colorVar: 'var(--rs-score-low)' };

  return (
    <div className={`inline-flex items-center gap-2 whitespace-nowrap shrink-0 ${className}`}>
      <div
        className={`${
          compact ? 'w-12' : 'w-16'
        } h-1.5 rounded-full overflow-hidden bg-[var(--c-border-light)]`}
        role="progressbar"
        aria-valuenow={clamped}
        aria-valuemin={0}
        aria-valuemax={10}
      >
        <div
          className="h-full rounded-full transition-all duration-200"
          style={{ width: `${pct}%`, backgroundColor: band.colorVar }}
        />
      </div>
      <span
        className="font-mono text-[12px] font-semibold tabular-nums"
        style={{ color: band.colorVar }}
      >
        {clamped.toFixed(1)}
        {showLabel ? ` ${band.label}` : ''}
      </span>
    </div>
  );
}

/* ==========================================================================
   5. Scan Task Status Badge (已完成 / 进行中 + pulse / 失败 / 未启动)
   ========================================================================== */
export function AegisScanStatusBadge({ status }: { status: ScanTaskStatus }) {
  if (status === 'completed') {
    return (
      <span
        style={{
          color: 'var(--rs-status-fixed)',
          backgroundColor: 'var(--rs-status-fixed-bg)',
          borderColor: 'color-mix(in srgb, var(--rs-status-fixed) 28%, transparent)',
        }}
        className="inline-flex items-center gap-1.5 px-2 py-0.5 text-[12px] font-semibold rounded-[var(--r-sm)] border whitespace-nowrap shrink-0"
      >
        <span
          className="w-1.5 h-1.5 rounded-full"
          style={{ backgroundColor: 'var(--rs-status-fixed)' }}
        />
        <span>已完成</span>
      </span>
    );
  }
  if (status === 'running') {
    return (
      <span
        style={{
          color: 'var(--rs-level-medium)',
          backgroundColor: 'var(--rs-level-medium-bg)',
          borderColor: 'color-mix(in srgb, var(--rs-level-medium) 28%, transparent)',
        }}
        className="inline-flex items-center gap-1.5 px-2 py-0.5 text-[12px] font-semibold rounded-[var(--r-sm)] border whitespace-nowrap shrink-0"
      >
        <span
          className="w-1.5 h-1.5 rounded-full animate-pulse"
          style={{ backgroundColor: 'var(--rs-level-medium)' }}
        />
        <span>进行中</span>
      </span>
    );
  }
  if (status === 'idle') {
    return (
      <span
        className="inline-flex items-center gap-1.5 px-2 py-0.5 text-[12px] font-medium rounded-[var(--r-sm)] border border-[var(--c-border)] bg-[var(--c-bg-hover)] text-[var(--c-text-muted)] whitespace-nowrap shrink-0"
      >
        <span className="w-1.5 h-1.5 rounded-full bg-[var(--c-text-muted)] opacity-60" />
        <span>未启动</span>
      </span>
    );
  }
  return (
    <span
      style={{
        color: 'var(--rs-status-unfixed)',
        backgroundColor: 'var(--rs-status-unfixed-bg)',
        borderColor: 'color-mix(in srgb, var(--rs-status-unfixed) 28%, transparent)',
      }}
      className="inline-flex items-center gap-1.5 px-2 py-0.5 text-[12px] font-semibold rounded-[var(--r-sm)] border whitespace-nowrap shrink-0"
    >
      <XCircle className="w-3 h-3" />
      <span>失败</span>
    </span>
  );
}
