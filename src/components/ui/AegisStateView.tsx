import React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Inbox,
  Lock,
  Radio,
  RefreshCw,
  SearchX,
  ShieldAlert,
  ShieldCheck,
  WifiOff,
} from 'lucide-react';

export type AegisEmptyVariant = 'glass' | 'inline' | 'error' | 'permission' | 'onboarding';

interface AegisEmptyStateProps {
  variant?: AegisEmptyVariant;
  title: string;
  description: string;
  actionLabel?: string;
  onAction?: () => void;
  secondaryLabel?: string;
  onSecondaryAction?: () => void;
  steps?: string[];
  className?: string;
}

export function AegisEmptyState({
  variant = 'glass',
  title,
  description,
  actionLabel,
  onAction,
  secondaryLabel,
  onSecondaryAction,
  steps = ['安装主机 Agent 或镜像传感器', '绑定生产基线防护策略', '开启实时异常行为告警'],
  className = '',
}: AegisEmptyStateProps) {
  if (variant === 'onboarding') {
    return (
      <div
        className={`rounded-2xl bg-white/80 dark:bg-slate-900/70 backdrop-blur-xl border border-slate-200/80 dark:border-white/10 p-6 ${className}`}
      >
        <h3 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
          {title}
        </h3>
        <p className="mt-1 text-[13px] text-slate-500 dark:text-slate-400">{description}</p>
        <ol className="mt-4 space-y-2.5">
          {steps.map((s, idx) => (
            <li
              key={s}
              className="flex items-center gap-3 px-3 py-2 rounded-xl bg-slate-50/80 dark:bg-white/[0.03] border border-slate-200/70 dark:border-white/[0.06] text-[13px] text-slate-700 dark:text-slate-200"
            >
              <span className="w-5 h-5 rounded-full bg-violet-600/12 text-violet-700 dark:text-violet-300 font-mono text-[11px] font-semibold flex items-center justify-center shrink-0">
                {idx + 1}
              </span>
              <span>{s}</span>
            </li>
          ))}
        </ol>
        {actionLabel && onAction && (
          <button
            type="button"
            onClick={onAction}
            className="mt-4 px-4 py-2 rounded-xl bg-violet-600 hover:bg-violet-700 text-white text-sm font-medium transition-colors"
          >
            {actionLabel}
          </button>
        )}
      </div>
    );
  }

  if (variant === 'permission') {
    return (
      <div
        className={`rounded-2xl bg-slate-100/70 dark:bg-[#0B111E]/85 border border-slate-200/80 dark:border-white/10 py-9 px-6 text-center ${className}`}
      >
        <div className="mx-auto w-10 h-10 rounded-xl bg-amber-500/10 dark:bg-amber-500/15 border border-amber-500/25 flex items-center justify-center text-amber-600 dark:text-amber-400">
          <Lock className="w-4 h-4" />
        </div>
        <h3 className="mt-3 text-[15px] font-semibold text-slate-900 dark:text-white font-display">
          {title}
        </h3>
        <p className="mt-1 text-[13px] text-slate-500 dark:text-slate-400 max-w-sm mx-auto leading-relaxed">
          {description}
        </p>
        {actionLabel && onAction && (
          <button
            type="button"
            onClick={onAction}
            className="mt-4 px-4 py-2 rounded-xl border border-amber-500/35 text-amber-700 dark:text-amber-300 hover:bg-amber-500/10 text-sm font-medium transition-colors"
          >
            {actionLabel}
          </button>
        )}
      </div>
    );
  }

  if (variant === 'inline') {
    return (
      <div
        className={`rounded-xl border border-slate-200/80 dark:border-slate-800 bg-white/60 dark:bg-slate-900/50 py-10 px-6 text-center ${className}`}
      >
        <Inbox className="w-6 h-6 text-slate-400 dark:text-slate-500 mx-auto" />
        <p className="mt-2.5 text-[15px] font-semibold text-slate-900 dark:text-slate-100">{title}</p>
        <p className="mt-1 text-[13px] text-slate-500 dark:text-slate-400 max-w-sm mx-auto">
          {description}
        </p>
        {actionLabel && onAction && (
          <button
            type="button"
            onClick={onAction}
            className="mt-4 px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:border-violet-400 text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors"
          >
            {actionLabel}
          </button>
        )}
      </div>
    );
  }

  if (variant === 'error') {
    return (
      <div
        className={`rounded-2xl bg-rose-500/[0.04] dark:bg-rose-500/[0.07] border border-rose-300/60 dark:border-rose-500/30 py-9 px-6 text-center ${className}`}
      >
        <div className="mx-auto w-10 h-10 rounded-xl bg-rose-500/10 dark:bg-rose-500/20 border border-rose-500/25 flex items-center justify-center text-rose-600 dark:text-rose-400">
          <WifiOff className="w-5 h-5" />
        </div>
        <h3 className="mt-3 text-[15px] font-semibold text-slate-900 dark:text-white font-display">
          {title}
        </h3>
        <p className="mt-1 text-[13px] text-slate-600 dark:text-slate-300 max-w-md mx-auto leading-relaxed">
          {description}
        </p>
        <div className="mt-4 flex items-center justify-center gap-2.5">
          {actionLabel && onAction && (
            <button
              type="button"
              onClick={onAction}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-700 text-white text-sm font-medium transition-colors"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>{actionLabel}</span>
            </button>
          )}
          {secondaryLabel && onSecondaryAction && (
            <button
              type="button"
              onClick={onSecondaryAction}
              className="px-4 py-2 rounded-xl border border-slate-200 dark:border-slate-700 text-sm font-medium text-slate-700 dark:text-slate-200 hover:bg-white dark:hover:bg-slate-800 transition-colors"
            >
              {secondaryLabel}
            </button>
          )}
        </div>
      </div>
    );
  }

  return (
    <div
      className={`rounded-2xl bg-white/80 dark:bg-slate-900/70 backdrop-blur-xl border border-slate-200/80 dark:border-white/10 shadow-[inset_0_1px_0_rgba(255,255,255,0.85)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.07)] py-10 px-6 text-center ${className}`}
    >
      <div className="mx-auto w-11 h-11 rounded-2xl bg-gradient-to-br from-violet-500/15 to-purple-500/10 border border-violet-400/30 flex items-center justify-center text-violet-600 dark:text-violet-300">
        <SearchX className="w-5 h-5" />
      </div>
      <h3 className="mt-3.5 text-[15px] font-semibold text-slate-900 dark:text-white font-display">
        {title}
      </h3>
      <p className="mt-1 text-[13px] text-slate-500 dark:text-slate-400 max-w-md mx-auto leading-relaxed">
        {description}
      </p>
      {(actionLabel || secondaryLabel) && (
        <div className="mt-5 flex items-center justify-center gap-2.5">
          {actionLabel && onAction && (
            <button
              type="button"
              onClick={onAction}
              className="px-4 py-2 rounded-xl bg-violet-600 hover:bg-violet-700 text-white text-sm font-medium transition-colors shadow-xs"
            >
              {actionLabel}
            </button>
          )}
          {secondaryLabel && onSecondaryAction && (
            <button
              type="button"
              onClick={onSecondaryAction}
              className="px-4 py-2 rounded-xl border border-slate-200 dark:border-slate-700 text-sm font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
            >
              {secondaryLabel}
            </button>
          )}
        </div>
      )}
    </div>
  );
}

export function AegisSkeletonRows({ rows = 3 }: { rows?: number }) {
  return (
    <div className="rounded-2xl bg-white/80 dark:bg-slate-900/70 border border-slate-200/80 dark:border-white/10 divide-y divide-slate-100 dark:divide-white/[0.06] overflow-hidden">
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="px-5 py-3.5 flex items-center justify-between gap-4 animate-pulse">
          <div className="flex items-center gap-3 flex-1">
            <div className="w-14 h-3.5 rounded-md bg-slate-200/80 dark:bg-slate-800" />
            <div className="w-44 h-3.5 rounded-md bg-slate-200/70 dark:bg-slate-800/80" />
          </div>
          <div className="w-24 h-3.5 rounded-md bg-slate-200/60 dark:bg-slate-800/60" />
          <div className="w-16 h-6 rounded-lg bg-slate-200/80 dark:bg-slate-800" />
        </div>
      ))}
    </div>
  );
}

export function AegisSkeletonCards({ count = 3 }: { count?: number }) {
  return (
    <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
      {Array.from({ length: count }).map((_, i) => (
        <div
          key={i}
          className="rounded-2xl bg-white/80 dark:bg-slate-900/70 border border-slate-200/80 dark:border-white/10 p-5 space-y-3 animate-pulse"
        >
          <div className="w-9 h-9 rounded-xl bg-slate-200/80 dark:bg-slate-800" />
          <div className="w-2/3 h-4 rounded-md bg-slate-200/80 dark:bg-slate-800" />
          <div className="w-full h-3 rounded-md bg-slate-200/60 dark:bg-slate-800/70" />
          <div className="w-4/5 h-3 rounded-md bg-slate-200/60 dark:bg-slate-800/70" />
        </div>
      ))}
    </div>
  );
}

export type AegisSemanticState =
  | 'healthy'
  | 'warning'
  | 'critical'
  | 'isolated'
  | 'offline'
  | 'streaming';

const STATE_CONFIG: Record<
  AegisSemanticState,
  {
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    inlineClass: string;
    surfaceClass: string;
  }
> = {
  healthy: {
    label: '运行正常',
    icon: CheckCircle2,
    inlineClass: 'text-emerald-600 dark:text-emerald-400',
    surfaceClass:
      'bg-emerald-500/10 border-emerald-500/25 text-emerald-700 dark:text-emerald-300',
  },
  warning: {
    label: '存在告警',
    icon: AlertTriangle,
    inlineClass: 'text-amber-600 dark:text-amber-400',
    surfaceClass: 'bg-amber-500/10 border-amber-500/25 text-amber-700 dark:text-amber-300',
  },
  critical: {
    label: '高危阻断',
    icon: ShieldAlert,
    inlineClass: 'text-rose-600 dark:text-rose-400',
    surfaceClass: 'bg-rose-500/10 border-rose-500/25 text-rose-700 dark:text-rose-300',
  },
  isolated: {
    label: '已微隔离',
    icon: ShieldCheck,
    inlineClass: 'text-violet-600 dark:text-violet-400',
    surfaceClass: 'bg-violet-500/10 border-violet-500/25 text-violet-700 dark:text-violet-300',
  },
  offline: {
    label: '探针离线',
    icon: WifiOff,
    inlineClass: 'text-slate-500 dark:text-slate-400',
    surfaceClass: 'bg-slate-500/10 border-slate-500/25 text-slate-600 dark:text-slate-300',
  },
  streaming: {
    label: '实时遥测中',
    icon: Radio,
    inlineClass: 'text-sky-600 dark:text-sky-400',
    surfaceClass: 'bg-sky-500/10 border-sky-500/25 text-sky-700 dark:text-sky-300',
  },
};

export function AegisStatusControl({
  state,
  styleType = 'inline',
}: {
  state: AegisSemanticState;
  styleType?: 'inline' | 'surface';
}) {
  const cfg = STATE_CONFIG[state];
  const Icon = cfg.icon;

  if (styleType === 'surface') {
    return (
      <span
        className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs font-medium whitespace-nowrap ${cfg.surfaceClass}`}
      >
        <Icon className="w-3.5 h-3.5 shrink-0" />
        <span>{cfg.label}</span>
      </span>
    );
  }

  return (
    <span
      className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${cfg.inlineClass}`}
    >
      <Icon className="w-3.5 h-3.5 shrink-0" />
      <span>{cfg.label}</span>
    </span>
  );
}
