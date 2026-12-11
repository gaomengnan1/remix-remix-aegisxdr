import React from 'react';
import { AlertOctagon, AlertTriangle, CheckCircle2, Flame, Info, ShieldAlert, X } from 'lucide-react';
import { Severity } from '../../types/navigation';

export type VulnLevel = 'key-vuln' | 'urgent' | 'high' | 'medium' | 'low';

export const VULN_LEVEL_META: Record<
  VulnLevel,
  {
    label: string;
    rank: number;
    dotClass: string;
    textClass: string;
    icon: React.ComponentType<{ className?: string }>;
  }
> = {
  'key-vuln': {
    label: '关键漏洞',
    rank: 5,
    dotClass: 'bg-rose-600',
    textClass: 'text-rose-700 dark:text-rose-400 font-semibold',
    icon: Flame,
  },
  urgent: {
    label: '紧急',
    rank: 4,
    dotClass: 'bg-orange-500',
    textClass: 'text-orange-600 dark:text-orange-400 font-semibold',
    icon: AlertOctagon,
  },
  high: {
    label: '高危',
    rank: 3,
    dotClass: 'bg-amber-500',
    textClass: 'text-amber-600 dark:text-amber-400 font-semibold',
    icon: AlertTriangle,
  },
  medium: {
    label: '中危',
    rank: 2,
    dotClass: 'bg-violet-500',
    textClass: 'text-violet-600 dark:text-violet-400 font-medium',
    icon: Info,
  },
  low: {
    label: '低危',
    rank: 1,
    dotClass: 'bg-slate-400',
    textClass: 'text-slate-500 dark:text-slate-400 font-medium',
    icon: CheckCircle2,
  },
};

export function VulnLevelText({
  level,
  showIcon = true,
}: {
  level: VulnLevel;
  showIcon?: boolean;
}) {
  const meta = VULN_LEVEL_META[level];
  const Icon = meta.icon;
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs whitespace-nowrap ${meta.textClass}`}>
      {showIcon ? (
        <Icon className="w-3.5 h-3.5 shrink-0" />
      ) : (
        <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${meta.dotClass}`} />
      )}
      <span>{meta.label}</span>
    </span>
  );
}

export const SEVERITY_META: Record<
  Severity,
  { label: string; textClass: string; icon: React.ComponentType<{ className?: string }> }
> = {
  critical: {
    label: '严重',
    textClass: 'text-rose-600 dark:text-rose-400 font-semibold',
    icon: ShieldAlert,
  },
  high: {
    label: '高危',
    textClass: 'text-amber-600 dark:text-amber-400 font-semibold',
    icon: AlertTriangle,
  },
  medium: {
    label: '中危',
    textClass: 'text-violet-600 dark:text-violet-400 font-medium',
    icon: Info,
  },
  low: {
    label: '低危',
    textClass: 'text-slate-500 dark:text-slate-400 font-medium',
    icon: CheckCircle2,
  },
};

export function SeverityText({ severity }: { severity: Severity }) {
  const meta = SEVERITY_META[severity];
  const Icon = meta.icon;
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs whitespace-nowrap ${meta.textClass}`}>
      <Icon className="w-3.5 h-3.5 shrink-0" />
      <span>{meta.label}</span>
    </span>
  );
}

export function PageHeader({
  title,
  subtitle,
  count: _count,
  meta,
  actions,
  compact: _compact = false,
}: {
  title: string;
  subtitle?: string;
  count?: number | string;
  meta?: React.ReactNode;
  actions?: React.ReactNode;
  compact?: boolean;
}) {
  return (
    <div className="flex shrink-0 flex-wrap items-center justify-between gap-3 pb-3.5 border-b border-slate-200/80 dark:border-slate-800">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display leading-tight whitespace-nowrap">
            {title}
          </h1>
          {meta && <div className="flex items-center gap-2 shrink-0">{meta}</div>}
        </div>
        {subtitle && (
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {subtitle}
          </p>
        )}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2 shrink-0">{actions}</div>}
    </div>
  );
}

export function DetailDrawer({
  open,
  onClose,
  title,
  subtitle,
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: React.ReactNode;
}) {
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex justify-end">
      <div
        className="fixed inset-0 bg-slate-950/35 backdrop-blur-[2px] transition-opacity"
        onClick={onClose}
        aria-hidden="true"
      />
      <aside className="relative z-10 w-full max-w-lg rounded-l-[22px] bg-white dark:bg-slate-900 h-full border-l border-slate-200 dark:border-slate-800 shadow-2xl flex flex-col overflow-hidden">
        <div className="flex items-start justify-between gap-4 px-6 py-5 border-b border-slate-200 dark:border-slate-800">
          <div className="min-w-0">
            {subtitle && (
              <p className="text-[11px] font-mono text-slate-500 dark:text-slate-400 mb-1 truncate">
                {subtitle}
              </p>
            )}
            <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display leading-snug">
              {title}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="关闭详情面板"
            className="p-2 rounded-xl text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto workspace-scroll px-6 py-5 text-[13px]">{children}</div>
      </aside>
    </div>
  );
}
