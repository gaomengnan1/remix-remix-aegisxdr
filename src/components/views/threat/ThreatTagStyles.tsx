import React from 'react';
import {
  Ban,
  Check,
  Clock3,
  EyeOff,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';

export type ThreatTagStylePreset =
  | 'split-dot'
  | 'rail-minimal'
  | 'contrast-todo'
  | 'audit-stamp'
  | 'capsule-contrast';

export interface ThreatTagStyleOption {
  id: ThreatTagStylePreset;
  label: string;
  hint: string;
}

export const THREAT_TAG_STYLE_OPTIONS: ThreatTagStyleOption[] = [
  { id: 'split-dot', label: '圆点分栏', hint: '柔和圆点框 + 双格分栏条' },
  { id: 'rail-minimal', label: '左色条极简', hint: '左竖色条 + 箭头流向，视觉最轻' },
  { id: 'contrast-todo', label: '主次反差', hint: '未处理高亮实底，已处置退为静默' },
  { id: 'audit-stamp', label: '审计印章', hint: '图标印章框 + 等宽单行策略条' },
  { id: 'capsule-contrast', label: '胶囊对比', hint: '圆胶囊状态 + 方角策略与彩色角色标' },
];

export type DispositionKind =
  | 'pending'
  | 'banned'
  | 'isolated'
  | 'banned_isolated'
  | 'whitelisted'
  | 'handled'
  | 'ignored';

interface DispositionMeta {
  label: string;
  secondaryLabel?: string;
}

const DISPOSITION_TEXT: Record<DispositionKind, DispositionMeta> = {
  pending: { label: '未处理' },
  banned: { label: '已封禁' },
  isolated: { label: '已隔离' },
  banned_isolated: { label: '已封禁', secondaryLabel: '已隔离' },
  whitelisted: { label: '已加白' },
  handled: { label: '已处置' },
  ignored: { label: '已忽略' },
};

function renderDispositionIcon(kind: DispositionKind, className = 'w-3 h-3 shrink-0') {
  switch (kind) {
    case 'pending':
      return <Clock3 className={className} />;
    case 'banned':
    case 'banned_isolated':
      return <Ban className={className} />;
    case 'isolated':
      return <ShieldAlert className={className} />;
    case 'whitelisted':
    case 'handled':
      return <ShieldCheck className={className} />;
    case 'ignored':
      return <EyeOff className={className} />;
  }
}

export function ThreatDispositionTag({
  kind,
  preset = 'split-dot',
}: {
  kind: DispositionKind;
  preset?: ThreatTagStylePreset;
}) {
  const meta = DISPOSITION_TEXT[kind];
  const fullLabel = meta.secondaryLabel ? `${meta.label} / ${meta.secondaryLabel}` : meta.label;

  if (preset === 'rail-minimal') {
    const railStyles: Record<DispositionKind, string> = {
      pending:
        'border-l-amber-500 bg-amber-50/70 dark:bg-amber-500/[0.1] text-amber-700 dark:text-amber-300',
      banned:
        'border-l-rose-500 bg-rose-50/70 dark:bg-rose-500/[0.1] text-rose-700 dark:text-rose-300',
      isolated:
        'border-l-sky-500 bg-sky-50/70 dark:bg-sky-500/[0.1] text-sky-700 dark:text-sky-300',
      banned_isolated:
        'border-l-orange-500 bg-orange-50/70 dark:bg-orange-500/[0.1] text-orange-700 dark:text-orange-300',
      whitelisted:
        'border-l-emerald-500 bg-emerald-50/70 dark:bg-emerald-500/[0.1] text-emerald-700 dark:text-emerald-300',
      handled:
        'border-l-emerald-500 bg-emerald-50/70 dark:bg-emerald-500/[0.1] text-emerald-700 dark:text-emerald-300',
      ignored:
        'border-l-slate-400 bg-slate-100/75 dark:bg-white/[0.05] text-slate-500 dark:text-slate-400',
    };
    return (
      <span
        className={`inline-flex items-center gap-1.5 pl-2 pr-2 py-0.5 border-l-2 rounded-r text-[11px] font-medium whitespace-nowrap ${railStyles[kind]}`}
      >
        {renderDispositionIcon(kind, 'w-3 h-3 shrink-0 opacity-85')}
        <span>{fullLabel}</span>
      </span>
    );
  }

  if (preset === 'contrast-todo') {
    if (kind === 'pending') {
      return (
        <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-amber-600 dark:bg-amber-500 text-white dark:text-slate-950 text-[11px] font-semibold whitespace-nowrap shadow-2xs">
          <span className="w-1.5 h-1.5 rounded-full bg-white dark:bg-slate-950 shrink-0" />
          <span>未处理</span>
        </span>
      );
    }
    const quietStyles: Record<Exclude<DispositionKind, 'pending'>, { wrap: string; dot: string }> = {
      banned: {
        wrap: 'bg-slate-100/80 dark:bg-white/[0.05] text-rose-700 dark:text-rose-300',
        dot: 'bg-rose-500',
      },
      isolated: {
        wrap: 'bg-slate-100/80 dark:bg-white/[0.05] text-sky-700 dark:text-sky-300',
        dot: 'bg-sky-500',
      },
      banned_isolated: {
        wrap: 'bg-slate-100/80 dark:bg-white/[0.05] text-orange-700 dark:text-orange-300',
        dot: 'bg-orange-500',
      },
      whitelisted: {
        wrap: 'bg-slate-100/80 dark:bg-white/[0.05] text-emerald-700 dark:text-emerald-300',
        dot: 'bg-emerald-500',
      },
      handled: {
        wrap: 'bg-slate-100/80 dark:bg-white/[0.05] text-emerald-700 dark:text-emerald-300',
        dot: 'bg-emerald-500',
      },
      ignored: {
        wrap: 'bg-slate-100/60 dark:bg-white/[0.04] text-slate-400 dark:text-slate-500',
        dot: 'bg-slate-400',
      },
    };
    const style = quietStyles[kind];
    return (
      <span
        className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md text-[11px] font-medium whitespace-nowrap ${style.wrap}`}
      >
        <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${style.dot}`} />
        <span>{fullLabel}</span>
      </span>
    );
  }

  if (preset === 'audit-stamp') {
    const stampStyles: Record<DispositionKind, string> = {
      pending:
        'border-amber-400/70 dark:border-amber-400/40 text-amber-700 dark:text-amber-300 bg-transparent',
      banned:
        'border-rose-400/70 dark:border-rose-400/40 text-rose-700 dark:text-rose-300 bg-transparent',
      isolated:
        'border-sky-400/70 dark:border-sky-400/40 text-sky-700 dark:text-sky-300 bg-transparent',
      banned_isolated:
        'border-orange-400/70 dark:border-orange-400/40 text-orange-700 dark:text-orange-300 bg-transparent',
      whitelisted:
        'border-emerald-400/70 dark:border-emerald-400/40 text-emerald-700 dark:text-emerald-300 bg-transparent',
      handled:
        'border-emerald-400/70 dark:border-emerald-400/40 text-emerald-700 dark:text-emerald-300 bg-transparent',
      ignored:
        'border-dashed border-slate-300 dark:border-white/[0.16] text-slate-500 dark:text-slate-400 bg-transparent',
    };
    return (
      <span
        className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[11px] font-semibold tracking-tight whitespace-nowrap ${stampStyles[kind]}`}
      >
        {renderDispositionIcon(kind, 'w-3 h-3 shrink-0')}
        <span>{fullLabel}</span>
      </span>
    );
  }

  if (preset === 'capsule-contrast') {
    const capsuleStyles: Record<DispositionKind, { wrap: string; dot: string }> = {
      pending: {
        wrap: 'bg-amber-100/90 dark:bg-amber-500/20 text-amber-800 dark:text-amber-200',
        dot: 'bg-amber-500',
      },
      banned: {
        wrap: 'bg-rose-100/90 dark:bg-rose-500/20 text-rose-800 dark:text-rose-200',
        dot: 'bg-rose-500',
      },
      isolated: {
        wrap: 'bg-sky-100/90 dark:bg-sky-500/20 text-sky-800 dark:text-sky-200',
        dot: 'bg-sky-500',
      },
      banned_isolated: {
        wrap: 'bg-orange-100/90 dark:bg-orange-500/20 text-orange-800 dark:text-orange-200',
        dot: 'bg-orange-500',
      },
      whitelisted: {
        wrap: 'bg-emerald-100/90 dark:bg-emerald-500/20 text-emerald-800 dark:text-emerald-200',
        dot: 'bg-emerald-500',
      },
      handled: {
        wrap: 'bg-emerald-100/90 dark:bg-emerald-500/20 text-emerald-800 dark:text-emerald-200',
        dot: 'bg-emerald-500',
      },
      ignored: {
        wrap: 'bg-slate-200/80 dark:bg-white/[0.08] text-slate-600 dark:text-slate-300',
        dot: 'bg-slate-400',
      },
    };
    const style = capsuleStyles[kind];
    return (
      <span
        className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-medium whitespace-nowrap ${style.wrap}`}
      >
        <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${style.dot}`} />
        <span>{fullLabel}</span>
      </span>
    );
  }

  // 默认 split-dot：圆点软底边框标签
  if (kind === 'banned_isolated') {
    return (
      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md border border-orange-200/80 dark:border-orange-500/30 bg-orange-50/80 dark:bg-orange-500/10 text-[11px] font-medium whitespace-nowrap">
        <span className="w-1.5 h-1.5 rounded-full bg-orange-500 shrink-0" />
        <span className="text-orange-700 dark:text-orange-300">已封禁</span>
        <span className="text-slate-300 dark:text-slate-600">/</span>
        <span className="text-sky-700 dark:text-sky-300">已隔离</span>
      </span>
    );
  }

  const splitDotStyles: Record<Exclude<DispositionKind, 'banned_isolated'>, { wrap: string; dot: string }> = {
    pending: {
      wrap: 'border-amber-200/85 dark:border-amber-500/30 bg-amber-50/85 dark:bg-amber-500/10 text-amber-700 dark:text-amber-300',
      dot: 'bg-amber-500',
    },
    banned: {
      wrap: 'border-rose-200/80 dark:border-rose-500/30 bg-rose-50/80 dark:bg-rose-500/10 text-rose-700 dark:text-rose-300',
      dot: 'bg-rose-500',
    },
    isolated: {
      wrap: 'border-sky-200/80 dark:border-sky-500/30 bg-sky-50/80 dark:bg-sky-500/10 text-sky-700 dark:text-sky-300',
      dot: 'bg-sky-500',
    },
    whitelisted: {
      wrap: 'border-emerald-200/80 dark:border-emerald-500/30 bg-emerald-50/80 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
      dot: 'bg-emerald-500',
    },
    handled: {
      wrap: 'border-emerald-200/80 dark:border-emerald-500/30 bg-emerald-50/80 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
      dot: 'bg-emerald-500',
    },
    ignored: {
      wrap: 'border-slate-200/85 dark:border-white/[0.1] bg-slate-100/80 dark:bg-white/[0.05] text-slate-500 dark:text-slate-400',
      dot: 'bg-slate-400',
    },
  };
  const style = splitDotStyles[kind];
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md border text-[11px] font-medium whitespace-nowrap ${style.wrap}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${style.dot}`} />
      <span>{meta.label}</span>
    </span>
  );
}

export function ThreatActionResultTag({
  actionLabel,
  actionTone,
  resultLabel,
  resultTone,
  preset = 'split-dot',
}: {
  actionLabel: string;
  actionTone: 'block' | 'alert' | 'pass';
  resultLabel: string;
  resultTone: 'success' | 'failed' | 'warn';
  preset?: ThreatTagStylePreset;
}) {
  if (preset === 'rail-minimal') {
    return (
      <span className="inline-flex items-center gap-1.5 text-[11px] whitespace-nowrap">
        <span
          className={`px-1.5 py-0.5 rounded font-medium ${
            actionTone === 'block'
              ? 'bg-orange-100/75 dark:bg-orange-500/15 text-orange-700 dark:text-orange-300'
              : actionTone === 'alert'
              ? 'bg-amber-100/75 dark:bg-amber-500/15 text-amber-700 dark:text-amber-300'
              : 'bg-slate-100 dark:bg-white/[0.08] text-slate-600 dark:text-slate-300'
          }`}
        >
          {actionLabel}
        </span>
        <span className="text-slate-300 dark:text-slate-600">→</span>
        <span
          className={`inline-flex items-center gap-0.5 font-medium ${
            resultTone === 'success'
              ? 'text-emerald-600 dark:text-emerald-400'
              : resultTone === 'failed'
              ? 'text-rose-600 dark:text-rose-400'
              : 'text-amber-600 dark:text-amber-400'
          }`}
        >
          {resultTone === 'success' && <Check className="w-3 h-3 shrink-0" />}
          {resultTone === 'failed' && <X className="w-3 h-3 shrink-0" />}
          <span>{resultLabel}</span>
        </span>
      </span>
    );
  }

  if (preset === 'contrast-todo') {
    return (
      <span className="inline-flex items-center gap-1.5 text-[11px] whitespace-nowrap">
        <span
          className={`px-1.5 py-0.5 rounded border text-[11px] font-medium ${
            actionTone === 'block'
              ? 'border-orange-300/80 dark:border-orange-500/35 text-orange-700 dark:text-orange-300'
              : 'border-slate-300/80 dark:border-white/[0.14] text-slate-600 dark:text-slate-300'
          }`}
        >
          {actionLabel}
        </span>
        <span className="text-slate-300 dark:text-slate-700">/</span>
        <span
          className={`font-medium ${
            resultTone === 'success'
              ? 'text-emerald-600 dark:text-emerald-400'
              : resultTone === 'failed'
              ? 'text-rose-600 dark:text-rose-400'
              : 'text-slate-500 dark:text-slate-400'
          }`}
        >
          {resultLabel}
        </span>
      </span>
    );
  }

  if (preset === 'audit-stamp') {
    return (
      <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-slate-100/90 dark:bg-white/[0.06] border border-slate-200/70 dark:border-white/[0.08] font-mono text-[11px] whitespace-nowrap">
        <span
          className={
            actionTone === 'block'
              ? 'text-orange-700 dark:text-orange-300 font-semibold'
              : 'text-amber-700 dark:text-amber-300 font-semibold'
          }
        >
          {actionLabel}
        </span>
        <span className="text-slate-300 dark:text-slate-600">·</span>
        <span
          className={
            resultTone === 'success'
              ? 'text-emerald-700 dark:text-emerald-300 font-medium'
              : resultTone === 'failed'
              ? 'text-rose-700 dark:text-rose-300 font-medium'
              : 'text-slate-600 dark:text-slate-300'
          }
        >
          {resultLabel}
        </span>
      </span>
    );
  }

  if (preset === 'capsule-contrast') {
    return (
      <span className="inline-flex items-center gap-1 text-[11px] whitespace-nowrap">
        <span
          className={`px-1.5 py-0.5 rounded-sm font-medium ${
            actionTone === 'block'
              ? 'bg-orange-100/85 dark:bg-orange-500/20 text-orange-800 dark:text-orange-200'
              : 'bg-amber-100/85 dark:bg-amber-500/20 text-amber-800 dark:text-amber-200'
          }`}
        >
          {actionLabel}
        </span>
        <span
          className={`px-1.5 py-0.5 rounded-sm font-medium ${
            resultTone === 'success'
              ? 'bg-emerald-100/80 dark:bg-emerald-500/20 text-emerald-800 dark:text-emerald-200'
              : resultTone === 'failed'
              ? 'bg-rose-100/80 dark:bg-rose-500/20 text-rose-800 dark:text-rose-200'
              : 'bg-slate-100 dark:bg-white/[0.08] text-slate-600 dark:text-slate-300'
          }`}
        >
          {resultLabel}
        </span>
      </span>
    );
  }

  // 默认 split-dot：双格分栏框
  return (
    <span className="inline-flex items-center rounded-md border border-slate-200/85 dark:border-white/[0.1] divide-x divide-slate-200/85 dark:divide-white/[0.1] overflow-hidden text-[11px] whitespace-nowrap">
      <span
        className={`px-1.5 py-0.5 font-medium ${
          actionTone === 'block'
            ? 'bg-orange-50/80 dark:bg-orange-500/10 text-orange-700 dark:text-orange-300'
            : 'bg-amber-50/80 dark:bg-amber-500/10 text-amber-700 dark:text-amber-300'
        }`}
      >
        {actionLabel}
      </span>
      <span
        className={`px-1.5 py-0.5 font-medium ${
          resultTone === 'success'
            ? 'bg-emerald-50/70 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
            : resultTone === 'failed'
            ? 'bg-rose-50/70 dark:bg-rose-500/10 text-rose-700 dark:text-rose-300'
            : 'bg-slate-50/80 dark:bg-white/[0.04] text-slate-600 dark:text-slate-300'
        }`}
      >
        {resultLabel}
      </span>
    </span>
  );
}

export function ThreatRoleBadge({
  role,
  preset = 'split-dot',
}: {
  role: 'src' | 'dst';
  preset?: ThreatTagStylePreset;
}) {
  const label = role === 'src' ? '源' : '目的';

  if (preset === 'rail-minimal') {
    return (
      <span
        className={`pl-1.5 border-l-2 text-[10px] font-medium ${
          role === 'src'
            ? 'border-rose-400/75 text-slate-500 dark:text-slate-400'
            : 'border-sky-400/75 text-slate-500 dark:text-slate-400'
        }`}
      >
        {label}
      </span>
    );
  }

  if (preset === 'contrast-todo') {
    return (
      <span className="px-1 py-px rounded border border-slate-200 dark:border-white/[0.12] text-[10px] font-medium text-slate-500 dark:text-slate-400">
        {label}
      </span>
    );
  }

  if (preset === 'audit-stamp') {
    return (
      <span className="px-1 py-0.5 rounded border border-slate-200/90 dark:border-white/[0.12] bg-slate-50 dark:bg-white/[0.03] font-mono text-[10px] text-slate-600 dark:text-slate-300">
        {label}
      </span>
    );
  }

  if (preset === 'capsule-contrast') {
    return (
      <span
        className={`px-1.5 py-0.5 rounded-sm text-[10px] font-medium ${
          role === 'src'
            ? 'bg-rose-50 dark:bg-rose-500/15 text-rose-600 dark:text-rose-300'
            : 'bg-sky-50 dark:bg-sky-500/15 text-sky-600 dark:text-sky-300'
        }`}
      >
        {label}
      </span>
    );
  }

  return (
    <span className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-white/[0.06] text-[10px] font-medium text-slate-500 dark:text-slate-400">
      {label}
    </span>
  );
}
