import React, { useState } from 'react';
import { Check, CheckCircle2, ChevronDown, Clock, ShieldAlert, Terminal } from 'lucide-react';

export interface AegisTimelineNode {
  id: string;
  time: string;
  title: string;
  actor?: string;
  detail?: string;
  command?: string;
  tone?: 'violet' | 'danger' | 'success' | 'neutral';
}

export type AegisTimelineVariant =
  | 'audit'
  | 'compact'
  | 'stepper'
  | 'alternating'
  | 'collapsible';

interface AegisTimelineProps {
  variant?: AegisTimelineVariant;
  items: AegisTimelineNode[];
  activeStepIndex?: number;
  onSelectStep?: (index: number) => void;
  className?: string;
}

export function AegisTimeline({
  variant = 'audit',
  items,
  activeStepIndex = 1,
  onSelectStep,
  className = '',
}: AegisTimelineProps) {
  const [collapsedGroup, setCollapsedGroup] = useState(false);

  if (variant === 'alternating') {
    return (
      <div className={`relative py-2 ${className}`}>
        <span
          aria-hidden="true"
          className="hidden md:block absolute left-1/2 top-0 bottom-0 w-px -translate-x-1/2 bg-slate-200 dark:bg-slate-800"
        />
        <div className="space-y-4">
          {items.map((item, idx) => {
            const isRight = idx % 2 === 1;
            return (
              <div key={item.id} className="relative grid grid-cols-1 md:grid-cols-2 gap-4 items-center">
                <span
                  aria-hidden="true"
                  className="hidden md:block absolute left-1/2 top-1/2 -translate-x-1/2 -translate-y-1/2 w-2.5 h-2.5 rounded-full bg-violet-600 ring-4 ring-[#F4F7FB] dark:ring-[#111827]"
                />
                <div className={isRight ? 'md:col-start-2 md:pl-6' : 'md:pr-6 md:text-right'}>
                  <div className="rounded-xl bg-white/85 dark:bg-slate-900/75 border border-slate-200/80 dark:border-white/[0.08] p-3.5">
                    <span className="font-mono text-[11px] text-violet-600 dark:text-violet-400 tabular-nums">
                      {item.time}
                    </span>
                    <p className="mt-0.5 text-[13px] font-semibold text-slate-900 dark:text-white">
                      {item.title}
                    </p>
                    {item.detail && (
                      <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                        {item.detail}
                      </p>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    );
  }

  if (variant === 'collapsible') {
    return (
      <div
        className={`rounded-2xl bg-white/80 dark:bg-slate-900/70 border border-slate-200/80 dark:border-white/10 overflow-hidden ${className}`}
      >
        <button
          type="button"
          onClick={() => setCollapsedGroup((v) => !v)}
          className="w-full flex items-center justify-between px-4 py-3 bg-slate-50/75 dark:bg-white/[0.03] border-b border-slate-200/70 dark:border-white/[0.07] text-[13px] font-semibold text-slate-800 dark:text-slate-100"
        >
          <span>2026-11-30 处置记录（{items.length} 条）</span>
          <ChevronDown
            className={`w-4 h-4 text-slate-400 transition-transform ${
              collapsedGroup ? '-rotate-90' : ''
            }`}
          />
        </button>
        {!collapsedGroup && (
          <div className="divide-y divide-slate-100 dark:divide-white/[0.05]">
            {items.map((item) => (
              <div key={item.id} className="px-4 py-3 flex items-start justify-between gap-3 text-[13px]">
                <div className="min-w-0">
                  <p className="font-medium text-slate-900 dark:text-white">{item.title}</p>
                  {item.detail && (
                    <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 truncate">
                      {item.detail}
                    </p>
                  )}
                </div>
                <span className="font-mono text-[11px] text-slate-400 tabular-nums shrink-0">
                  {item.time}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    );
  }

  if (variant === 'stepper') {
    return (
      <div
        className={`rounded-2xl bg-white/80 dark:bg-slate-900/70 backdrop-blur-xl border border-slate-200/80 dark:border-white/10 p-5 ${className}`}
      >
        <div className="grid grid-cols-1 sm:grid-cols-4 gap-4">
          {items.map((step, idx) => {
            const isCompleted = idx < activeStepIndex;
            const isCurrent = idx === activeStepIndex;
            return (
              <button
                key={step.id}
                type="button"
                onClick={() => onSelectStep?.(idx)}
                className="group relative text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/45 rounded-xl p-2 -m-2 transition-colors hover:bg-slate-50/80 dark:hover:bg-white/[0.03]"
              >
                <div className="flex items-center gap-2.5">
                  <span
                    className={`w-6 h-6 rounded-full flex items-center justify-center text-[11px] font-mono tabular-nums transition-all shrink-0 ${
                      isCompleted
                        ? 'bg-emerald-600 text-white'
                        : isCurrent
                        ? 'bg-violet-600 text-white ring-4 ring-violet-500/20 shadow-[0_0_14px_rgba(124,58,237,0.45)]'
                        : 'bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-400 border border-slate-200 dark:border-slate-700'
                    }`}
                  >
                    {isCompleted ? <Check className="w-3.5 h-3.5" /> : idx + 1}
                  </span>
                  {idx < items.length - 1 && (
                    <span
                      aria-hidden="true"
                      className={`hidden sm:block h-px flex-1 ${
                        isCompleted
                          ? 'bg-emerald-500/60'
                          : 'bg-slate-200 dark:bg-slate-800'
                      }`}
                    />
                  )}
                </div>
                <p
                  className={`mt-2.5 text-[13px] font-semibold ${
                    isCurrent
                      ? 'text-violet-700 dark:text-violet-300'
                      : 'text-slate-900 dark:text-slate-100'
                  }`}
                >
                  {step.title}
                </p>
                <p className="mt-0.5 text-[11px] font-mono text-slate-400 dark:text-slate-500 tabular-nums">
                  {step.time}
                </p>
                {step.detail && (
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                    {step.detail}
                  </p>
                )}
              </button>
            );
          })}
        </div>
      </div>
    );
  }

  if (variant === 'compact') {
    return (
      <div
        className={`rounded-2xl bg-white/80 dark:bg-slate-900/70 border border-slate-200/80 dark:border-white/10 divide-y divide-slate-100 dark:divide-white/[0.06] overflow-hidden ${className}`}
      >
        {items.map((item) => (
          <div
            key={item.id}
            className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-[13px] hover:bg-slate-50/80 dark:hover:bg-white/[0.02] transition-colors"
          >
            <div className="flex items-center gap-3 min-w-0">
              <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums shrink-0">
                {item.time}
              </span>
              <span className="font-medium text-slate-900 dark:text-slate-100 truncate">
                {item.title}
              </span>
            </div>
            {item.actor && (
              <span className="text-[11px] font-mono text-violet-600 dark:text-violet-400 shrink-0">
                {item.actor}
              </span>
            )}
          </div>
        ))}
      </div>
    );
  }

  return (
    <div className={`relative pl-6 space-y-5 ${className}`}>
      <span
        aria-hidden="true"
        className="absolute left-[11px] top-2 bottom-2 w-px bg-slate-200 dark:bg-slate-800"
      />
      {items.map((item) => {
        const iconStyle =
          item.tone === 'danger'
            ? 'bg-rose-50 dark:bg-rose-950/70 border-rose-300 dark:border-rose-500/50 text-rose-600 dark:text-rose-400'
            : item.tone === 'success'
            ? 'bg-emerald-50 dark:bg-emerald-950/70 border-emerald-300 dark:border-emerald-500/50 text-emerald-600 dark:text-emerald-400'
            : item.tone === 'violet'
            ? 'bg-violet-50 dark:bg-violet-950/70 border-violet-300 dark:border-violet-500/50 text-violet-600 dark:text-violet-300'
            : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-700 text-slate-500 dark:text-slate-400';

        const NodeIcon =
          item.tone === 'danger'
            ? ShieldAlert
            : item.tone === 'success'
            ? CheckCircle2
            : item.command
            ? Terminal
            : Clock;

        return (
          <div key={item.id} className="relative">
            <span
              className={`absolute -left-6 top-0.5 w-6 h-6 rounded-full border flex items-center justify-center ${iconStyle}`}
            >
              <NodeIcon className="w-3 h-3" />
            </span>

            <div className="rounded-xl bg-white/80 dark:bg-slate-900/70 border border-slate-200/80 dark:border-white/[0.08] p-3.5 space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-[13px] font-semibold text-slate-900 dark:text-white">{item.title}</p>
                <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 tabular-nums">
                  {item.time}
                  {item.actor ? ` · ${item.actor}` : ''}
                </span>
              </div>
              {item.detail && (
                <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                  {item.detail}
                </p>
              )}
              {item.command && (
                <pre className="mt-1.5 px-3 py-2 rounded-xl bg-[#060911] border border-slate-800 font-mono text-[11px] text-violet-300 overflow-x-auto">
                  {item.command}
                </pre>
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}
