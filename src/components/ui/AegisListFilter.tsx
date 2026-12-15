import React from 'react';
import { Check, RotateCcw } from 'lucide-react';

export const AEGIS_FILTER_SURFACE =
  'shrink-0 rounded-2xl bg-white/95 dark:bg-[#161F33]/92 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] shadow-[0_1px_2px_rgba(15,23,42,0.03)]';

export const AEGIS_FILTER_RESET_BUTTON =
  'inline-flex items-center gap-1 h-[31px] px-2.5 rounded-xl text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-violet-700 dark:hover:text-violet-300 hover:bg-violet-500/[0.07] disabled:opacity-35 disabled:pointer-events-none transition-colors cursor-pointer whitespace-nowrap shrink-0';

export function AegisFilterCount({
  children,
  className = '',
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <span
      className={`font-mono text-xs tabular-nums text-slate-400 dark:text-slate-500 whitespace-nowrap ${className}`}
    >
      {children}
    </span>
  );
}

export function AegisFilterResetButton({
  disabled = false,
  onClick,
  activeCount,
  label = '重置',
  className = '',
}: {
  disabled?: boolean;
  onClick: () => void;
  activeCount?: number;
  label?: string;
  className?: string;
}) {
  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onClick}
      className={`${AEGIS_FILTER_RESET_BUTTON} ${className}`}
    >
      <RotateCcw className="w-3 h-3 shrink-0" />
      <span>{activeCount && activeCount > 0 ? `${label} (${activeCount})` : label}</span>
    </button>
  );
}

export function AegisSimpleFilterBar({
  children,
  countText,
  hasActiveFilters = false,
  onReset,
  activeCount,
  rightExtra,
  className = '',
}: {
  children: React.ReactNode;
  countText?: React.ReactNode;
  hasActiveFilters?: boolean;
  onReset?: () => void;
  activeCount?: number;
  rightExtra?: React.ReactNode;
  className?: string;
}) {
  return (
    <div
      className={`${AEGIS_FILTER_SURFACE} px-4 py-3 flex flex-wrap items-center justify-between gap-2.5 ${className}`}
    >
      <div className="flex flex-wrap items-center gap-2.5 flex-1 min-w-0">{children}</div>
      {(rightExtra || countText !== undefined || onReset) && (
        <div className="flex items-center gap-3 shrink-0 ml-auto">
          {rightExtra}
          {countText !== undefined && <AegisFilterCount>{countText}</AegisFilterCount>}
          {onReset && (
            <AegisFilterResetButton
              disabled={!hasActiveFilters}
              onClick={onReset}
              activeCount={activeCount}
            />
          )}
        </div>
      )}
    </div>
  );
}

export function AegisComplexFilterContainer({
  children,
  className = '',
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={`${AEGIS_FILTER_SURFACE} overflow-hidden ${className}`}>{children}</div>
  );
}

export function AegisFilterTopRow({
  left,
  right,
  className = '',
  pinBaseline = false,
}: {
  left: React.ReactNode;
  right?: React.ReactNode;
  className?: string;
  /** 左侧是底部指示线页签时，把指示线贴在这一行的底边上。 */
  pinBaseline?: boolean;
}) {
  return (
    <div
      className={`px-4 border-b border-slate-200/70 dark:border-white/[0.06] flex flex-wrap justify-between gap-3 ${
        pinBaseline ? 'min-h-[52px] items-stretch' : 'items-center py-2.5'
      } ${className}`}
    >
      <div
        className={`flex flex-wrap min-w-0 ${
          pinBaseline ? 'items-stretch self-stretch' : 'items-center gap-2.5'
        }`}
      >
        {left}
      </div>
      {right && (
        <div className="flex flex-wrap items-center gap-2.5 ml-auto shrink-0 self-center">
          {right}
        </div>
      )}
    </div>
  );
}

export function AegisFilterBottomRow({
  children,
  countText,
  hasActiveFilters = false,
  onReset,
  activeCount,
  rightExtra,
  className = '',
}: {
  children: React.ReactNode;
  countText?: React.ReactNode;
  hasActiveFilters?: boolean;
  onReset?: () => void;
  activeCount?: number;
  rightExtra?: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={`px-4 py-2.5 flex flex-wrap items-center justify-between gap-2.5 ${className}`}>
      <div className="flex flex-wrap items-center gap-2 min-w-0">{children}</div>
      {(rightExtra || countText !== undefined || onReset) && (
        <div className="flex items-center gap-2.5 ml-auto shrink-0">
          {rightExtra}
          {countText !== undefined && <AegisFilterCount>{countText}</AegisFilterCount>}
          {onReset && (
            <AegisFilterResetButton
              disabled={!hasActiveFilters}
              onClick={onReset}
              activeCount={activeCount}
            />
          )}
        </div>
      )}
    </div>
  );
}

export interface AegisFilterTabOption<T extends string = string> {
  id: T;
  label: string;
  count?: number;
  icon?: React.ReactNode;
}

export function AegisFilterTabs<T extends string>({
  items,
  value,
  onChange,
  prefixLabel,
  ariaLabel,
  className = '',
}: {
  items: readonly AegisFilterTabOption<T>[];
  value: T;
  onChange: (id: T) => void;
  prefixLabel?: string;
  ariaLabel?: string;
  className?: string;
}) {
  return (
    <div
      role="group"
      aria-label={ariaLabel}
      className={`flex flex-wrap items-center gap-1.5 ${className}`}
    >
      {prefixLabel && (
        <span className="text-xs text-slate-400 dark:text-slate-500 whitespace-nowrap mr-0.5">
          {prefixLabel}
        </span>
      )}
      {items.map((tab) => {
        const active = value === tab.id;
        return (
          <button
            key={tab.id}
            type="button"
            aria-pressed={active}
            onClick={() => onChange(tab.id)}
            className={`h-[27px] px-2.5 rounded-lg text-xs inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer ${
              active
                ? 'bg-violet-500/12 dark:bg-violet-500/20 text-violet-700 dark:text-violet-300 font-semibold'
                : 'font-medium text-slate-600 dark:text-slate-400 hover:bg-slate-100/80 dark:hover:bg-white/[0.06]'
            }`}
          >
            {tab.icon}
            <span>{tab.label}</span>
            {tab.count !== undefined && (
              <span className="font-mono text-[11px] tabular-nums opacity-75">{tab.count}</span>
            )}
          </button>
        );
      })}
    </div>
  );
}

export function AegisFilterFacetToggle({
  label,
  count,
  active,
  onToggle,
  tone = 'violet',
}: {
  label: string;
  count?: number;
  active: boolean;
  onToggle: () => void;
  tone?: 'violet' | 'amber';
}) {
  const activeStyle =
    tone === 'amber'
      ? 'bg-amber-50/90 dark:bg-amber-500/15 border-amber-300 dark:border-amber-500/40 text-amber-800 dark:text-amber-200 font-medium'
      : 'bg-violet-500/[0.09] dark:bg-violet-500/18 border-violet-400/70 dark:border-violet-400/45 text-violet-700 dark:text-violet-200 font-medium';
  const boxStyle =
    tone === 'amber'
      ? 'bg-amber-600 border-amber-600 text-white'
      : 'bg-violet-600 border-violet-600 text-white';
  const countStyle =
    tone === 'amber'
      ? 'text-amber-700 dark:text-amber-300'
      : 'text-violet-600 dark:text-violet-300';

  return (
    <button
      type="button"
      role="checkbox"
      aria-checked={active}
      onClick={onToggle}
      className={`inline-flex items-center gap-1.5 h-[31px] px-2.5 rounded-xl border text-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
        active
          ? activeStyle
          : 'bg-white dark:bg-slate-900/90 border-slate-200/90 dark:border-slate-700/80 text-slate-600 dark:text-slate-300 hover:border-slate-300 dark:hover:border-slate-600'
      }`}
    >
      <span
        className={`w-3.5 h-3.5 rounded-[4px] border flex items-center justify-center shrink-0 transition-colors ${
          active ? boxStyle : 'border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-800'
        }`}
      >
        {active && <Check className="w-2.5 h-2.5 stroke-[2.5]" />}
      </span>
      <span>{label}</span>
      {count !== undefined && (
        <span
          className={`font-mono text-[11px] tabular-nums ${
            active ? countStyle : 'text-slate-400 dark:text-slate-500'
          }`}
        >
          {count}
        </span>
      )}
    </button>
  );
}

export interface AegisFilterViewSwitchOption<T extends string = string> {
  id: T;
  label: string;
  icon: React.ReactNode;
  showLabel?: boolean;
}

export function AegisFilterViewSwitch<T extends string>({
  items,
  value,
  onChange,
  ariaLabel = '视图切换',
}: {
  items: readonly AegisFilterViewSwitchOption<T>[];
  value: T;
  onChange: (id: T) => void;
  ariaLabel?: string;
}) {
  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className="inline-flex items-center rounded-xl border border-slate-200/90 dark:border-white/[0.09] bg-white dark:bg-slate-900/70 p-0.5 h-[31px] shrink-0"
    >
      {items.map((item) => {
        const active = value === item.id;
        return (
          <button
            key={item.id}
            type="button"
            role="tab"
            aria-selected={active}
            aria-label={item.label}
            title={item.label}
            onClick={() => onChange(item.id)}
            className={`h-[25px] ${
              item.showLabel ? 'px-2 gap-1.5' : 'w-7'
            } rounded-lg inline-flex items-center justify-center text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
              active
                ? 'bg-violet-500/12 text-violet-700 dark:text-violet-300'
                : 'text-slate-400 hover:text-slate-700 dark:hover:text-slate-200'
            }`}
          >
            {item.icon}
            {item.showLabel && <span>{item.label}</span>}
          </button>
        );
      })}
    </div>
  );
}
