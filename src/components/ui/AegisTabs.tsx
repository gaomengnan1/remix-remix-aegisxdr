import React, { useId, useRef } from 'react';
import { motion, useReducedMotion } from 'motion/react';

export interface AegisTabOption<T extends string = string> {
  id: T;
  label: string;
  count?: number;
  icon?: React.ComponentType<{ className?: string }>;
  disabled?: boolean;
}

export type AegisTabsVariant =
  | 'capsule'
  | 'segmented'
  | 'underline'
  | 'pill-outline';

interface AegisTabsProps<T extends string = string> {
  items: AegisTabOption<T>[];
  value: T;
  onChange: (id: T) => void;
  variant?: AegisTabsVariant;
  size?: 'default' | 'compact';
  className?: string;
  ariaLabel?: string;
}

export function AegisTabs<T extends string = string>({
  items,
  value,
  onChange,
  variant = 'segmented',
  size = 'default',
  className = '',
  ariaLabel = '选项卡切换',
}: AegisTabsProps<T>) {
  const prefersReducedMotion = useReducedMotion();
  const groupId = useId();
  const listRef = useRef<HTMLDivElement>(null);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const enabledItems = items.filter((item) => !item.disabled);
    if (enabledItems.length === 0) return;

    const currentIdx = enabledItems.findIndex((item) => item.id === value);
    let nextIdx = -1;

    if (e.key === 'ArrowRight') {
      nextIdx = currentIdx === -1 ? 0 : (currentIdx + 1) % enabledItems.length;
    } else if (e.key === 'ArrowLeft') {
      nextIdx =
        currentIdx === -1
          ? enabledItems.length - 1
          : (currentIdx - 1 + enabledItems.length) % enabledItems.length;
    } else if (e.key === 'Home') {
      nextIdx = 0;
    } else if (e.key === 'End') {
      nextIdx = enabledItems.length - 1;
    } else {
      return;
    }

    e.preventDefault();
    const targetItem = enabledItems[nextIdx];
    onChange(targetItem.id);
    const btn = listRef.current?.querySelector<HTMLButtonElement>(
      `[data-tab-id="${CSS.escape(targetItem.id)}"]`
    );
    btn?.focus();
  };

  if (variant === 'pill-outline') {
    return (
      <div
        ref={listRef}
        role="tablist"
        aria-label={ariaLabel}
        onKeyDown={handleKeyDown}
        className={`flex flex-wrap items-center gap-2 ${className}`}
      >
        {items.map((item) => {
          const isActive = item.id === value;
          const Icon = item.icon;
          return (
            <button
              key={item.id}
              type="button"
              role="tab"
              data-tab-id={item.id}
              aria-selected={isActive}
              tabIndex={isActive ? 0 : -1}
              disabled={item.disabled}
              onClick={() => onChange(item.id)}
              className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-sm border transition-all duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-400/60 disabled:opacity-40 disabled:pointer-events-none ${
                isActive
                  ? 'bg-violet-50/90 dark:bg-violet-500/20 border-violet-500/55 dark:border-violet-400/55 text-violet-800 dark:text-violet-100 font-semibold shadow-[inset_0_1px_0_rgba(255,255,255,0.85),0_4px_12px_-4px_rgba(124,58,237,0.28)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_4px_14px_-4px_rgba(124,58,237,0.45)]'
                  : 'bg-white/75 dark:bg-slate-900/65 border-slate-200/90 dark:border-white/10 text-slate-600 dark:text-slate-300 font-medium hover:border-violet-300 dark:hover:border-violet-500/40 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              {Icon && (
                <Icon
                  className={`w-3.5 h-3.5 shrink-0 ${
                    isActive
                      ? 'text-violet-600 dark:text-violet-300'
                      : 'text-slate-400 dark:text-slate-500'
                  }`}
                />
              )}
              <span>{item.label}</span>
              {typeof item.count === 'number' && (
                <span
                  className={`font-mono text-xs tabular-nums ${
                    isActive
                      ? 'text-violet-600 dark:text-violet-300 font-medium'
                      : 'text-slate-400 dark:text-slate-500'
                  }`}
                >
                  {item.count}
                </span>
              )}
            </button>
          );
        })}
      </div>
    );
  }

  if (variant === 'capsule') {
    return (
      <div
        ref={listRef}
        role="tablist"
        aria-label={ariaLabel}
        onKeyDown={handleKeyDown}
        className={`inline-flex max-w-full overflow-x-auto overflow-y-hidden no-scrollbar items-center gap-1 p-1 rounded-full bg-white/85 dark:bg-slate-900/80 backdrop-blur-xl border border-slate-200/90 dark:border-white/10 shadow-[inset_0_1px_0_rgba(255,255,255,0.9),0_8px_20px_-8px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.08),0_10px_24px_-8px_rgba(2,6,23,0.65)] ${className}`}
      >
        {items.map((item) => {
          const isActive = item.id === value;
          const Icon = item.icon;
          return (
            <button
              key={item.id}
              type="button"
              role="tab"
              data-tab-id={item.id}
              aria-selected={isActive}
              tabIndex={isActive ? 0 : -1}
              disabled={item.disabled}
              onClick={() => onChange(item.id)}
              className={`group relative inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full text-sm transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-400/60 disabled:opacity-40 disabled:pointer-events-none ${
                isActive
                  ? 'text-violet-950 dark:text-white font-semibold'
                  : 'text-slate-600 dark:text-slate-300 font-medium hover:text-violet-800 dark:hover:text-white hover:bg-violet-500/[0.05] dark:hover:bg-white/[0.04]'
              }`}
            >
              {isActive && (
                <motion.span
                  layoutId={`aegis-tab-capsule-${groupId}`}
                  transition={
                    prefersReducedMotion
                      ? { duration: 0 }
                      : { type: 'spring', stiffness: 420, damping: 34 }
                  }
                  className="absolute inset-0 rounded-full bg-gradient-to-b from-white via-[#FAF7FF] to-[#EDE5FF] dark:from-violet-500/35 dark:via-violet-500/22 dark:to-purple-600/20 ring-1 ring-violet-300/75 dark:ring-violet-400/45 shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_4px_12px_-3px_rgba(139,92,246,0.28)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.18),0_4px_14px_-3px_rgba(124,58,237,0.45)]"
                />
              )}
              {Icon && (
                <Icon
                  className={`relative z-10 w-3.5 h-3.5 shrink-0 transition-colors ${
                    isActive
                      ? 'text-violet-700 dark:text-violet-200'
                      : 'text-slate-400 dark:text-slate-500 group-hover:text-violet-600 dark:group-hover:text-slate-200'
                  }`}
                />
              )}
              <span className="relative z-10">{item.label}</span>
              {typeof item.count === 'number' && (
                <span
                  className={`relative z-10 font-mono text-xs tabular-nums transition-colors ${
                    isActive
                      ? 'text-violet-700 dark:text-violet-200 font-medium'
                      : 'text-slate-400 dark:text-slate-500 group-hover:text-violet-600/80 dark:group-hover:text-slate-300'
                  }`}
                >
                  {item.count}
                </span>
              )}
            </button>
          );
        })}
      </div>
    );
  }

  if (variant === 'underline') {
    return (
      <div
        ref={listRef}
        role="tablist"
        aria-label={ariaLabel}
        onKeyDown={handleKeyDown}
        className={`flex items-center gap-6 border-b border-slate-200/80 dark:border-white/[0.08] overflow-x-auto overflow-y-hidden no-scrollbar ${className}`}
      >
        {items.map((item) => {
          const isActive = item.id === value;
          const Icon = item.icon;
          return (
            <button
              key={item.id}
              type="button"
              role="tab"
              data-tab-id={item.id}
              aria-selected={isActive}
              tabIndex={isActive ? 0 : -1}
              disabled={item.disabled}
              onClick={() => onChange(item.id)}
              className={`relative inline-flex items-center gap-1.5 py-2.5 text-sm transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-400/60 rounded-lg disabled:opacity-40 disabled:pointer-events-none ${
                isActive
                  ? 'text-violet-700 dark:text-violet-300 font-semibold'
                  : 'text-slate-500 dark:text-slate-400 font-medium hover:text-slate-900 dark:hover:text-slate-200'
              }`}
            >
              {Icon && <Icon className="w-3.5 h-3.5 shrink-0" />}
              <span>{item.label}</span>
              {typeof item.count === 'number' && (
                <span
                  className={`font-mono text-xs tabular-nums ${
                    isActive
                      ? 'text-violet-600/85 dark:text-violet-300/85 font-medium'
                      : 'text-slate-400 dark:text-slate-500'
                  }`}
                >
                  {item.count}
                </span>
              )}
              {isActive && (
                <motion.span
                  layoutId={`aegis-tab-underline-${groupId}`}
                  transition={
                    prefersReducedMotion
                      ? { duration: 0 }
                      : { type: 'spring', stiffness: 440, damping: 35 }
                  }
                  className="absolute inset-x-0 bottom-0 h-0.5 rounded-full bg-gradient-to-r from-violet-600 to-purple-500 dark:from-violet-400 dark:to-purple-400 shadow-[0_1px_8px_rgba(124,58,237,0.45)]"
                />
              )}
            </button>
          );
        })}
      </div>
    );
  }

  // Default: segmented (12px outer track - 4px padding = 8px inner thumb)
  const isCompact = size === 'compact';
  return (
    <div
      ref={listRef}
      role="tablist"
      aria-label={ariaLabel}
      onKeyDown={handleKeyDown}
      className={`inline-flex max-w-full overflow-x-auto overflow-y-hidden no-scrollbar items-center rounded-xl bg-slate-100/90 dark:bg-slate-800/85 border border-slate-200/85 dark:border-white/[0.08] shadow-[inset_0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_2px_rgba(0,0,0,0.35)] ${
        isCompact ? 'h-8 gap-0.5 p-0.5' : 'gap-1 p-1'
      } ${className}`}
    >
      {items.map((item) => {
        const isActive = item.id === value;
        const Icon = item.icon;
        return (
          <button
            key={item.id}
            type="button"
            role="tab"
            data-tab-id={item.id}
            aria-selected={isActive}
            tabIndex={isActive ? 0 : -1}
            disabled={item.disabled}
            onClick={() => onChange(item.id)}
            className={`relative inline-flex items-center gap-1.5 transition-colors duration-150 whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-400/60 disabled:opacity-40 disabled:pointer-events-none ${
              isCompact
                ? 'h-full px-2.5 py-0 rounded-[9px] text-xs'
                : 'px-3.5 py-1.5 rounded-lg text-sm'
            } ${
              isActive
                ? 'text-slate-900 dark:text-white font-semibold'
                : 'text-slate-600 dark:text-slate-400 font-medium hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            {isActive && (
              <motion.span
                layoutId={`aegis-tab-segmented-${groupId}`}
                transition={
                  prefersReducedMotion
                    ? { duration: 0 }
                    : { type: 'spring', stiffness: 420, damping: 34 }
                }
                className={`absolute inset-0 bg-white dark:bg-slate-700/95 shadow-[0_1px_3px_rgba(15,23,42,0.08),0_1px_1px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_2px_6px_rgba(0,0,0,0.35)] ring-1 ring-slate-900/[0.05] dark:ring-white/10 ${
                  isCompact ? 'rounded-[9px]' : 'rounded-lg'
                }`}
              />
            )}
            {Icon && (
              <Icon
                className={`relative z-10 w-3.5 h-3.5 shrink-0 ${
                  isActive
                    ? 'text-violet-600 dark:text-violet-300'
                    : 'text-slate-400 dark:text-slate-500'
                }`}
              />
            )}
            <span className="relative z-10">{item.label}</span>
            {typeof item.count === 'number' && (
              <span
                className={`relative z-10 font-mono text-xs tabular-nums ${
                  isActive
                    ? 'text-violet-600 dark:text-violet-300 font-medium'
                    : 'text-slate-400 dark:text-slate-500'
                }`}
              >
                {item.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}
