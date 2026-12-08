import React from 'react';

export interface AegisTabItem {
  id: string;
  label: string;
  count?: number;
}

export type AegisTabsVariant = 'underline' | 'segmented';

export interface AegisTabsProps {
  tabs: AegisTabItem[];
  activeTab: string;
  onChange: (id: string) => void;
  variant?: AegisTabsVariant;
  rightSlot?: React.ReactNode;
  className?: string;
}

export function AegisTabs({
  tabs,
  activeTab,
  onChange,
  variant = 'underline',
  rightSlot,
  className = '',
}: AegisTabsProps) {
  if (variant === 'segmented') {
    return (
      <div className={`flex flex-wrap items-center justify-between gap-3 ${className}`}>
        <div
          role="tablist"
          className="inline-flex items-center p-1 rounded-[var(--r-lg)] bg-[var(--surface)] border border-[var(--c-border)] gap-0.5"
        >
          {tabs.map((tab) => {
            const isActive = tab.id === activeTab;
            return (
              <button
                key={tab.id}
                role="tab"
                type="button"
                aria-selected={isActive}
                onClick={() => onChange(tab.id)}
                className={[
                  'inline-flex items-center gap-1.5 h-7 px-3 rounded-[var(--r-md)] text-[12px] transition-all duration-150 cursor-pointer whitespace-nowrap shrink-0',
                  isActive
                    ? 'bg-[var(--c-bg-card)] text-[var(--c-text)] font-semibold border border-[var(--c-border-strong)] shadow-[var(--shadow-sm)]'
                    : 'text-[var(--c-text-muted)] font-medium border border-transparent hover:text-[var(--c-text)]',
                ].join(' ')}
              >
                <span>{tab.label}</span>
                {typeof tab.count === 'number' && (
                  <span
                    className={[
                      'font-mono text-[11px] tabular-nums px-1.5 py-0.5 rounded-[var(--r-sm)] leading-none',
                      isActive
                        ? 'bg-[var(--c-primary-bg)] text-[var(--c-primary-light)] font-semibold'
                        : 'text-[var(--c-text-muted)]',
                    ].join(' ')}
                  >
                    {tab.count}
                  </span>
                )}
              </button>
            );
          })}
        </div>
        {rightSlot && <div className="shrink-0">{rightSlot}</div>}
      </div>
    );
  }

  return (
    <div
      className={`flex flex-wrap items-center justify-between gap-3 border-b border-[var(--c-border)] ${className}`}
    >
      <div
        role="tablist"
        className="flex items-center gap-1 overflow-x-auto overflow-y-hidden"
      >
        {tabs.map((tab) => {
          const isActive = tab.id === activeTab;
          return (
            <button
              key={tab.id}
              role="tab"
              type="button"
              aria-selected={isActive}
              onClick={() => onChange(tab.id)}
              className={[
                'relative inline-flex items-center gap-2 px-3.5 py-2.5 text-[13px] transition-colors duration-150 cursor-pointer whitespace-nowrap shrink-0',
                isActive
                  ? 'font-semibold text-[var(--c-primary-light)]'
                  : 'font-medium text-[var(--c-text-muted)] hover:text-[var(--c-text)]',
              ].join(' ')}
            >
              <span>{tab.label}</span>
              {typeof tab.count === 'number' && (
                <span
                  className={[
                    'inline-flex items-center justify-center min-w-[18px] h-[18px] px-1.5 rounded-full font-mono text-[11px] font-medium tabular-nums leading-none',
                    isActive
                      ? 'bg-[var(--c-primary-bg)] text-[var(--c-primary-light)]'
                      : 'bg-[var(--c-bg-hover)] text-[var(--c-text-muted)]',
                  ].join(' ')}
                >
                  {tab.count}
                </span>
              )}
              {isActive && (
                <span
                  aria-hidden="true"
                  className="absolute inset-x-2 bottom-0 h-[2px] rounded-full bg-[var(--c-primary)]"
                />
              )}
            </button>
          );
        })}
      </div>
      {rightSlot && <div className="flex flex-wrap items-center gap-2 shrink-0 pb-1.5">{rightSlot}</div>}
    </div>
  );
}
