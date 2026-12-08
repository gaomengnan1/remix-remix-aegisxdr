import React, { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { MoreHorizontal } from 'lucide-react';

export type RowActionDisplayMode = 'two-plus-more' | 'three-plus-more' | 'menu-only';

export interface AegisRowActionItem {
  id: string;
  label: string;
  icon?: React.ReactNode;
  onClick: () => void;
  disabled?: boolean;
  disabledHint?: string;
  primary?: boolean;
  danger?: boolean;
  dividerBefore?: boolean;
}

interface AegisRowActionsProps {
  actions: AegisRowActionItem[];
  mode?: RowActionDisplayMode;
  menuTitle?: string;
}

export function AegisRowActions({
  actions,
  mode = 'two-plus-more',
  menuTitle = '更多操作',
}: AegisRowActionsProps) {
  const [open, setOpen] = useState(false);
  const [menuPos, setMenuPos] = useState<{ top: number; left: number; openUp: boolean } | null>(
    null
  );
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);

  const { visibleActions, foldedActions } = React.useMemo(() => {
    if (mode === 'menu-only') {
      return { visibleActions: [] as AegisRowActionItem[], foldedActions: actions };
    }

    const maxInline = mode === 'three-plus-more' ? 3 : 2;
    if (actions.length <= maxInline + 1 && mode === 'two-plus-more' && actions.length <= 3) {
      return { visibleActions: actions, foldedActions: [] as AegisRowActionItem[] };
    }
    if (actions.length <= maxInline) {
      return { visibleActions: actions, foldedActions: [] as AegisRowActionItem[] };
    }

    const nonDanger = actions.filter((a) => !a.danger);
    const exposedIds = new Set(nonDanger.slice(0, maxInline).map((a) => a.id));
    return {
      visibleActions: actions.filter((a) => exposedIds.has(a.id)),
      foldedActions: actions.filter((a) => !exposedIds.has(a.id)),
    };
  }, [actions, mode]);

  const updatePosition = () => {
    const trigger = triggerRef.current;
    if (!trigger) return;
    const rect = trigger.getBoundingClientRect();
    const menuWidth = 184;
    const estimatedHeight = foldedActions.length * 34 + 42;
    const spaceBelow = window.innerHeight - rect.bottom;
    const openUp = spaceBelow < estimatedHeight && rect.top > estimatedHeight;
    const left = Math.max(8, Math.min(rect.right - menuWidth, window.innerWidth - menuWidth - 8));
    const top = openUp ? rect.top - 6 : rect.bottom + 6;
    setMenuPos({ top, left, openUp });
  };

  useLayoutEffect(() => {
    if (open) {
      updatePosition();
    }
  }, [open, foldedActions.length]);

  useEffect(() => {
    if (!open) return;

    const handleOutsideClick = (e: MouseEvent) => {
      const target = e.target as Node;
      if (
        triggerRef.current?.contains(target) ||
        menuRef.current?.contains(target)
      ) {
        return;
      }
      setOpen(false);
    };

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };

    const handleScrollOrResize = () => {
      setOpen(false);
    };

    document.addEventListener('mousedown', handleOutsideClick);
    document.addEventListener('keydown', handleKeyDown);
    window.addEventListener('scroll', handleScrollOrResize, true);
    window.addEventListener('resize', handleScrollOrResize);

    return () => {
      document.removeEventListener('mousedown', handleOutsideClick);
      document.removeEventListener('keydown', handleKeyDown);
      window.removeEventListener('scroll', handleScrollOrResize, true);
      window.removeEventListener('resize', handleScrollOrResize);
    };
  }, [open]);

  const inlineBtnBase =
    'px-2 py-1 rounded-[var(--r-sm)] text-[12px] font-medium whitespace-nowrap transition-colors duration-150 cursor-pointer disabled:opacity-35 disabled:pointer-events-none';

  return (
    <div
      className="inline-flex items-center justify-end flex-nowrap gap-1"
      onClick={(e) => e.stopPropagation()}
    >
      {visibleActions.map((item, idx) => (
        <React.Fragment key={item.id}>
          {item.dividerBefore && idx > 0 && (
            <span aria-hidden="true" className="mx-0.5 h-3 w-px bg-[var(--c-border)] shrink-0" />
          )}
          <button
            type="button"
            disabled={item.disabled}
            title={item.disabled && item.disabledHint ? item.disabledHint : undefined}
            onClick={item.onClick}
            className={`${inlineBtnBase} ${
              item.danger
                ? 'text-[var(--c-danger)] hover:bg-[var(--c-danger-bg)]'
                : item.primary
                  ? 'text-[var(--c-primary-light)] hover:bg-[var(--c-primary-bg)]'
                  : 'text-[var(--c-text-secondary)] hover:text-[var(--c-text)] hover:bg-[var(--c-bg-hover)]'
            }`}
          >
            {item.label}
          </button>
        </React.Fragment>
      ))}

      {foldedActions.length > 0 && (
        <>
          {visibleActions.length > 0 && (
            <span aria-hidden="true" className="h-3 w-px bg-[var(--c-border-light)] shrink-0" />
          )}
          <button
            ref={triggerRef}
            type="button"
            aria-haspopup="menu"
            aria-expanded={open}
            aria-label={menuTitle}
            title={menuTitle}
            onClick={() => setOpen((v) => !v)}
            className={`w-7 h-7 rounded-[var(--r-md)] inline-flex items-center justify-center border transition-colors duration-150 cursor-pointer ${
              open
                ? 'border-[var(--c-primary)] bg-[var(--c-bg-hover)] text-[var(--c-text)]'
                : 'border-transparent text-[var(--c-text-muted)] hover:text-[var(--c-text)] hover:bg-[var(--c-bg-hover)] hover:border-[var(--c-border)]'
            }`}
          >
            <MoreHorizontal className="w-4 h-4" />
          </button>
        </>
      )}

      {open &&
        menuPos &&
        createPortal(
          <div
            ref={menuRef}
            role="menu"
            style={{
              position: 'fixed',
              top: menuPos.top,
              left: menuPos.left,
              transform: menuPos.openUp ? 'translateY(-100%)' : undefined,
            }}
            className="z-[950] w-[184px] p-1 rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] shadow-[var(--shadow-lg)]"
          >
            <div className="px-2.5 py-1.5 text-[11px] font-medium text-[var(--c-text-muted)] select-none">
              {menuTitle}
            </div>
            {foldedActions.map((item, idx) => {
              const showDivider = item.dividerBefore && idx > 0;
              return (
                <React.Fragment key={item.id}>
                  {showDivider && <div className="my-1 h-px bg-[var(--c-border-light)]" />}
                  <button
                    type="button"
                    role="menuitem"
                    disabled={item.disabled}
                    onClick={() => {
                      if (item.disabled) return;
                      setOpen(false);
                      item.onClick();
                    }}
                    className={`w-full px-2.5 py-1.5 rounded-[var(--r-md)] text-[12px] flex items-center justify-between gap-2 text-left transition-colors duration-100 ${
                      item.disabled
                        ? 'opacity-40 cursor-not-allowed text-[var(--c-text-muted)]'
                        : item.danger
                          ? 'text-[var(--c-danger)] hover:bg-[var(--c-danger-bg)] cursor-pointer'
                          : item.primary
                            ? 'text-[var(--c-primary-light)] font-medium hover:bg-[var(--c-primary-bg)] cursor-pointer'
                            : 'text-[var(--c-text-secondary)] hover:bg-[var(--c-bg-hover)] hover:text-[var(--c-text)] cursor-pointer'
                    }`}
                  >
                    <span className="inline-flex items-center gap-2 min-w-0">
                      {item.icon && <span className="shrink-0 opacity-80">{item.icon}</span>}
                      <span className="truncate">{item.label}</span>
                    </span>
                    {item.disabled && item.disabledHint && (
                      <span className="text-[10px] text-[var(--c-text-muted)] shrink-0">
                        {item.disabledHint}
                      </span>
                    )}
                  </button>
                </React.Fragment>
              );
            })}
          </div>,
          document.body
        )}
    </div>
  );
}
