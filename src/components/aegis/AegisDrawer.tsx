import React, { useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import { X } from 'lucide-react';

export type AegisDrawerSize = 'sm' | 'md' | 'lg' | 'xl';
export type AegisDrawerVariant = 'floating' | 'docked';

export interface AegisDrawerProps {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: React.ReactNode;
  headerExtra?: React.ReactNode;
  size?: AegisDrawerSize;
  widthClassName?: string;
  variant?: AegisDrawerVariant;
  children: React.ReactNode;
  footer?: React.ReactNode;
  footerLeft?: React.ReactNode;
}

const SIZE_MAP: Record<AegisDrawerSize, string> = {
  sm: 'max-w-[460px]',
  md: 'max-w-[540px]',
  lg: 'max-w-[680px]',
  xl: 'max-w-[820px]',
};

export function AegisDrawer({
  open,
  onClose,
  title,
  subtitle,
  headerExtra,
  size = 'md',
  widthClassName,
  variant = 'floating',
  children,
  footer,
  footerLeft,
}: AegisDrawerProps) {
  const [rendered, setRendered] = useState(open);
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    if (open) {
      setRendered(true);
      let raf2 = 0;
      const raf1 = requestAnimationFrame(() => {
        raf2 = requestAnimationFrame(() => setVisible(true));
      });
      return () => {
        cancelAnimationFrame(raf1);
        cancelAnimationFrame(raf2);
      };
    }

    setVisible(false);
    const timer = window.setTimeout(() => setRendered(false), 240);
    return () => window.clearTimeout(timer);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!rendered) return null;

  const isFloating = variant === 'floating';

  const drawerNode = (
    <div
      className={`fixed inset-0 z-[800] flex justify-end overflow-hidden ${
        isFloating ? 'p-3 sm:p-4' : 'p-0'
      }`}
      role="dialog"
      aria-modal="true"
      aria-labelledby="aegis-drawer-title"
    >
      <div
        className={`fixed inset-0 bg-black/40 backdrop-blur-[2px] transition-opacity duration-220 ease-out ${
          visible ? 'opacity-100' : 'opacity-0'
        }`}
        onClick={onClose}
        aria-hidden="true"
      />

      <aside
        style={{
          transition:
            'transform 260ms cubic-bezier(0.22, 1, 0.36, 1), opacity 200ms ease',
          transform: visible
            ? 'translate3d(0, 0, 0) scale(1)'
            : isFloating
              ? 'translate3d(28px, 0, 0) scale(0.985)'
              : 'translate3d(100%, 0, 0)',
          opacity: visible ? 1 : 0,
          boxShadow: isFloating
            ? '0 24px 64px -12px rgba(0, 0, 0, 0.28), 0 4px 18px -4px rgba(0, 0, 0, 0.12)'
            : 'var(--shadow-xl)',
        }}
        className={[
          'relative z-10 w-full h-full max-h-full flex flex-col text-[var(--c-text)] overflow-hidden',
          isFloating
            ? 'rounded-[18px] border border-[var(--c-border)] bg-[var(--c-bg-card)]'
            : 'rounded-l-[22px] border-l border-slate-200/85 dark:border-white/12 bg-white/95 dark:bg-[#111827]/96 backdrop-blur-2xl',
          widthClassName ?? SIZE_MAP[size],
        ].join(' ')}
      >
        <header className="flex items-start justify-between gap-4 px-6 pt-5 pb-4 border-b border-[var(--c-border-light)] shrink-0">
          <div className="min-w-0 flex-1">
            {headerExtra && (
              <div className="mb-2 flex items-center gap-2 flex-wrap">{headerExtra}</div>
            )}
            <h2
              id="aegis-drawer-title"
              className="text-[16px] font-bold tracking-tight text-[var(--c-text)] leading-snug"
            >
              {title}
            </h2>
            {subtitle && (
              <div className="mt-1 text-[12px] text-[var(--c-text-muted)] leading-relaxed">
                {subtitle}
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="关闭抽屉"
            className="w-8 h-8 -mr-1 -mt-0.5 rounded-full inline-flex items-center justify-center text-[var(--c-text-muted)] hover:text-[var(--c-text)] hover:bg-[var(--c-bg-hover)] active:scale-[0.94] transition-all cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </header>

        <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll overscroll-contain px-6 py-5">
          {children}
        </div>

        {(footer || footerLeft) && (
          <footer className="flex flex-wrap items-center justify-between gap-3 px-6 py-4 bg-[var(--c-bg-card)]/90 border-t border-[var(--c-border-light)] shrink-0">
            <div className="min-w-0 text-[12px] text-[var(--c-text-muted)]">{footerLeft}</div>
            <div className="flex items-center justify-end gap-2.5 ml-auto shrink-0">{footer}</div>
          </footer>
        )}
      </aside>
    </div>
  );

  return typeof document !== 'undefined' ? createPortal(drawerNode, document.body) : drawerNode;
}
