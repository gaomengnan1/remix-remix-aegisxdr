import React, { useEffect } from 'react';
import { createPortal } from 'react-dom';
import { X } from 'lucide-react';

export type AegisDialogWidth = 'default' | 'wide' | 'xwide';

export interface AegisDialogProps {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  headerIcon?: React.ReactNode;
  headerBadge?: React.ReactNode;
  width?: AegisDialogWidth;
  bodyClassName?: string;
  children: React.ReactNode;
  footer?: React.ReactNode;
  footerLeft?: React.ReactNode;
}

const WIDTH_MAP: Record<AegisDialogWidth, string> = {
  default: 'max-w-[560px]',
  wide: 'max-w-[760px]',
  xwide: 'max-w-[960px]',
};

export function AegisDialog({
  open,
  onClose,
  title,
  description,
  headerIcon,
  headerBadge,
  width = 'default',
  bodyClassName,
  children,
  footer,
  footerLeft,
}: AegisDialogProps) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const dialogNode = (
    <div
      className="fixed inset-0 z-[1000] flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="aegis-dialog-title"
    >
      <div
        className="fixed inset-0 bg-black/55 backdrop-blur-[3px] transition-opacity duration-150"
        onClick={onClose}
        aria-hidden="true"
      />

      <div
        className={[
          'relative z-10 w-full rounded-[var(--r-xl)] border border-[var(--c-border-strong)] bg-[var(--c-bg-card)] text-[var(--c-text)] shadow-[var(--shadow-xl)] overflow-hidden flex flex-col max-h-[88vh]',
          WIDTH_MAP[width],
        ].join(' ')}
      >
        <div className="flex items-start justify-between gap-4 px-6 py-4 border-b border-[var(--c-border)] shrink-0">
          <div className="flex items-start gap-3 min-w-0">
            {headerIcon && <div className="shrink-0 mt-0.5">{headerIcon}</div>}
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2.5">
                <h3
                  id="aegis-dialog-title"
                  className="text-[15.5px] font-bold tracking-tight text-[var(--c-text)] truncate"
                >
                  {title}
                </h3>
                {headerBadge}
              </div>
              {description && (
                <p className="mt-1 text-[12px] text-[var(--c-text-muted)] leading-relaxed">
                  {description}
                </p>
              )}
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="关闭弹窗"
            className="p-1.5 -mr-1 rounded-[var(--r-md)] text-[var(--c-text-muted)] hover:text-[var(--c-text)] hover:bg-[var(--c-bg-hover)] transition-colors cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div
          className={
            bodyClassName ?? 'flex-1 min-h-0 p-5 overflow-y-auto workspace-scroll overscroll-contain'
          }
        >
          {children}
        </div>

        {(footer || footerLeft) && (
          <div className="flex items-center justify-between gap-3 px-6 py-3.5 bg-[var(--c-bg-card)] border-t border-[var(--c-border)] shrink-0">
            <div className="min-w-0 text-[12px] text-[var(--c-text-muted)]">{footerLeft}</div>
            <div className="flex items-center justify-end gap-2.5 shrink-0">{footer}</div>
          </div>
        )}
      </div>
    </div>
  );

  return typeof document !== 'undefined' ? createPortal(dialogNode, document.body) : dialogNode;
}
