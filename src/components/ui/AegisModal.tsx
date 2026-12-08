import React, { useEffect } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import { AlertTriangle, X } from 'lucide-react';

export type AegisModalVariant = 'glass' | 'danger';

export const AEGIS_MODAL_SPEC = {
  widths: {
    standard: 560,
    wide: 760,
    ultra: 960,
  },
  heights: {
    minPx: 220,
    maxViewport: '85vh',
  },
  zIndex: 1000,
  mutuallyExclusiveWithDrawer: true,
} as const;

export type AegisModalSize = keyof typeof AEGIS_MODAL_SPEC.widths;

interface AegisModalProps {
  open: boolean;
  onClose: () => void;
  variant?: AegisModalVariant;
  size?: AegisModalSize;
  title: string;
  subtitle?: string;
  icon?: React.ReactNode;
  footerLeft?: React.ReactNode;
  footer?: React.ReactNode;
  children: React.ReactNode;
}

const WIDTH_CLASS_BY_SIZE: Record<AegisModalSize, string> = {
  standard: 'max-w-[560px]',
  wide: 'max-w-[760px]',
  ultra: 'max-w-[960px]',
};

export function AegisModal({
  open,
  onClose,
  variant = 'glass',
  size,
  title,
  subtitle,
  icon,
  footerLeft,
  footer,
  children,
}: AegisModalProps) {
  const prefersReducedMotion = useReducedMotion();

  useEffect(() => {
    if (!open) return;
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('aegis:modal-opening'));
    }
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    const handleDrawerOpening = () => {
      onClose();
    };
    document.addEventListener('keydown', handleEsc);
    window.addEventListener('aegis:drawer-opening', handleDrawerOpening);
    return () => {
      document.removeEventListener('keydown', handleEsc);
      window.removeEventListener('aegis:drawer-opening', handleDrawerOpening);
    };
  }, [open, onClose]);

  const isDanger = variant === 'danger';
  const resolvedSize: AegisModalSize = size ?? 'standard';
  const widthClass = WIDTH_CLASS_BY_SIZE[resolvedSize];

  const panelSurface =
    variant === 'glass'
      ? 'bg-white/90 dark:bg-[#111827]/94 backdrop-blur-2xl border border-white/85 dark:border-white/12 shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_28px_64px_-16px_rgba(15,23,42,0.28)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_32px_72px_-12px_rgba(0,0,0,0.88)]'
      : 'bg-white/94 dark:bg-[#111827]/95 backdrop-blur-2xl border border-rose-200/90 dark:border-rose-500/30 shadow-[inset_0_1px_0_rgba(255,255,255,0.92),0_24px_56px_-14px_rgba(225,29,72,0.22)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.08),0_28px_64px_-12px_rgba(0,0,0,0.88)]';

  const modalNode = (
    <AnimatePresence>
      {open && (
        <div
          className="fixed inset-0 z-[1000] flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-label={title}
        >
          <motion.div
            initial={prefersReducedMotion ? false : { opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={prefersReducedMotion ? undefined : { opacity: 0 }}
            transition={{ duration: 0.18 }}
            onClick={onClose}
            aria-hidden="true"
            className="fixed inset-0 bg-slate-950/45 dark:bg-[#060911]/75 backdrop-blur-[3px]"
          />

          <motion.div
            initial={prefersReducedMotion ? false : { opacity: 0, scale: 0.96, y: 8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={prefersReducedMotion ? undefined : { opacity: 0, scale: 0.97, y: 6 }}
            transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
            className={`relative z-10 w-full min-h-[220px] max-h-[85vh] flex flex-col rounded-2xl overflow-hidden ${widthClass} ${panelSurface}`}
          >
            <div
              className={`shrink-0 px-6 py-4 border-b flex items-start justify-between gap-4 ${
                isDanger
                  ? 'bg-gradient-to-r from-rose-500/[0.08] via-rose-500/[0.025] to-transparent dark:from-rose-500/[0.14] border-rose-200/75 dark:border-rose-500/20'
                  : 'bg-gradient-to-b from-violet-500/[0.05] to-transparent dark:from-violet-500/[0.08] border-slate-200/75 dark:border-white/[0.08]'
              }`}
            >
              <div className="flex items-start gap-3 min-w-0">
                {isDanger && (
                  <div className="w-9 h-9 rounded-xl bg-rose-500/12 dark:bg-rose-500/20 border border-rose-500/25 flex items-center justify-center text-rose-600 dark:text-rose-400 shrink-0 mt-0.5">
                    {icon || <AlertTriangle className="w-4 h-4" />}
                  </div>
                )}
                <div className="min-w-0">
                  <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display leading-snug">
                    {title}
                  </h2>
                  {subtitle && (
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 leading-relaxed">
                      {subtitle}
                    </p>
                  )}
                </div>
              </div>
              <button
                type="button"
                onClick={onClose}
                aria-label="关闭弹框"
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100/80 dark:hover:bg-white/10 transition-colors shrink-0"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll p-6 text-[13px]">
              {children}
            </div>

            {(footer || footerLeft) && (
              <div className="shrink-0 px-6 py-3.5 bg-slate-50/75 dark:bg-white/[0.025] border-t border-slate-200/75 dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0">{footerLeft}</div>
                <div className="flex items-center justify-end gap-2.5 ml-auto shrink-0">
                  {footer}
                </div>
              </div>
            )}
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );

  if (typeof document !== 'undefined') {
    return createPortal(modalNode, document.body);
  }
  return modalNode;
}


