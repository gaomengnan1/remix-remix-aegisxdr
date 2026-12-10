import React, { useEffect } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import { X } from 'lucide-react';

export const AEGIS_DRAWER_SPEC = {
  variant: 'floating' as const,
  sizes: {
    sm: 460,
    md: 540,
    lg: 620,
    xl: 800,
  },
  viewportMarginPx: 12,
  borderRadiusPx: 22,
  zIndex: 800,
  mutuallyExclusiveWithModal: true,
  padding: {
    header: 'px-6 py-4',
    body: 'p-6',
    footer: 'px-6 py-3.5',
  },
} as const;

export type AegisDrawerSize = keyof typeof AEGIS_DRAWER_SPEC.sizes;

interface AegisDrawerProps {
  open: boolean;
  onClose: () => void;
  size?: AegisDrawerSize;
  panelClassName?: string;
  title: string;
  subtitle?: string;
  headerExtra?: React.ReactNode;
  footerLeft?: React.ReactNode;
  footer?: React.ReactNode;
  children: React.ReactNode;
}

const WIDTH_CLASS_BY_SIZE: Record<AegisDrawerSize, string> = {
  sm: 'max-w-[460px]',
  md: 'max-w-[540px]',
  lg: 'max-w-[620px]',
  xl: 'max-w-[800px]',
};

export function AegisDrawer({
  open,
  onClose,
  size = 'md',
  panelClassName,
  title,
  subtitle,
  headerExtra,
  footerLeft,
  footer,
  children,
}: AegisDrawerProps) {
  const prefersReducedMotion = useReducedMotion();

  useEffect(() => {
    if (!open) return;
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('aegis:drawer-opening'));
    }
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    const handleModalOpening = () => {
      onClose();
    };
    document.addEventListener('keydown', handleEsc);
    window.addEventListener('aegis:modal-opening', handleModalOpening);
    return () => {
      document.removeEventListener('keydown', handleEsc);
      window.removeEventListener('aegis:modal-opening', handleModalOpening);
    };
  }, [open, onClose]);

  const widthClass = panelClassName ?? WIDTH_CLASS_BY_SIZE[size];

  const drawerNode = (
    <AnimatePresence>
      {open && (
        <div
          className="fixed inset-0 z-[800] flex justify-end p-3"
          role="dialog"
          aria-modal="true"
          aria-label={title}
        >
          <motion.div
            initial={prefersReducedMotion ? false : { opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={prefersReducedMotion ? undefined : { opacity: 0 }}
            transition={{ duration: 0.2 }}
            onClick={onClose}
            aria-hidden="true"
            className="fixed inset-0 bg-slate-950/38 dark:bg-[#060911]/74 backdrop-blur-[3px]"
          />

          <motion.aside
            initial={prefersReducedMotion ? false : { x: 36, opacity: 0 }}
            animate={{ x: 0, opacity: 1 }}
            exit={prefersReducedMotion ? undefined : { x: 36, opacity: 0 }}
            transition={{ duration: 0.24, ease: [0.16, 1, 0.3, 1] }}
            className={`relative z-10 w-full h-full flex flex-col rounded-[22px] overflow-hidden bg-white/92 dark:bg-[#111827]/95 backdrop-blur-2xl border border-white/85 dark:border-white/12 shadow-[inset_0_1px_0_rgba(255,255,255,0.95),-20px_0_56px_-12px_rgba(15,23,42,0.22)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.12),-24px_0_64px_-10px_rgba(0,0,0,0.88)] ${widthClass}`}
          >
            {/* 头部：遵循规范无图标、15px 标题居上 + 11px 副标题居下、px-6 py-4 */}
            <div className="shrink-0 px-6 py-4 border-b border-slate-200/75 dark:border-white/[0.08] bg-gradient-to-b from-violet-500/[0.05] to-transparent dark:from-violet-500/[0.08] flex items-start justify-between gap-4">
              <div className="min-w-0 flex-1">
                <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display leading-snug">
                  {title}
                </h2>
                {subtitle && (
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 leading-relaxed">
                    {subtitle}
                  </p>
                )}
              </div>
              <div className="flex items-center gap-2 shrink-0">
                {headerExtra}
                <button
                  type="button"
                  onClick={onClose}
                  aria-label="关闭抽屉"
                  className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100/80 dark:hover:bg-white/10 transition-colors shrink-0"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>

            {/* 内容区：头尾固定，主体 p-6 独立滚动 */}
            <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll p-6 space-y-5 text-[13px]">
              {children}
            </div>

            {/* 底部操作栏：固定不压缩，px-6 py-3.5 */}
            {(footer || footerLeft) && (
              <div className="shrink-0 px-6 py-3.5 bg-slate-50/75 dark:bg-white/[0.025] border-t border-slate-200/75 dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0">{footerLeft}</div>
                <div className="flex items-center justify-end gap-2.5 ml-auto shrink-0">
                  {footer}
                </div>
              </div>
            )}
          </motion.aside>
        </div>
      )}
    </AnimatePresence>
  );

  if (typeof document !== 'undefined') {
    return createPortal(drawerNode, document.body);
  }
  return drawerNode;
}
