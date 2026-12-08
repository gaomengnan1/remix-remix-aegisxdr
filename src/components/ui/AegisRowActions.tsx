import React, { useEffect, useRef, useState } from 'react';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import { Check, Eye, MoreHorizontal, ShieldBan, Terminal, Trash2, X } from 'lucide-react';

export interface AegisRowActionItem {
  id: string;
  label: string;
  danger?: boolean;
  onClick: () => void;
}

export type AegisRowActionsVariant =
  | 'inline-text'
  | 'icon-toolbar'
  | 'dropdown'
  | 'hover-reveal'
  | 'confirm-inline';

interface AegisRowActionsProps {
  variant?: AegisRowActionsVariant;
  onInspect: () => void;
  onIsolate: () => void;
  onHunt?: () => void;
  onDelete: () => void;
  extraItems?: AegisRowActionItem[];
}

export function AegisRowActions({
  variant = 'inline-text',
  onInspect,
  onIsolate,
  onHunt,
  onDelete,
  extraItems = [],
}: AegisRowActionsProps) {
  const prefersReducedMotion = useReducedMotion();
  const [menuOpen, setMenuOpen] = useState(false);
  const [confirmingDelete, setConfirmingDelete] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!menuOpen) return;
    const handleOutside = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
      }
    };
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMenuOpen(false);
    };
    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleEsc);
    };
  }, [menuOpen]);

  if (variant === 'confirm-inline') {
    if (confirmingDelete) {
      return (
        <div className="inline-flex items-center justify-end gap-1.5 text-xs whitespace-nowrap">
          <span className="text-[11px] text-rose-600 dark:text-rose-400 font-medium">
            确认忽略？
          </span>
          <button
            type="button"
            onClick={() => {
              setConfirmingDelete(false);
              onDelete();
            }}
            aria-label="确认忽略"
            className="h-[26px] w-[26px] inline-flex items-center justify-center rounded-lg bg-rose-600 hover:bg-rose-700 text-white transition-colors"
          >
            <Check className="w-3 h-3" />
          </button>
          <button
            type="button"
            onClick={() => setConfirmingDelete(false)}
            aria-label="取消忽略"
            className="h-[26px] w-[26px] inline-flex items-center justify-center rounded-lg border border-slate-200 dark:border-slate-700 text-slate-500 hover:text-slate-900 dark:hover:text-white transition-colors"
          >
            <X className="w-3 h-3" />
          </button>
        </div>
      );
    }

    return (
      <div className="inline-flex items-center justify-end gap-2 text-xs whitespace-nowrap">
        <button
          type="button"
          onClick={onInspect}
          className="h-[26px] px-2.5 inline-flex items-center rounded-lg bg-violet-500/10 hover:bg-violet-500/20 text-violet-700 dark:text-violet-300 font-medium transition-colors"
        >
          研判
        </button>
        <button
          type="button"
          onClick={() => setConfirmingDelete(true)}
          className="h-[26px] px-2.5 inline-flex items-center rounded-lg text-rose-600 dark:text-rose-400 hover:bg-rose-500/10 font-medium transition-colors"
        >
          忽略
        </button>
      </div>
    );
  }

  if (variant === 'hover-reveal') {
    return (
      <div className="inline-flex items-center justify-end">
        <div className="inline-flex items-center gap-1 px-1.5 py-1 rounded-full bg-white/85 dark:bg-slate-900/90 border border-slate-200/80 dark:border-white/10 shadow-xs opacity-65 hover:opacity-100 transition-opacity">
          <button
            type="button"
            onClick={onInspect}
            title="研判详情"
            className="px-2 py-0.5 rounded-full text-xs font-medium text-violet-700 dark:text-violet-300 hover:bg-violet-500/12 transition-colors"
          >
            研判
          </button>
          <button
            type="button"
            onClick={onIsolate}
            title="主机隔离"
            className="px-2 py-0.5 rounded-full text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/10 transition-colors"
          >
            隔离
          </button>
          <button
            type="button"
            onClick={onDelete}
            title="忽略"
            className="px-2 py-0.5 rounded-full text-xs font-medium text-rose-600 dark:text-rose-400 hover:bg-rose-500/10 transition-colors"
          >
            忽略
          </button>
        </div>
      </div>
    );
  }

  if (variant === 'icon-toolbar') {
    return (
      <div className="inline-flex items-center justify-end gap-1">
        <button
          type="button"
          onClick={onInspect}
          title="查看详情"
          aria-label="查看详情"
          className="h-[26px] w-[26px] inline-flex items-center justify-center rounded-lg text-slate-500 dark:text-slate-400 hover:text-violet-700 dark:hover:text-violet-300 hover:bg-violet-500/10 transition-colors"
        >
          <Eye className="w-3.5 h-3.5" />
        </button>
        {onHunt && (
          <button
            type="button"
            onClick={onHunt}
            title="XQL 溯源"
            aria-label="XQL 溯源"
            className="h-[26px] w-[26px] inline-flex items-center justify-center rounded-lg text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-white/10 transition-colors"
          >
            <Terminal className="w-3.5 h-3.5" />
          </button>
        )}
        <button
          type="button"
          onClick={onIsolate}
          title="主机隔离"
          aria-label="主机隔离"
          className="h-[26px] w-[26px] inline-flex items-center justify-center rounded-lg text-slate-500 dark:text-slate-400 hover:text-amber-600 dark:hover:text-amber-400 hover:bg-amber-500/10 transition-colors"
        >
          <ShieldBan className="w-3.5 h-3.5" />
        </button>
        <button
          type="button"
          onClick={onDelete}
          title="删除记录"
          aria-label="删除记录"
          className="h-[26px] w-[26px] inline-flex items-center justify-center rounded-lg text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 hover:bg-rose-500/10 transition-colors"
        >
          <Trash2 className="w-3.5 h-3.5" />
        </button>
      </div>
    );
  }

  if (variant === 'dropdown') {
    const items: AegisRowActionItem[] = [
      { id: 'inspect', label: '查看处置详情', onClick: onInspect },
      ...(onHunt ? [{ id: 'hunt', label: '发起 XQL 溯源', onClick: onHunt }] : []),
      { id: 'isolate', label: '立即执行网络隔离', onClick: onIsolate },
      ...extraItems,
      { id: 'delete', label: '移除此条目', danger: true, onClick: onDelete },
    ];

    return (
      <div ref={menuRef} className="relative inline-flex items-center justify-end gap-1.5">
        <button
          type="button"
          onClick={onInspect}
          className="h-[26px] px-2.5 inline-flex items-center rounded-lg border border-slate-200 dark:border-slate-700 hover:border-violet-400/70 hover:text-violet-700 dark:hover:text-violet-300 text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors whitespace-nowrap"
        >
          研判
        </button>
        <button
          type="button"
          aria-expanded={menuOpen}
          aria-label="更多操作"
          onClick={() => setMenuOpen((v) => !v)}
          className="h-[26px] w-[26px] inline-flex items-center justify-center rounded-lg border border-slate-200 dark:border-slate-700 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-white/10 transition-colors"
        >
          <MoreHorizontal className="w-3.5 h-3.5" />
        </button>

        <AnimatePresence>
          {menuOpen && (
            <motion.div
              initial={prefersReducedMotion ? false : { opacity: 0, y: -4, scale: 0.97 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={prefersReducedMotion ? undefined : { opacity: 0, y: -4, scale: 0.97 }}
              transition={{ duration: 0.14 }}
              className="absolute right-0 top-full mt-1.5 w-40 rounded-2xl bg-white/95 dark:bg-slate-900/95 backdrop-blur-2xl border border-slate-200/90 dark:border-slate-700/80 shadow-xl p-1.5 z-40 text-left"
            >
              {items.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setMenuOpen(false);
                    item.onClick();
                  }}
                  className={`w-full text-left px-2.5 py-1.5 rounded-xl text-[13px] font-medium transition-colors ${
                    item.danger
                      ? 'text-rose-600 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-500/15'
                      : 'text-slate-700 dark:text-slate-200 hover:bg-violet-500/10 dark:hover:bg-white/10'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </motion.div>
          )}
        </AnimatePresence>
      </div>
    );
  }

  // Default: inline-text
  return (
    <div className="inline-flex items-center justify-end gap-2 text-xs whitespace-nowrap">
      <button
        type="button"
        onClick={onInspect}
        className="font-medium text-violet-600 dark:text-violet-400 hover:text-violet-700 dark:hover:text-violet-300 transition-colors"
      >
        研判
      </button>
      <span aria-hidden="true" className="h-3 w-px bg-slate-200 dark:bg-slate-700" />
      <button
        type="button"
        onClick={onIsolate}
        className="font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white transition-colors"
      >
        隔离
      </button>
      <span aria-hidden="true" className="h-3 w-px bg-slate-200 dark:bg-slate-700" />
      <button
        type="button"
        onClick={onDelete}
        className="font-medium text-rose-600 dark:text-rose-400 hover:text-rose-700 dark:hover:text-rose-300 transition-colors"
      >
        忽略
      </button>
    </div>
  );
}
