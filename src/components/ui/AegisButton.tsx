import React, { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import { ChevronDown, Loader2 } from 'lucide-react';

export const AEGIS_BUTTON_SPEC = {
  tableHeightPx: 26,
  defaultHeightPx: 32,
  radii: {
    table: 'rounded-lg (8px)',
    default: 'rounded-xl (12px)',
    dropdown: 'rounded-2xl (16px)',
    dropdownItem: 'rounded-xl (12px)',
  },
  types: [
    '主按钮',
    '默认按钮',
    '禁用按钮',
    '危险按钮',
    '加载按钮',
    '文字按钮',
    '带图标的按钮',
    '下拉拆分按钮',
  ] as const,
} as const;

export type AegisButtonVariant =
  | 'primary'
  | 'default'
  | 'danger'
  | 'text'
  | 'aurora'
  | 'glass'
  | 'subtle'
  | 'outline'
  | 'ghost';

export type AegisButtonSize = 'table' | 'default';

interface AegisButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: AegisButtonVariant;
  size?: AegisButtonSize;
  loading?: boolean;
  leftIcon?: React.ReactNode;
  rightIcon?: React.ReactNode;
}

const SIZE_CLASSES: Record<AegisButtonSize, string> = {
  table: 'h-[26px] px-2.5 text-xs rounded-lg gap-1',
  default: 'h-8 px-3.5 text-[13px] rounded-xl gap-1.5',
};

const VARIANT_CLASSES: Record<AegisButtonVariant, string> = {
  primary:
    'bg-gradient-to-b from-violet-500 to-violet-700 hover:from-violet-400 hover:to-violet-600 text-white font-medium border border-violet-500/40 shadow-[inset_0_1px_0_rgba(255,255,255,0.28),0_4px_14px_-4px_rgba(124,58,237,0.48)]',
  aurora:
    'bg-gradient-to-b from-violet-500 to-violet-700 hover:from-violet-400 hover:to-violet-600 text-white font-medium border border-violet-500/40 shadow-[inset_0_1px_0_rgba(255,255,255,0.28),0_4px_14px_-4px_rgba(124,58,237,0.48)]',
  default:
    'bg-white/90 dark:bg-white/[0.06] hover:bg-slate-50 dark:hover:bg-white/[0.11] text-slate-700 dark:text-slate-100 font-medium border border-slate-200/90 dark:border-white/12 shadow-[inset_0_1px_0_rgba(255,255,255,0.9)] dark:shadow-none',
  glass:
    'bg-white/75 dark:bg-white/[0.07] hover:bg-white dark:hover:bg-white/[0.12] backdrop-blur-xl text-slate-700 dark:text-slate-100 font-medium border border-white/90 dark:border-white/14 shadow-[inset_0_1px_0_rgba(255,255,255,0.92),0_4px_14px_-6px_rgba(15,23,42,0.1)] dark:shadow-none',
  subtle:
    'bg-violet-500/10 dark:bg-violet-500/20 hover:bg-violet-500/16 dark:hover:bg-violet-500/28 text-violet-700 dark:text-violet-200 font-medium border border-violet-500/20 dark:border-violet-400/25',
  outline:
    'bg-transparent border border-slate-200/90 dark:border-slate-700/80 text-slate-700 dark:text-slate-200 hover:border-violet-400/70 dark:hover:border-violet-400/60 hover:text-violet-700 dark:hover:text-violet-300 hover:bg-violet-500/[0.04] font-medium',
  text:
    'bg-transparent border border-transparent text-slate-600 dark:text-slate-300 hover:text-violet-700 dark:hover:text-white hover:bg-violet-500/[0.07] dark:hover:bg-white/[0.08] font-medium',
  ghost:
    'bg-transparent border border-transparent text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100/80 dark:hover:bg-white/[0.08] font-medium',
  danger:
    'bg-gradient-to-b from-rose-500 to-rose-600 hover:from-rose-400 hover:to-rose-500 text-white font-medium border border-rose-500/40 shadow-[inset_0_1px_0_rgba(255,255,255,0.25),0_4px_12px_-4px_rgba(225,29,72,0.45)]',
};

export function AegisButton({
  variant = 'primary',
  size = 'default',
  loading = false,
  leftIcon,
  rightIcon,
  disabled,
  children,
  className = '',
  type = 'button',
  ...rest
}: AegisButtonProps) {
  const isDisabled = disabled || loading;

  return (
    <button
      type={type}
      disabled={isDisabled}
      className={`inline-flex items-center justify-center whitespace-nowrap shrink-0 transition-all duration-150 active:scale-[0.98] focus-visible:outline-none focus-visible:border-violet-500 disabled:opacity-45 disabled:cursor-not-allowed disabled:pointer-events-none ${SIZE_CLASSES[size]} ${VARIANT_CLASSES[variant]} ${className}`}
      {...rest}
    >
      {loading ? (
        <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" />
      ) : (
        leftIcon && <span className="shrink-0 flex items-center">{leftIcon}</span>
      )}
      <span>{children}</span>
      {!loading && rightIcon && <span className="shrink-0 flex items-center">{rightIcon}</span>}
    </button>
  );
}

interface AegisIconButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'default' | 'glass' | 'outline' | 'text' | 'ghost' | 'danger';
  size?: AegisButtonSize;
  label: string;
}

export function AegisIconButton({
  variant = 'default',
  size = 'default',
  label,
  children,
  className = '',
  type = 'button',
  ...rest
}: AegisIconButtonProps) {
  const dim = size === 'table' ? 'w-[26px] h-[26px] rounded-lg' : 'w-8 h-8 rounded-xl';
  const surface =
    variant === 'default' || variant === 'glass'
      ? 'bg-white/90 dark:bg-white/[0.06] hover:bg-slate-50 dark:hover:bg-white/[0.12] border border-slate-200/90 dark:border-white/12 text-slate-600 dark:text-slate-300 hover:text-violet-700 dark:hover:text-white'
      : variant === 'outline'
      ? 'border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:border-violet-400/70 hover:text-violet-700 dark:hover:text-violet-300'
      : variant === 'danger'
      ? 'text-rose-600 dark:text-rose-400 border border-transparent hover:bg-rose-50 dark:hover:bg-rose-500/15'
      : 'text-slate-500 dark:text-slate-400 border border-transparent hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-white/10';

  return (
    <button
      type={type}
      aria-label={label}
      title={label}
      className={`inline-flex items-center justify-center shrink-0 transition-all duration-150 active:scale-95 focus-visible:outline-none disabled:opacity-40 disabled:pointer-events-none ${dim} ${surface} ${className}`}
      {...rest}
    >
      {children}
    </button>
  );
}

export function AegisButtonGroup({
  items,
  value,
  onChange,
}: {
  items: { id: string; label: string; icon?: React.ReactNode }[];
  value: string;
  onChange: (id: string) => void;
}) {
  return (
    <div className="inline-flex h-8 items-center rounded-xl border border-slate-200/90 dark:border-slate-700/80 overflow-hidden divide-x divide-slate-200/80 dark:divide-slate-700/80 bg-white dark:bg-slate-900/80">
      {items.map((item) => {
        const active = item.id === value;
        return (
          <button
            key={item.id}
            type="button"
            onClick={() => onChange(item.id)}
            className={`h-full inline-flex items-center gap-1.5 px-3 text-[13px] font-medium transition-colors whitespace-nowrap ${
              active
                ? 'bg-violet-600 text-white'
                : 'text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-white/[0.06]'
            }`}
          >
            {item.icon && <span className="shrink-0 flex items-center">{item.icon}</span>}
            <span>{item.label}</span>
          </button>
        );
      })}
    </div>
  );
}

export interface AegisSplitMenuItem {
  id: string;
  label: string;
  description?: string;
  icon?: React.ReactNode;
  danger?: boolean;
  disabled?: boolean;
  onClick: () => void;
}

export function AegisSplitButton({
  variant = 'primary',
  primaryLabel,
  primaryIcon,
  onPrimaryClick,
  menuHeader,
  menuItems,
  disabled = false,
}: {
  variant?: 'primary' | 'default';
  primaryLabel: string;
  primaryIcon?: React.ReactNode;
  onPrimaryClick: () => void;
  menuHeader?: string;
  menuItems: AegisSplitMenuItem[];
  disabled?: boolean;
}) {
  const prefersReducedMotion = useReducedMotion();
  const [open, setOpen] = useState(false);
  const [menuPos, setMenuPos] = useState<{ top: number; left: number; openUp: boolean }>({
    top: 0,
    left: 0,
    openUp: false,
  });
  const ref = useRef<HTMLDivElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;

    const updatePosition = () => {
      const trigger = ref.current;
      if (!trigger) return;
      const rect = trigger.getBoundingClientRect();
      const menuWidth = 256;
      const estMenuHeight = Math.min(320, 44 + menuItems.length * 58);
      const openUp =
        window.innerHeight - rect.bottom < estMenuHeight + 12 && rect.top > estMenuHeight;
      setMenuPos({
        top: openUp ? rect.top - 6 : rect.bottom + 6,
        left: Math.max(
          12,
          Math.min(rect.right - menuWidth, window.innerWidth - menuWidth - 12),
        ),
        openUp,
      });
    };

    updatePosition();

    const close = (e: MouseEvent) => {
      const target = e.target as Node;
      if (ref.current?.contains(target) || menuRef.current?.contains(target)) return;
      setOpen(false);
    };
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    const handleDismiss = () => setOpen(false);

    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', handleEsc);
    window.addEventListener('resize', updatePosition);
    window.addEventListener('scroll', handleDismiss, true);
    return () => {
      document.removeEventListener('mousedown', close);
      document.removeEventListener('keydown', handleEsc);
      window.removeEventListener('resize', updatePosition);
      window.removeEventListener('scroll', handleDismiss, true);
    };
  }, [open, menuItems.length]);

  const isPrimary = variant === 'primary';
  const normalItems = menuItems.filter((m) => !m.danger);
  const dangerItems = menuItems.filter((m) => m.danger);

  return (
    <div ref={ref} className="relative inline-flex items-center">
      <div
        className={`inline-flex h-8 items-center rounded-xl overflow-hidden border transition-opacity ${
          isPrimary
            ? 'border-violet-500/40 shadow-[inset_0_1px_0_rgba(255,255,255,0.25),0_4px_14px_-4px_rgba(124,58,237,0.48)]'
            : 'border-slate-200/90 dark:border-slate-700/80 bg-white dark:bg-slate-900/80'
        } ${disabled ? 'opacity-45 pointer-events-none' : ''}`}
      >
        <button
          type="button"
          disabled={disabled}
          onClick={onPrimaryClick}
          className={`h-full inline-flex items-center gap-1.5 px-3 text-[13px] font-medium whitespace-nowrap transition-all ${
            isPrimary
              ? 'bg-gradient-to-b from-violet-500 to-violet-700 hover:from-violet-400 hover:to-violet-600 text-white'
              : 'text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-white/[0.06]'
          }`}
        >
          {primaryIcon && <span className="shrink-0 flex items-center">{primaryIcon}</span>}
          <span>{primaryLabel}</span>
        </button>
        <button
          type="button"
          disabled={disabled}
          aria-label="展开更多操作"
          aria-expanded={open}
          onClick={() => setOpen((v) => !v)}
          className={`h-full inline-flex items-center justify-center px-2 border-l transition-all ${
            isPrimary
              ? 'bg-gradient-to-b from-violet-500 to-violet-700 hover:from-violet-400 hover:to-violet-600 border-white/20 text-white'
              : 'border-slate-200/80 dark:border-slate-700/80 text-slate-500 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-white/[0.06]'
          }`}
        >
          <ChevronDown className={`w-3.5 h-3.5 transition-transform duration-150 ${open ? 'rotate-180' : ''}`} />
        </button>
      </div>

      {typeof document !== 'undefined' &&
        createPortal(
          <AnimatePresence>
            {open && (
              <motion.div
                ref={menuRef}
                role="menu"
                initial={
                  prefersReducedMotion
                    ? false
                    : { opacity: 0, y: menuPos.openUp ? 4 : -4, scale: 0.97 }
                }
                animate={{ opacity: 1, y: 0, scale: 1 }}
                exit={
                  prefersReducedMotion
                    ? undefined
                    : { opacity: 0, y: menuPos.openUp ? 4 : -4, scale: 0.97 }
                }
                transition={{ duration: 0.14 }}
                style={{
                  position: 'fixed',
                  top: menuPos.top,
                  left: menuPos.left,
                  transform: menuPos.openUp ? 'translateY(-100%)' : undefined,
                }}
                className="w-64 rounded-2xl bg-white/95 dark:bg-slate-900/95 backdrop-blur-2xl border border-slate-200/90 dark:border-slate-700/80 shadow-[0_18px_40px_-10px_rgba(15,23,42,0.18)] dark:shadow-[0_22px_48px_-10px_rgba(0,0,0,0.8)] p-1.5 z-[9999] text-left"
              >
                {menuHeader && (
                  <div className="px-3 py-1.5 text-[11px] font-medium text-slate-400 dark:text-slate-500 select-none">
                    {menuHeader}
                  </div>
                )}

                <div className="space-y-0.5">
                  {normalItems.map((m) => (
                    <button
                      key={m.id}
                      type="button"
                      role="menuitem"
                      disabled={m.disabled}
                      onClick={() => {
                        setOpen(false);
                        m.onClick();
                      }}
                      className="w-full flex items-start gap-2.5 px-3 py-2 rounded-xl text-left transition-colors hover:bg-violet-500/[0.08] dark:hover:bg-white/[0.07] disabled:opacity-45 disabled:pointer-events-none"
                    >
                      {m.icon && (
                        <span className="mt-0.5 text-slate-500 dark:text-slate-400 shrink-0">
                          {m.icon}
                        </span>
                      )}
                      <span className="min-w-0">
                        <span className="block text-[13px] font-medium text-slate-800 dark:text-slate-100">
                          {m.label}
                        </span>
                        {m.description && (
                          <span className="block text-[11px] text-slate-400 dark:text-slate-500 mt-0.5 leading-snug">
                            {m.description}
                          </span>
                        )}
                      </span>
                    </button>
                  ))}
                </div>

                {dangerItems.length > 0 && normalItems.length > 0 && (
                  <div className="my-1.5 mx-2 h-px bg-slate-200/75 dark:bg-white/[0.07]" />
                )}

                {dangerItems.length > 0 && (
                  <div className="space-y-0.5">
                    {dangerItems.map((m) => (
                      <button
                        key={m.id}
                        type="button"
                        role="menuitem"
                        disabled={m.disabled}
                        onClick={() => {
                          setOpen(false);
                          m.onClick();
                        }}
                        className="w-full flex items-center gap-2.5 px-3 py-2 rounded-xl text-left text-[13px] font-medium text-rose-600 dark:text-rose-400 hover:bg-rose-500/[0.08] dark:hover:bg-rose-500/[0.14] transition-colors disabled:opacity-45 disabled:pointer-events-none"
                      >
                        {m.icon && <span className="shrink-0">{m.icon}</span>}
                        <span>{m.label}</span>
                      </button>
                    ))}
                  </div>
                )}
              </motion.div>
            )}
          </AnimatePresence>,
          document.body,
        )}
    </div>
  );
}
