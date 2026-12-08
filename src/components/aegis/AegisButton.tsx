import React, { useEffect, useRef, useState } from 'react';
import { ChevronDown, Loader2 } from 'lucide-react';

export type AegisButtonVariant =
  | 'primary'
  | 'secondary'
  | 'outline'
  | 'ghost'
  | 'danger'
  | 'success'
  | 'link';

export type AegisButtonSize = 'xs' | 'sm' | 'md' | 'lg' | 'icon';

export interface AegisButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: AegisButtonVariant;
  size?: AegisButtonSize;
  loading?: boolean;
  leftIcon?: React.ReactNode;
  rightIcon?: React.ReactNode;
}

const VARIANT_CLASSES: Record<AegisButtonVariant, string> = {
  primary:
    'bg-gradient-to-b from-[var(--accent3)] to-[var(--accent4)] text-white hover:brightness-110 active:brightness-95 border border-[var(--accent4)] shadow-[var(--shadow-sm)]',
  secondary:
    'bg-[var(--c-bg-hover)] text-[var(--c-text-secondary)] hover:text-[var(--c-text)] hover:border-[var(--c-border-strong)] border border-[var(--c-border)]',
  outline:
    'bg-[var(--c-bg-card)] text-[var(--c-text)] hover:bg-[var(--c-bg-hover)] border border-[var(--c-border)] hover:border-[var(--c-border-strong)]',
  ghost:
    'bg-transparent text-[var(--c-text-muted)] hover:bg-[var(--c-bg-hover)] hover:text-[var(--c-text)] border border-transparent',
  danger:
    'bg-[var(--c-danger)] text-white hover:brightness-110 active:brightness-95 border border-[var(--c-danger)] shadow-[var(--shadow-sm)]',
  success:
    'bg-[var(--c-success)] text-white font-semibold hover:brightness-105 active:brightness-95 border border-[var(--c-success)] shadow-[var(--shadow-sm)]',
  link:
    'bg-transparent text-[var(--c-primary-light)] hover:underline underline-offset-4 border border-transparent px-0 h-auto',
};

const SIZE_CLASSES: Record<AegisButtonSize, string> = {
  xs: 'h-7 px-2.5 text-[12px] gap-1.5 rounded-[var(--r-md)]',
  sm: 'h-8 px-3 text-[12px] gap-1.5 rounded-[var(--r-md)]',
  md: 'h-9 px-4 text-[13px] gap-2 rounded-[var(--r-md)]',
  lg: 'h-10 px-5 text-[14px] gap-2 rounded-[var(--r-lg)]',
  icon: 'h-8 w-8 p-0 rounded-[var(--r-md)]',
};

export const AegisButton = React.forwardRef<HTMLButtonElement, AegisButtonProps>(
  (
    {
      variant = 'primary',
      size = 'sm',
      loading = false,
      disabled,
      leftIcon,
      rightIcon,
      className = '',
      children,
      type = 'button',
      ...props
    },
    ref
  ) => {
    const isDisabled = disabled || loading;

    return (
      <button
        ref={ref}
        type={type}
        disabled={isDisabled}
        aria-busy={loading || undefined}
        className={[
          'inline-flex items-center justify-center font-semibold whitespace-nowrap shrink-0 select-none',
          'transition-all duration-150 ease-out cursor-pointer',
          'focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--c-primary)] focus-visible:ring-offset-2 focus-visible:ring-offset-[var(--c-bg)]',
          'disabled:opacity-40 disabled:pointer-events-none',
          VARIANT_CLASSES[variant],
          variant === 'link' ? '' : SIZE_CLASSES[size],
          className,
        ].join(' ')}
        {...props}
      >
        {loading ? (
          <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" aria-hidden="true" />
        ) : (
          leftIcon && <span className="shrink-0 inline-flex items-center">{leftIcon}</span>
        )}
        {children !== undefined && children !== null && <span>{children}</span>}
        {!loading && rightIcon && (
          <span className="shrink-0 inline-flex items-center">{rightIcon}</span>
        )}
      </button>
    );
  }
);

AegisButton.displayName = 'AegisButton';

export interface AegisButtonGroupProps {
  children: React.ReactNode;
  className?: string;
}

export function AegisButtonGroup({ children, className = '' }: AegisButtonGroupProps) {
  return (
    <div
      role="group"
      className={[
        'inline-flex items-center rounded-[var(--r-md)]',
        '[&>button]:rounded-none [&>button:first-child]:rounded-l-[var(--r-md)] [&>button:last-child]:rounded-r-[var(--r-md)]',
        '[&>button:not(:first-child)]:-ml-px [&>button:hover]:z-10 [&>button:focus-visible]:z-20',
        className,
      ].join(' ')}
    >
      {children}
    </div>
  );
}

export interface AegisSplitMenuItem {
  id: string;
  label: string;
  description?: string;
  icon?: React.ReactNode;
  danger?: boolean;
  dividerBefore?: boolean;
}

export interface AegisSplitButtonProps {
  label: string;
  leftIcon?: React.ReactNode;
  variant?: 'primary' | 'outline' | 'secondary';
  size?: 'xs' | 'sm' | 'md';
  loading?: boolean;
  disabled?: boolean;
  menuLabel?: string;
  menuItems: AegisSplitMenuItem[];
  onMainClick: () => void;
  onMenuSelect: (item: AegisSplitMenuItem) => void;
  align?: 'left' | 'right';
}

const SPLIT_HEIGHT: Record<'xs' | 'sm' | 'md', { main: string; trigger: string }> = {
  xs: { main: 'h-7 px-2.5 text-[12px] gap-1.5', trigger: 'h-7 w-7' },
  sm: { main: 'h-8 px-3 text-[12px] gap-1.5', trigger: 'h-8 w-8' },
  md: { main: 'h-9 px-3.5 text-[13px] gap-2', trigger: 'h-9 w-9' },
};

export function AegisSplitButton({
  label,
  leftIcon,
  variant = 'primary',
  size = 'sm',
  loading = false,
  disabled = false,
  menuLabel,
  menuItems,
  onMainClick,
  onMenuSelect,
  align = 'right',
}: AegisSplitButtonProps) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const handleOutside = (e: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', handleOutside);
    window.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      window.removeEventListener('keydown', handleEsc);
    };
  }, [open]);

  const isPrimary = variant === 'primary';
  const containerClasses = isPrimary
    ? 'bg-gradient-to-b from-[var(--accent3)] to-[var(--accent4)] text-white border border-[var(--accent4)] shadow-[var(--shadow-sm)]'
    : variant === 'secondary'
      ? 'bg-[var(--c-bg-hover)] text-[var(--c-text)] border border-[var(--c-border)]'
      : 'bg-[var(--c-bg-card)] text-[var(--c-text)] border border-[var(--c-border)]';

  const partHover = isPrimary
    ? 'hover:bg-white/10 active:bg-black/10'
    : 'hover:bg-[var(--c-bg-hover)]';

  const dividerClass = isPrimary ? 'bg-white/25' : 'bg-[var(--c-border)]';
  const sz = SPLIT_HEIGHT[size];
  const isDisabled = disabled || loading;

  return (
    <div ref={rootRef} className="relative inline-block">
      <div
        role="group"
        className={[
          'inline-flex items-stretch rounded-[var(--r-md)] overflow-hidden transition-colors duration-150',
          containerClasses,
          open && !isPrimary ? 'border-[var(--c-primary)]' : '',
          isDisabled ? 'opacity-40 pointer-events-none' : '',
        ].join(' ')}
      >
        <button
          type="button"
          disabled={isDisabled}
          onClick={onMainClick}
          className={[
            'inline-flex items-center justify-center font-semibold whitespace-nowrap cursor-pointer transition-colors duration-150 focus:outline-none',
            sz.main,
            partHover,
          ].join(' ')}
        >
          {loading ? (
            <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" />
          ) : (
            leftIcon && <span className="shrink-0 inline-flex items-center">{leftIcon}</span>
          )}
          <span>{label}</span>
        </button>

        <span aria-hidden="true" className={`w-px self-stretch my-1.5 ${dividerClass}`} />

        <button
          type="button"
          disabled={isDisabled}
          aria-haspopup="menu"
          aria-expanded={open}
          aria-label="展开更多操作"
          onClick={() => setOpen((prev) => !prev)}
          className={[
            'inline-flex items-center justify-center cursor-pointer transition-colors duration-150 focus:outline-none shrink-0',
            sz.trigger,
            partHover,
            open && isPrimary ? 'bg-white/15' : '',
          ].join(' ')}
        >
          <ChevronDown
            className={`w-3.5 h-3.5 transition-transform duration-150 ${open ? 'rotate-180' : ''}`}
          />
        </button>
      </div>

      {open && (
        <div
          role="menu"
          className={[
            'absolute mt-1.5 min-w-[208px] z-[900] rounded-[var(--r-lg)] border border-[var(--c-border)] bg-[var(--c-bg-card)] p-1 shadow-[var(--shadow-lg)]',
            align === 'right' ? 'right-0' : 'left-0',
          ].join(' ')}
        >
          {menuLabel && (
            <div className="px-2.5 py-1.5 text-[11px] font-medium text-[var(--c-text-muted)] select-none">
              {menuLabel}
            </div>
          )}
          <div className="space-y-0.5">
            {menuItems.map((item) => (
              <React.Fragment key={item.id}>
                {item.dividerBefore && (
                  <div className="my-1 h-px bg-[var(--c-border-light)]" role="separator" />
                )}
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    onMenuSelect(item);
                    setOpen(false);
                  }}
                  className={[
                    'w-full flex items-start gap-2.5 px-2.5 py-2 rounded-[var(--r-md)] text-left transition-colors cursor-pointer',
                    item.danger
                      ? 'text-[var(--c-danger)] hover:bg-[var(--c-danger-bg)]'
                      : 'text-[var(--c-text-secondary)] hover:bg-[var(--c-bg-hover)] hover:text-[var(--c-text)]',
                  ].join(' ')}
                >
                  {item.icon && <span className="mt-0.5 shrink-0">{item.icon}</span>}
                  <div className="min-w-0">
                    <div className="text-[12px] font-medium leading-snug">{item.label}</div>
                    {item.description && (
                      <div className="text-[11px] text-[var(--c-text-muted)] leading-snug mt-0.5">
                        {item.description}
                      </div>
                    )}
                  </div>
                </button>
              </React.Fragment>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
