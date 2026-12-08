import React, { createContext, useCallback, useContext, useState } from 'react';
import { CheckCircle2, AlertTriangle, ShieldAlert, Info, X } from 'lucide-react';
import { useOptionalRiskDiscovery } from '../../context/RiskDiscoveryContext';

export type ToastTone = 'info' | 'success' | 'warning' | 'danger';

export interface ToastItem {
  id: string;
  title: string;
  description?: string;
  tone: ToastTone;
  duration?: number;
}

interface ToastContextValue {
  pushToast: (toast: Omit<ToastItem, 'id'>) => void;
}

const ToastContext = createContext<ToastContextValue | null>(null);

export function useAegisToast() {
  const ctx = useContext(ToastContext);
  if (!ctx) {
    throw new Error('useAegisToast must be used within AegisToastProvider');
  }
  return ctx;
}

const TONE_META: Record<
  ToastTone,
  {
    icon: React.ComponentType<{ className?: string; style?: React.CSSProperties }>;
    colorVar: string;
  }
> = {
  info: { icon: Info, colorVar: 'var(--c-info)' },
  success: { icon: CheckCircle2, colorVar: 'var(--c-success)' },
  warning: { icon: AlertTriangle, colorVar: 'var(--c-warn)' },
  danger: { icon: ShieldAlert, colorVar: 'var(--c-danger)' },
};

export function AegisToastProvider({ children }: { children: React.ReactNode }) {
  const riskCtx = useOptionalRiskDiscovery();
  const isRefined = riskCtx?.riskUiEdition === 'refined';
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const dismiss = useCallback((id: string) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const pushToast = useCallback(
    (toast: Omit<ToastItem, 'id'>) => {
      const id = `toast-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      const duration = toast.duration ?? 3800;
      setToasts((prev) => [...prev.slice(-3), { ...toast, id }]);
      window.setTimeout(() => {
        dismiss(id);
      }, duration);
    },
    [dismiss]
  );

  return (
    <ToastContext.Provider value={{ pushToast }}>
      {children}
      <div
        aria-live="polite"
        className={`fixed z-[1100] flex flex-col gap-2.5 w-[calc(100vw-2.5rem)] max-w-sm pointer-events-none ${
          isRefined ? 'bottom-5 right-6' : 'top-5 right-5'
        }`}
      >
        {toasts.map((item) => {
          const meta = TONE_META[item.tone];
          const Icon = meta.icon;
          return (
            <div
              key={item.id}
              role="status"
              className={`pointer-events-auto flex items-start gap-3 p-3.5 text-[var(--c-text)] ${
                isRefined
                  ? 'rounded-2xl bg-white/95 dark:bg-[#162033]/96 backdrop-blur-2xl border border-slate-200/90 dark:border-white/[0.12] shadow-[0_18px_38px_-12px_rgba(15,23,42,0.18)] dark:shadow-[0_20px_44px_-12px_rgba(0,0,0,0.8)]'
                  : 'rounded-[var(--r-lg)] border border-[var(--c-border-strong)] bg-[var(--c-bg-card)] shadow-[var(--shadow-lg)]'
              }`}
            >
              <Icon
                className="w-4 h-4 mt-0.5 shrink-0"
                style={{ color: meta.colorVar } as React.CSSProperties}
              />
              <div className="flex-1 min-w-0">
                <p className="text-[13px] font-semibold leading-snug text-[var(--c-text)]">
                  {item.title}
                </p>
                {item.description && (
                  <p className="mt-0.5 text-[12px] text-[var(--c-text-muted)] leading-relaxed">
                    {item.description}
                  </p>
                )}
              </div>
              <button
                type="button"
                onClick={() => dismiss(item.id)}
                aria-label="关闭通知"
                className="p-1 rounded text-[var(--c-text-muted)] hover:text-[var(--c-text)] hover:bg-[var(--c-bg-hover)] transition-colors cursor-pointer shrink-0"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          );
        })}
      </div>
    </ToastContext.Provider>
  );
}
