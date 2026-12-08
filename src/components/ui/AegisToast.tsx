import React, { useEffect, useRef, useState } from 'react';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import {
  AlertTriangle,
  Check,
  Info,
  X,
} from 'lucide-react';

export type AegisToastTone = 'success' | 'error' | 'warning' | 'info';

export type AegisToastVariant =
  | 'aurora-pill'
  | 'aurora-pill-detail'
  | 'capsule'
  | 'aurora-glass';

export interface AegisToastItem {
  id: string;
  variant: AegisToastVariant;
  tone: AegisToastTone;
  title: string;
  description?: string;
  duration?: number;
}

export const AEGIS_TOAST_SUITES: {
  id: AegisToastVariant;
  name: string;
  subtitle: string;
}[] = [
  {
    id: 'aurora-pill',
    name: '套装 A：极光宝石胶囊（Aurora Jewel Pill）',
    subtitle: '纯净冷白/深邃磨砂胶囊外壳 + 实心高光渐变圆标 + 双重脉冲光环与扫光动效',
  },
  {
    id: 'aurora-pill-detail',
    name: '套装 B：宝石渐变双行胶囊（Jewel Pill + 描述小文字）',
    subtitle: '与套装 A 同款全圆角（rounded-full）与自适应宽度（最大宽 360px），增加 11px 精简描述小文字',
  },
  {
    id: 'capsule',
    name: '套装 C：极简微光胶囊（Minimal Capsule）',
    subtitle: '纯净中性磨砂胶囊外壳 + 柔光描边语义圆标 + 弹性脉冲波纹，轻量克制',
  },
  {
    id: 'aurora-glass',
    name: '套装 D：微光倒计时双行卡（Clean Glass + 进度线）',
    subtitle: '柔光描边圆标 + 双行标题与描述小文字 + 悬停暂停与底部流光倒计时细线',
  },
];

interface ToneVisualConfig {
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  iconSoftBg: string;
  iconSoftRing: string;
  iconSoftText: string;
  pulseBg: string;
  jewelGradient: string;
  jewelShadow: string;
  progressGradient: string;
  bannerClass: string;
}

const TONE_META: Record<AegisToastTone, ToneVisualConfig> = {
  success: {
    label: '成功',
    icon: Check,
    iconSoftBg: 'bg-emerald-500/12 dark:bg-emerald-500/18',
    iconSoftRing: 'ring-1 ring-emerald-500/25 dark:ring-emerald-400/30',
    iconSoftText: 'text-emerald-600 dark:text-emerald-400',
    pulseBg: 'bg-emerald-400',
    jewelGradient: 'from-emerald-400 to-emerald-600',
    jewelShadow:
      'shadow-[inset_0_1px_0_rgba(255,255,255,0.42),0_4px_12px_-2px_rgba(16,185,129,0.45)]',
    progressGradient: 'from-emerald-400 via-emerald-500 to-teal-400',
    bannerClass:
      'bg-emerald-50/90 dark:bg-emerald-500/12 border-emerald-200 dark:border-emerald-500/30 text-emerald-800 dark:text-emerald-200',
  },
  error: {
    label: '失败',
    icon: X,
    iconSoftBg: 'bg-rose-500/12 dark:bg-rose-500/18',
    iconSoftRing: 'ring-1 ring-rose-500/25 dark:ring-rose-400/30',
    iconSoftText: 'text-rose-600 dark:text-rose-400',
    pulseBg: 'bg-rose-400',
    jewelGradient: 'from-rose-400 to-rose-600',
    jewelShadow:
      'shadow-[inset_0_1px_0_rgba(255,255,255,0.42),0_4px_12px_-2px_rgba(244,63,94,0.45)]',
    progressGradient: 'from-rose-400 via-rose-500 to-pink-500',
    bannerClass:
      'bg-rose-50/90 dark:bg-rose-500/12 border-rose-200 dark:border-rose-500/30 text-rose-900 dark:text-rose-200',
  },
  warning: {
    label: '警告',
    icon: AlertTriangle,
    iconSoftBg: 'bg-amber-500/12 dark:bg-amber-500/18',
    iconSoftRing: 'ring-1 ring-amber-500/25 dark:ring-amber-400/30',
    iconSoftText: 'text-amber-600 dark:text-amber-400',
    pulseBg: 'bg-amber-400',
    jewelGradient: 'from-amber-400 to-orange-500',
    jewelShadow:
      'shadow-[inset_0_1px_0_rgba(255,255,255,0.42),0_4px_12px_-2px_rgba(245,158,11,0.45)]',
    progressGradient: 'from-amber-400 via-amber-500 to-orange-400',
    bannerClass:
      'bg-amber-50/90 dark:bg-amber-500/12 border-amber-200 dark:border-amber-500/30 text-amber-900 dark:text-amber-200',
  },
  info: {
    label: '提示',
    icon: Info,
    iconSoftBg: 'bg-violet-500/12 dark:bg-violet-500/18',
    iconSoftRing: 'ring-1 ring-violet-500/25 dark:ring-violet-400/30',
    iconSoftText: 'text-violet-600 dark:text-violet-400',
    pulseBg: 'bg-violet-400',
    jewelGradient: 'from-violet-500 to-violet-700',
    jewelShadow:
      'shadow-[inset_0_1px_0_rgba(255,255,255,0.38),0_4px_12px_-2px_rgba(124,58,237,0.48)]',
    progressGradient: 'from-violet-500 via-purple-500 to-fuchsia-400',
    bannerClass:
      'bg-violet-50/90 dark:bg-violet-500/12 border-violet-200 dark:border-violet-500/30 text-violet-900 dark:text-violet-200',
  },
};

const NEUTRAL_FROSTED_PILL =
  'bg-white/[0.98] dark:bg-[#0f172a]/[0.97] backdrop-blur-2xl border border-slate-200 dark:border-white/14 shadow-[inset_0_1px_0_rgba(255,255,255,1),0_12px_28px_-6px_rgba(15,23,42,0.16),0_4px_12px_-4px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.1),0_16px_36px_-6px_rgba(2,6,23,0.85)]';

const NEUTRAL_FROSTED_CARD =
  'bg-white/[0.98] dark:bg-[#0f172a]/[0.97] backdrop-blur-2xl border border-slate-200 dark:border-white/14 shadow-[inset_0_1px_0_rgba(255,255,255,1),0_16px_36px_-8px_rgba(15,23,42,0.18),0_6px_14px_-4px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.1),0_20px_44px_-8px_rgba(2,6,23,0.88)]';

export function AegisBannerAlert({
  tone = 'info',
  title,
  description,
  onClose,
}: {
  tone?: AegisToastTone;
  title: string;
  description?: string;
  onClose?: () => void;
}) {
  const meta = TONE_META[tone];
  const Icon = meta.icon;

  return (
    <div
      role="status"
      className={`flex items-start justify-between gap-3 px-4 py-3 rounded-xl border text-[13px] ${meta.bannerClass}`}
    >
      <div className="flex items-start gap-2.5 min-w-0">
        <Icon className={`w-4 h-4 shrink-0 mt-0.5 ${meta.iconSoftText}`} />
        <div className="min-w-0">
          <p className="font-semibold">{title}</p>
          {description && <p className="mt-0.5 text-xs opacity-85 leading-relaxed">{description}</p>}
        </div>
      </div>
      {onClose && (
        <button
          type="button"
          onClick={onClose}
          aria-label="关闭提示"
          className="p-1 rounded-md opacity-70 hover:opacity-100 transition-opacity shrink-0"
        >
          <X className="w-3.5 h-3.5" />
        </button>
      )}
    </div>
  );
}

/**
 * Reusable Toast renderer — clean neutral frosted surface with semantic jewel/ring icon & pulse animation.
 */
export function AegisToastCard({
  item,
  onDismiss,
  preview = false,
  progressRef,
}: {
  item: AegisToastItem;
  onDismiss?: (id: string) => void;
  preview?: boolean;
  progressRef?: React.RefObject<HTMLDivElement | null>;
}) {
  const prefersReducedMotion = useReducedMotion();
  const meta = TONE_META[item.tone];
  const Icon = meta.icon;

  const iconPop =
    preview || prefersReducedMotion
      ? {}
      : {
          initial: { scale: 0.4, rotate: -20, opacity: 0 },
          animate: { scale: 1, rotate: 0, opacity: 1 },
          transition: { type: 'spring' as const, stiffness: 540, damping: 18, delay: 0.06 },
        };

  const pulseHalo =
    !preview && !prefersReducedMotion ? (
      <>
        <motion.span
          aria-hidden="true"
          initial={{ scale: 0.9, opacity: 0.65 }}
          animate={{ scale: 2.05, opacity: 0 }}
          transition={{ duration: 0.95, delay: 0.08, ease: 'easeOut' }}
          className={`pointer-events-none absolute inset-0 rounded-full ${meta.pulseBg}`}
        />
        <motion.span
          aria-hidden="true"
          initial={{ scale: 1, opacity: 0 }}
          animate={{ scale: [1, 1.5, 1], opacity: [0.38, 0, 0.38] }}
          transition={{ duration: 2.2, delay: 0.6, repeat: Infinity, ease: 'easeInOut' }}
          className={`pointer-events-none absolute inset-0 rounded-full ${meta.pulseBg}`}
        />
      </>
    ) : null;

  const sheenOverlay =
    !preview && !prefersReducedMotion ? (
      <motion.span
        aria-hidden="true"
        initial={{ x: '-130%', opacity: 0.65 }}
        animate={{ x: '240%', opacity: 0 }}
        transition={{ duration: 0.85, delay: 0.1, ease: [0.22, 1, 0.36, 1] }}
        className="pointer-events-none absolute inset-y-0 w-16 -skew-x-12 bg-gradient-to-r from-transparent via-white/55 dark:via-white/15 to-transparent"
      />
    ) : null;

  // 套装 B：宝石渐变双行胶囊（与套装 A 同款 rounded-full 圆角 + 自适应宽度 + 最大宽度 360px）
  if (item.variant === 'aurora-pill-detail') {
    return (
      <div
        role="status"
        className={`pointer-events-auto relative overflow-hidden inline-flex items-center justify-between gap-2.5 w-auto max-w-[min(360px,100%)] rounded-full pl-3 pr-4 py-2 ${NEUTRAL_FROSTED_PILL}`}
      >
        {sheenOverlay}
        <div className="relative flex items-center gap-2.5 min-w-0">
          <motion.span
            {...iconPop}
            className={`relative w-7 h-7 rounded-full flex items-center justify-center shrink-0 text-white bg-gradient-to-b ${meta.jewelGradient} ${meta.jewelShadow}`}
          >
            {pulseHalo}
            <Icon className="relative w-3.5 h-3.5 stroke-[2.4]" />
          </motion.span>

          <div className="min-w-0">
            <p className="text-[13px] font-semibold text-slate-900 dark:text-white leading-snug truncate">
              {item.title}
            </p>
            {item.description && (
              <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400 leading-snug">
                {item.description}
              </p>
            )}
          </div>
        </div>

        {onDismiss && (
          <button
            type="button"
            onClick={() => onDismiss(item.id)}
            aria-label="关闭通知"
            className="relative -mr-1.5 p-1 rounded-full text-slate-400 hover:text-slate-700 dark:hover:text-white hover:bg-slate-100/80 dark:hover:bg-white/10 transition-colors shrink-0"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        )}
      </div>
    );
  }

  // 套装 C：极简微光胶囊（无彩色背景与彩色外框）
  if (item.variant === 'capsule') {
    return (
      <div
        role="status"
        className={`pointer-events-auto relative overflow-hidden inline-flex items-center gap-2.5 pl-2 pr-3 py-1.5 rounded-full max-w-full ${NEUTRAL_FROSTED_PILL}`}
      >
        {sheenOverlay}
        <motion.span
          {...iconPop}
          className={`relative w-6 h-6 rounded-full flex items-center justify-center shrink-0 ${meta.iconSoftBg} ${meta.iconSoftRing}`}
        >
          {pulseHalo}
          <Icon className={`relative w-3.5 h-3.5 stroke-[2.3] ${meta.iconSoftText}`} />
        </motion.span>

        <span className="relative text-[13px] font-medium text-slate-800 dark:text-slate-100 truncate">
          {item.title}
        </span>

        {onDismiss && (
          <button
            type="button"
            onClick={() => onDismiss(item.id)}
            aria-label="关闭通知"
            className="relative -mr-1 p-1 rounded-full text-slate-400 hover:text-slate-700 dark:hover:text-white hover:bg-slate-100/80 dark:hover:bg-white/10 transition-colors shrink-0"
          >
            <X className="w-3 h-3" />
          </button>
        )}
      </div>
    );
  }

  // 套装 D：微光倒计时双行卡（柔光描边圆标 + 11px 描述小文字 + 底部流光倒计时细线）
  if (item.variant === 'aurora-glass') {
    return (
      <div
        role="status"
        className={`pointer-events-auto relative w-full rounded-2xl overflow-hidden ${NEUTRAL_FROSTED_CARD}`}
      >
        {sheenOverlay}
        <div className="relative px-3.5 py-2.5 flex items-start justify-between gap-2.5">
          <div className="flex items-start gap-2.5 min-w-0 flex-1">
            <motion.span
              {...iconPop}
              className={`relative w-6 h-6 rounded-full flex items-center justify-center shrink-0 mt-0.5 ${meta.iconSoftBg} ${meta.iconSoftRing}`}
            >
              {pulseHalo}
              <Icon className={`relative w-3.5 h-3.5 stroke-[2.3] ${meta.iconSoftText}`} />
            </motion.span>

            <div className="min-w-0 flex-1">
              <p className="text-[13px] font-semibold text-slate-900 dark:text-white leading-snug">
                {item.title}
              </p>
              {item.description && (
                <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                  {item.description}
                </p>
              )}
            </div>
          </div>

          {onDismiss && (
            <button
              type="button"
              onClick={() => onDismiss(item.id)}
              aria-label="关闭通知"
              className="p-1 rounded-full text-slate-400 hover:text-slate-700 dark:hover:text-white hover:bg-slate-100/80 dark:hover:bg-white/10 transition-colors shrink-0"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        {/* 底部流光倒计时细线 */}
        <div className="relative h-[2px] w-full bg-slate-100/80 dark:bg-white/[0.05] overflow-hidden">
          <div
            ref={progressRef}
            className={`h-full w-full origin-left bg-gradient-to-r ${meta.progressGradient} ${
              preview ? 'scale-x-75 opacity-80' : ''
            }`}
          />
        </div>
      </div>
    );
  }

  // 套装 A（首选推荐）：极光宝石胶囊（单行）
  return (
    <div
      role="status"
      className={`pointer-events-auto relative overflow-hidden inline-flex items-center gap-2.5 pl-1.5 pr-3.5 py-1.5 rounded-full max-w-full ${NEUTRAL_FROSTED_PILL}`}
    >
      {sheenOverlay}
      <motion.span
        {...iconPop}
        className={`relative w-6 h-6 rounded-full flex items-center justify-center shrink-0 text-white bg-gradient-to-b ${meta.jewelGradient} ${meta.jewelShadow}`}
      >
        {pulseHalo}
        <Icon className="relative w-3.5 h-3.5 stroke-[2.4]" />
      </motion.span>

      <span className="relative text-[13px] font-medium text-slate-800 dark:text-slate-100 truncate">
        {item.title}
      </span>

      {onDismiss && (
        <button
          type="button"
          onClick={() => onDismiss(item.id)}
          aria-label="关闭通知"
          className="relative -mr-1.5 p-1 rounded-full text-slate-400 hover:text-slate-700 dark:hover:text-white hover:bg-slate-100/80 dark:hover:bg-white/10 transition-colors shrink-0"
        >
          <X className="w-3 h-3" />
        </button>
      )}
    </div>
  );
}

/**
 * Animated Top-Right Toast item wrapper with hover-to-pause timer and synchronized progress bar.
 */
function AnimatedTopRightToast({
  item,
  onDismiss,
}: {
  item: AegisToastItem;
  onDismiss: (id: string) => void;
}) {
  const prefersReducedMotion = useReducedMotion();
  const duration = item.duration ?? 3600;
  const [paused, setPaused] = useState(false);
  const progressRef = useRef<HTMLDivElement>(null);
  const remainingRef = useRef<number>(duration);
  const lastTickRef = useRef<number | null>(null);
  const onDismissRef = useRef(onDismiss);
  onDismissRef.current = onDismiss;

  useEffect(() => {
    if (paused) {
      lastTickRef.current = null;
      return;
    }

    let rafId = 0;
    const step = (now: number) => {
      if (lastTickRef.current === null) {
        lastTickRef.current = now;
      }
      const delta = now - lastTickRef.current;
      lastTickRef.current = now;
      remainingRef.current = Math.max(0, remainingRef.current - delta);

      const ratio = duration > 0 ? remainingRef.current / duration : 0;
      if (progressRef.current) {
        progressRef.current.style.transform = `scaleX(${ratio})`;
      }

      if (remainingRef.current <= 0) {
        onDismissRef.current(item.id);
        return;
      }
      rafId = requestAnimationFrame(step);
    };

    rafId = requestAnimationFrame(step);
    return () => cancelAnimationFrame(rafId);
  }, [paused, duration, item.id]);

  const isCard = item.variant === 'aurora-glass';

  return (
    <motion.div
      layout="position"
      initial={
        prefersReducedMotion
          ? false
          : { opacity: 0, x: 64, y: -10, scale: 0.88, filter: 'blur(6px)' }
      }
      animate={{ opacity: 1, x: 0, y: 0, scale: 1, filter: 'blur(0px)' }}
      exit={
        prefersReducedMotion
          ? undefined
          : {
              opacity: 0,
              x: 56,
              scale: 0.88,
              filter: 'blur(4px)',
              transition: { duration: 0.2, ease: [0.32, 0.72, 0, 1] },
            }
      }
      transition={{
        layout: { type: 'spring', stiffness: 460, damping: 32, mass: 0.82 },
        type: 'spring',
        stiffness: 390,
        damping: 24,
        mass: 0.78,
      }}
      whileHover={prefersReducedMotion ? undefined : { y: -2, scale: 1.015 }}
      whileTap={prefersReducedMotion ? undefined : { scale: 0.985 }}
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
      className={isCard ? 'w-full' : 'w-auto max-w-full'}
    >
      <AegisToastCard
        item={item}
        onDismiss={onDismiss}
        progressRef={progressRef}
      />
    </motion.div>
  );
}

/**
 * Global Top-Right Toast Viewport.
 * Anchored in the top-right corner with spring stacking & smooth blur-pop transitions.
 */
export function AegisToastViewport({
  toasts,
  onDismiss,
}: {
  toasts: AegisToastItem[];
  onDismiss: (id: string) => void;
}) {
  return (
    <div
      aria-live="polite"
      className="pointer-events-none fixed top-5 right-5 z-[1100] flex flex-col items-end gap-2.5 w-[calc(100vw-2.5rem)] max-w-[360px]"
    >
      <AnimatePresence mode="popLayout" initial={false}>
        {toasts.map((item) => (
          <AnimatedTopRightToast
            key={item.id}
            item={item}
            onDismiss={onDismiss}
          />
        ))}
      </AnimatePresence>
    </div>
  );
}
