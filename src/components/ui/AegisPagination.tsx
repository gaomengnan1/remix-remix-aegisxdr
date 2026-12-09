import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  ArrowLeft,
  ArrowRight,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight,
  Loader2,
} from 'lucide-react';

export type AegisPaginationVariant =
  | 'capsule'
  | 'capsule-bar'
  | 'minimal'
  | 'compact'
  | 'stepper-card'
  | 'load-more';

interface AegisPaginationProps {
  currentPage: number;
  totalPages: number;
  totalItems?: number;
  pageSize?: number;
  pageSizeOptions?: number[];
  loadedCount?: number;
  loadingMore?: boolean;
  onPageChange: (page: number) => void;
  onPageSizeChange?: (size: number) => void;
  onLoadMore?: () => void;
  variant?: AegisPaginationVariant;
  className?: string;
}

function getVisiblePages(current: number, total: number): (number | 'ellipsis')[] {
  if (total <= 7) {
    return Array.from({ length: total }, (_, i) => i + 1);
  }
  const pages: (number | 'ellipsis')[] = [1];
  const start = Math.max(2, current - 1);
  const end = Math.min(total - 1, current + 1);

  if (start > 2) pages.push('ellipsis');
  for (let p = start; p <= end; p++) pages.push(p);
  if (end < total - 1) pages.push('ellipsis');
  pages.push(total);
  return pages;
}

export function AegisPagination({
  currentPage,
  totalPages,
  totalItems,
  pageSize = 10,
  pageSizeOptions = [10, 20, 50, 100],
  loadedCount = 40,
  loadingMore = false,
  onPageChange,
  onPageSizeChange,
  onLoadMore,
  variant = 'capsule',
  className = '',
}: AegisPaginationProps) {
  const [jumpValue, setJumpValue] = useState('');
  const [sizeMenuOpen, setSizeMenuOpen] = useState(false);
  const [sizeMenuPos, setSizeMenuPos] = useState<{ top: number; left: number; openUp: boolean }>({
    top: 0,
    left: 0,
    openUp: false,
  });
  const sizeBtnRef = useRef<HTMLButtonElement>(null);
  const sizeMenuRef = useRef<HTMLDivElement>(null);

  const pages = useMemo(() => getVisiblePages(currentPage, totalPages), [currentPage, totalPages]);

  const goTo = (page: number) => {
    const clamped = Math.max(1, Math.min(totalPages, page));
    if (clamped !== currentPage) onPageChange(clamped);
  };

  useEffect(() => {
    if (!sizeMenuOpen) return;

    const updatePos = () => {
      const btn = sizeBtnRef.current;
      if (!btn) return;
      const rect = btn.getBoundingClientRect();
      const menuWidth = 112;
      const estHeight = pageSizeOptions.length * 32 + 16;
      const openUp =
        window.innerHeight - rect.bottom < estHeight + 12 && rect.top > estHeight;
      setSizeMenuPos({
        top: openUp ? rect.top - 6 : rect.bottom + 6,
        left: Math.max(12, Math.min(rect.right - menuWidth, window.innerWidth - menuWidth - 12)),
        openUp,
      });
    };

    updatePos();

    const handleOutside = (e: MouseEvent) => {
      const target = e.target as Node;
      if (sizeBtnRef.current?.contains(target) || sizeMenuRef.current?.contains(target)) {
        return;
      }
      setSizeMenuOpen(false);
    };
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setSizeMenuOpen(false);
    };
    const handleScroll = () => setSizeMenuOpen(false);

    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleEsc);
    window.addEventListener('scroll', handleScroll, true);
    window.addEventListener('resize', updatePos);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleEsc);
      window.removeEventListener('scroll', handleScroll, true);
      window.removeEventListener('resize', updatePos);
    };
  }, [sizeMenuOpen, pageSizeOptions.length]);

  if (variant === 'capsule-bar') {
    const totalCount = typeof totalItems === 'number' ? totalItems : totalPages * pageSize;
    const capsuleSurfaceClass =
      'bg-white/82 dark:bg-slate-900/80 backdrop-blur-xl border border-slate-200/90 dark:border-white/10 shadow-[inset_0_1px_0_rgba(255,255,255,0.9),0_8px_20px_-8px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.08),0_10px_24px_-8px_rgba(2,6,23,0.65)]';

    return (
      <nav
        aria-label="极光胶囊长条分页"
        className={`w-full flex flex-wrap items-center justify-between gap-3 px-3.5 sm:pl-4 sm:pr-1.5 py-1.5 rounded-2xl sm:rounded-full bg-white/82 dark:bg-[#172136]/82 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.10] shadow-[inset_0_1px_0_rgba(255,255,255,0.9),0_8px_20px_-8px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.09),0_10px_24px_-8px_rgba(2,6,23,0.65)] ${className}`}
      >
        {/* 左侧：总条数 */}
        <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
          <span>
            共{' '}
            <strong className="font-mono font-semibold text-slate-900 dark:text-slate-100">
              {totalCount}
            </strong>{' '}
            条
          </span>
          <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
            ·
          </span>
          <span className="font-mono text-xs text-slate-400 dark:text-slate-500">
            第 {currentPage}/{totalPages} 页
          </span>
        </div>

        {/* 右侧：每页条数选择胶囊 + 极光分页胶囊 */}
        <div className="flex flex-wrap items-center gap-2.5">
          {onPageSizeChange && (
            <>
              <button
                ref={sizeBtnRef}
                type="button"
                aria-haspopup="listbox"
                aria-expanded={sizeMenuOpen}
                aria-label="选择每页条数"
                onClick={() => setSizeMenuOpen((v) => !v)}
                className={`h-[38px] px-3.5 rounded-full inline-flex items-center gap-1.5 text-xs font-mono tabular-nums whitespace-nowrap shrink-0 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${capsuleSurfaceClass} ${
                  sizeMenuOpen
                    ? 'border-violet-400/80 dark:border-violet-400/60 text-violet-700 dark:text-violet-300'
                    : 'text-slate-700 dark:text-slate-200 hover:text-violet-700 dark:hover:text-white hover:border-violet-300/80 dark:hover:border-white/20'
                }`}
              >
                <span>{pageSize} 条/页</span>
                <ChevronDown
                  className={`w-3 h-3 text-slate-400 transition-transform duration-150 ${
                    sizeMenuOpen ? 'rotate-180 text-violet-500' : ''
                  }`}
                />
              </button>

              {typeof document !== 'undefined' &&
                sizeMenuOpen &&
                createPortal(
                  <div
                    ref={sizeMenuRef}
                    role="listbox"
                    style={{
                      position: 'fixed',
                      top: sizeMenuPos.top,
                      left: sizeMenuPos.left,
                      transform: sizeMenuPos.openUp ? 'translateY(-100%)' : undefined,
                    }}
                    className="w-28 rounded-2xl bg-white/95 dark:bg-slate-900/95 backdrop-blur-xl border border-slate-200/90 dark:border-white/10 shadow-[inset_0_1px_0_rgba(255,255,255,0.9),0_16px_38px_-12px_rgba(15,23,42,0.18)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.08),0_20px_44px_-12px_rgba(0,0,0,0.82)] p-1.5 z-50 space-y-0.5"
                  >
                    {pageSizeOptions.map((size) => {
                      const active = size === pageSize;
                      return (
                        <button
                          key={size}
                          type="button"
                          role="option"
                          aria-selected={active}
                          onClick={() => {
                            setSizeMenuOpen(false);
                            onPageSizeChange(size);
                          }}
                          className={`w-full flex items-center justify-between px-2.5 py-1.5 rounded-xl font-mono text-xs tabular-nums transition-colors ${
                            active
                              ? 'bg-violet-500/12 text-violet-700 dark:text-violet-300 font-semibold'
                              : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100/90 dark:hover:bg-white/[0.07]'
                          }`}
                        >
                          <span>{size} 条/页</span>
                          {active && <Check className="w-3 h-3 text-violet-600 dark:text-violet-400" />}
                        </button>
                      );
                    })}
                  </div>,
                  document.body
                )}
            </>
          )}

          {/* 极光胶囊分页主体（与 Capsule 样式一致，增加第一页与最后一页双箭头图标按钮） */}
          <div className={`inline-flex items-center gap-1 p-1 rounded-full ${capsuleSurfaceClass}`}>
            <button
              type="button"
              disabled={currentPage <= 1}
              onClick={() => goTo(1)}
              aria-label="第一页"
              title="第一页"
              className="w-7 h-7 rounded-full flex items-center justify-center text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-white/10 disabled:opacity-35 disabled:pointer-events-none transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60"
            >
              <ChevronsLeft className="w-3.5 h-3.5" />
            </button>

            <button
              type="button"
              disabled={currentPage <= 1}
              onClick={() => goTo(currentPage - 1)}
              aria-label="上一页"
              title="上一页"
              className="w-7 h-7 rounded-full flex items-center justify-center text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-white/10 disabled:opacity-35 disabled:pointer-events-none transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
            </button>

            {pages.map((p, idx) =>
              p === 'ellipsis' ? (
                <span
                  key={`eb-${idx}`}
                  className="w-7 text-center text-xs font-mono text-slate-400 dark:text-slate-500 select-none"
                >
                  ···
                </span>
              ) : (
                <button
                  key={p}
                  type="button"
                  onClick={() => goTo(p)}
                  aria-current={p === currentPage ? 'page' : undefined}
                  className={`w-7 h-7 rounded-full font-mono text-xs tabular-nums transition-all flex items-center justify-center focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60 ${
                    p === currentPage
                      ? 'bg-gradient-to-b from-violet-500 to-violet-700 text-white font-semibold shadow-[inset_0_1px_0_rgba(255,255,255,0.35),0_4px_12px_-2px_rgba(124,58,237,0.5)]'
                      : 'text-slate-600 dark:text-slate-300 hover:text-violet-700 dark:hover:text-white hover:bg-violet-500/10 dark:hover:bg-white/10'
                  }`}
                >
                  {p}
                </button>
              )
            )}

            <button
              type="button"
              disabled={currentPage >= totalPages}
              onClick={() => goTo(currentPage + 1)}
              aria-label="下一页"
              title="下一页"
              className="w-7 h-7 rounded-full flex items-center justify-center text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-white/10 disabled:opacity-35 disabled:pointer-events-none transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60"
            >
              <ChevronRight className="w-3.5 h-3.5" />
            </button>

            <button
              type="button"
              disabled={currentPage >= totalPages}
              onClick={() => goTo(totalPages)}
              aria-label="最后一页"
              title="最后一页"
              className="w-7 h-7 rounded-full flex items-center justify-center text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-white/10 disabled:opacity-35 disabled:pointer-events-none transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-500/60"
            >
              <ChevronsRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </nav>
    );
  }

  if (variant === 'load-more') {
    const total = totalItems || 240;
    const pct = Math.min(100, Math.round((loadedCount / total) * 100));
    const finished = loadedCount >= total;

    return (
      <div
        className={`flex flex-col items-center gap-3 py-4 px-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 ${className}`}
      >
        <div className="w-full max-w-xs space-y-1.5">
          <div className="flex items-center justify-between text-xs font-mono text-slate-500 dark:text-slate-400 tabular-nums">
            <span>
              已展示 {loadedCount} / {total} 条记录
            </span>
            <span>{pct}%</span>
          </div>
          <div className="h-1.5 w-full rounded-full bg-slate-200/80 dark:bg-slate-800 overflow-hidden">
            <div
              className="h-full rounded-full bg-gradient-to-r from-violet-500 to-purple-500 transition-all duration-300"
              style={{ width: `${pct}%` }}
            />
          </div>
        </div>

        <button
          type="button"
          disabled={finished || loadingMore}
          onClick={onLoadMore}
          className="inline-flex items-center gap-2 px-4 py-1.5 rounded-full bg-white dark:bg-white/[0.06] hover:bg-violet-500/[0.08] dark:hover:bg-white/[0.12] border border-slate-200/90 dark:border-white/12 text-xs font-medium text-slate-700 dark:text-slate-200 disabled:opacity-45 transition-all"
        >
          {loadingMore && <Loader2 className="w-3.5 h-3.5 animate-spin text-violet-500" />}
          <span>{finished ? '已加载全部记录' : loadingMore ? '正在拉取下一批...' : '加载更多数据 (+20)'}</span>
        </button>
      </div>
    );
  }

  if (variant === 'stepper-card') {
    const startIdx = (currentPage - 1) * pageSize + 1;
    const endIdx = Math.min(totalItems || totalPages * pageSize, currentPage * pageSize);
    const total = totalItems || totalPages * pageSize;

    return (
      <nav
        aria-label="分页导航"
        className={`flex items-center justify-between gap-4 p-2 rounded-2xl bg-white/80 dark:bg-slate-900/75 border border-slate-200/85 dark:border-white/10 shadow-xs ${className}`}
      >
        <button
          type="button"
          disabled={currentPage <= 1}
          onClick={() => goTo(currentPage - 1)}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-white/[0.04] hover:bg-violet-500/10 border border-slate-200/80 dark:border-white/10 text-xs font-medium text-slate-700 dark:text-slate-200 disabled:opacity-35 transition-colors"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>上一页</span>
        </button>

        <div className="text-center">
          <p className="font-mono text-xs font-semibold text-slate-900 dark:text-white tabular-nums">
            第 {startIdx}–{endIdx} 条 <span className="text-slate-400 font-normal">/ 共 {total} 条</span>
          </p>
          <p className="text-xs font-mono text-slate-400 dark:text-slate-500 tabular-nums mt-0.5">
            页码 {currentPage} of {totalPages}
          </p>
        </div>

        <button
          type="button"
          disabled={currentPage >= totalPages}
          onClick={() => goTo(currentPage + 1)}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-xl bg-slate-50 dark:bg-white/[0.04] hover:bg-violet-500/10 border border-slate-200/80 dark:border-white/10 text-xs font-medium text-slate-700 dark:text-slate-200 disabled:opacity-35 transition-colors"
        >
          <span>下一页</span>
          <ArrowRight className="w-3.5 h-3.5" />
        </button>
      </nav>
    );
  }

  if (variant === 'minimal') {
    return (
      <nav
        aria-label="分页导航"
        className={`flex flex-wrap items-center justify-between gap-x-4 gap-y-2 py-1.5 ${className}`}
      >
        {typeof totalItems === 'number' && (
          <span className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums whitespace-nowrap">
            共 {totalItems} 条 · 第 {currentPage}/{totalPages} 页
          </span>
        )}
        <div className="inline-flex items-center gap-1 whitespace-nowrap">
          <button
            type="button"
            disabled={currentPage <= 1}
            onClick={() => goTo(currentPage - 1)}
            aria-label="上一页"
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-xs text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-35 transition-colors whitespace-nowrap"
          >
            <ChevronLeft className="w-3.5 h-3.5" />
            <span>上一页</span>
          </button>

          {pages.map((p, idx) =>
            p === 'ellipsis' ? (
              <span
                key={`e-${idx}`}
                className="px-2 text-xs font-mono text-slate-400 dark:text-slate-600 select-none"
              >
                ···
              </span>
            ) : (
              <button
                key={p}
                type="button"
                onClick={() => goTo(p)}
                aria-current={p === currentPage ? 'page' : undefined}
                className={`relative px-2.5 py-1.5 text-xs font-mono tabular-nums transition-colors ${
                  p === currentPage
                    ? 'text-violet-700 dark:text-violet-300 font-semibold'
                    : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                }`}
              >
                {p}
                {p === currentPage && (
                  <span className="absolute inset-x-1.5 bottom-0 h-0.5 rounded-full bg-violet-600 dark:bg-violet-400 shadow-[0_0_8px_rgba(139,92,246,0.55)]" />
                )}
              </button>
            )
          )}

          <button
            type="button"
            disabled={currentPage >= totalPages}
            onClick={() => goTo(currentPage + 1)}
            aria-label="下一页"
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-35 transition-colors"
          >
            <span>下一页</span>
            <ChevronRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </nav>
    );
  }

  if (variant === 'compact') {
    const handleJumpSubmit = (e: React.FormEvent) => {
      e.preventDefault();
      const parsed = Number(jumpValue);
      if (!Number.isNaN(parsed) && parsed >= 1) {
        goTo(parsed);
        setJumpValue('');
      }
    };

    return (
      <nav
        aria-label="分页导航"
        className={`flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 rounded-xl bg-white dark:bg-slate-900/85 border border-slate-200/90 dark:border-slate-800 ${className}`}
      >
        <div className="flex items-center gap-3 text-xs text-slate-500 dark:text-slate-400">
          {typeof totalItems === 'number' && (
            <span className="font-mono tabular-nums">共 {totalItems} 条记录</span>
          )}
          {onPageSizeChange && (
            <select
              value={pageSize}
              onChange={(e) => onPageSizeChange(Number(e.target.value))}
              aria-label="每页条数"
              className="px-2 py-1 rounded-lg bg-slate-50 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 font-mono text-xs text-slate-700 dark:text-slate-200 focus:outline-none focus:ring-2 focus:ring-violet-500/30"
            >
              {[10, 20, 50, 100].map((s) => (
                <option key={s} value={s}>
                  {s} 条/页
                </option>
              ))}
            </select>
          )}
        </div>

        <div className="flex items-center gap-2">
          <div className="inline-flex items-center rounded-lg border border-slate-200 dark:border-slate-700 overflow-hidden divide-x divide-slate-200 dark:divide-slate-700">
            <button
              type="button"
              disabled={currentPage <= 1}
              onClick={() => goTo(1)}
              aria-label="首页"
              className="p-1.5 text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-35 transition-colors"
            >
              <ChevronsLeft className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              disabled={currentPage <= 1}
              onClick={() => goTo(currentPage - 1)}
              aria-label="上一页"
              className="p-1.5 text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-35 transition-colors"
            >
              <ChevronLeft className="w-3.5 h-3.5" />
            </button>
            <span className="px-3 py-1 font-mono text-xs tabular-nums text-slate-800 dark:text-slate-200 bg-slate-50/70 dark:bg-slate-800/50">
              {currentPage} / {totalPages}
            </span>
            <button
              type="button"
              disabled={currentPage >= totalPages}
              onClick={() => goTo(currentPage + 1)}
              aria-label="下一页"
              className="p-1.5 text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-35 transition-colors"
            >
              <ChevronRight className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              disabled={currentPage >= totalPages}
              onClick={() => goTo(totalPages)}
              aria-label="末页"
              className="p-1.5 text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 disabled:opacity-35 transition-colors"
            >
              <ChevronsRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <form onSubmit={handleJumpSubmit} className="inline-flex items-center gap-1.5">
            <span className="text-xs text-slate-400 dark:text-slate-500">跳至</span>
            <input
              type="text"
              inputMode="numeric"
              value={jumpValue}
              onChange={(e) => setJumpValue(e.target.value.replace(/\D/g, ''))}
              placeholder={String(currentPage)}
              aria-label="跳转页码"
              className="w-11 px-2 py-1 rounded-lg bg-slate-50 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-center font-mono text-xs tabular-nums text-slate-800 dark:text-slate-100 focus:outline-none focus:border-violet-500"
            />
          </form>
        </div>
      </nav>
    );
  }

  // Default: capsule
  return (
    <nav
      aria-label="分页导航"
      className={`inline-flex items-center gap-1 p-1 rounded-full bg-white/82 dark:bg-slate-900/80 backdrop-blur-xl border border-slate-200/90 dark:border-white/10 shadow-[inset_0_1px_0_rgba(255,255,255,0.9),0_8px_20px_-8px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.08),0_10px_24px_-8px_rgba(2,6,23,0.65)] ${className}`}
    >
      <button
        type="button"
        disabled={currentPage <= 1}
        onClick={() => goTo(currentPage - 1)}
        aria-label="上一页"
        className="w-7 h-7 rounded-full flex items-center justify-center text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-white/10 disabled:opacity-35 transition-colors"
      >
        <ChevronLeft className="w-3.5 h-3.5" />
      </button>

      {pages.map((p, idx) =>
        p === 'ellipsis' ? (
          <span
            key={`e-${idx}`}
            className="w-7 text-center text-xs font-mono text-slate-400 dark:text-slate-500 select-none"
          >
            ···
          </span>
        ) : (
          <button
            key={p}
            type="button"
            onClick={() => goTo(p)}
            aria-current={p === currentPage ? 'page' : undefined}
            className={`w-7 h-7 rounded-full font-mono text-xs tabular-nums transition-all flex items-center justify-center ${
              p === currentPage
                ? 'bg-gradient-to-b from-violet-500 to-violet-700 text-white font-semibold shadow-[inset_0_1px_0_rgba(255,255,255,0.35),0_4px_12px_-2px_rgba(124,58,237,0.5)]'
                : 'text-slate-600 dark:text-slate-300 hover:text-violet-700 dark:hover:text-white hover:bg-violet-500/10 dark:hover:bg-white/10'
            }`}
          >
            {p}
          </button>
        )
      )}

      <button
        type="button"
        disabled={currentPage >= totalPages}
        onClick={() => goTo(currentPage + 1)}
        aria-label="下一页"
        className="w-7 h-7 rounded-full flex items-center justify-center text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-white/10 disabled:opacity-35 transition-colors"
      >
        <ChevronRight className="w-3.5 h-3.5" />
      </button>
    </nav>
  );
}
