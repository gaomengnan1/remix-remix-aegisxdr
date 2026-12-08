import React, { useMemo } from 'react';
import { ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight } from 'lucide-react';
import { AegisSelect } from './AegisSelect';

export interface AegisPaginationProps {
  total: number;
  page: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  onPageSizeChange?: (size: number) => void;
  pageSizeOptions?: number[];
  className?: string;
}

/**
 * Unified Pagination aligned with frosted-pill visual reference:
 * - Left: "共 X 条 · 第 P/T 页"
 * - Right: pageSize selector + rounded capsule pager with circular active violet pill
 */
export function AegisPagination({
  total,
  page,
  pageSize,
  onPageChange,
  onPageSizeChange,
  pageSizeOptions = [10, 20, 50],
  className = '',
}: AegisPaginationProps) {
  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  const pageNumbers = useMemo(() => {
    const items: (number | 'ellipsis')[] = [];
    if (totalPages <= 7) {
      for (let i = 1; i <= totalPages; i++) items.push(i);
      return items;
    }
    items.push(1);
    if (page > 3) items.push('ellipsis');
    const start = Math.max(2, page - 1);
    const end = Math.min(totalPages - 1, page + 1);
    for (let i = start; i <= end; i++) items.push(i);
    if (page < totalPages - 2) items.push('ellipsis');
    items.push(totalPages);
    return items;
  }, [page, totalPages]);

  return (
    <div
      className={`flex flex-wrap items-center justify-between gap-3 text-[12px] ${className}`}
      aria-label="分页导航"
    >
      <div className="flex items-center gap-2.5">
        <span className="text-[var(--c-text-muted)] tabular-nums">
          共 <strong className="font-semibold text-[var(--c-text)]">{total}</strong> 条
          <span className="mx-1.5 opacity-45">·</span>
          第 <span className="font-mono font-medium text-[var(--c-text-secondary)]">{page}/{totalPages}</span> 页
        </span>
      </div>

      <div className="flex flex-wrap items-center gap-2.5">
        {onPageSizeChange && (
          <AegisSelect
            aria-label="每页条数"
            size="sm"
            value={String(pageSize)}
            onChange={(val) => onPageSizeChange(Number(val))}
            groupLabel="每页显示"
            options={pageSizeOptions.map((n) => ({ value: String(n), label: `${n} 条/页` }))}
            className="w-[104px]"
          />
        )}

        <div className="inline-flex items-center gap-0.5 rounded-full border border-[var(--c-border)] bg-[var(--c-bg-card)] px-1.5 py-1 shadow-[var(--shadow-sm)]">
          <button
            type="button"
            disabled={page <= 1}
            aria-label="第一页"
            onClick={() => onPageChange(1)}
            className="h-7 w-7 inline-flex items-center justify-center rounded-full text-[var(--c-text-muted)] hover:bg-[var(--c-bg-hover)] hover:text-[var(--c-text)] disabled:opacity-35 disabled:pointer-events-none transition-colors cursor-pointer"
          >
            <ChevronsLeft className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            disabled={page <= 1}
            aria-label="上一页"
            onClick={() => onPageChange(Math.max(1, page - 1))}
            className="h-7 w-7 inline-flex items-center justify-center rounded-full text-[var(--c-text-muted)] hover:bg-[var(--c-bg-hover)] hover:text-[var(--c-text)] disabled:opacity-35 disabled:pointer-events-none transition-colors cursor-pointer"
          >
            <ChevronLeft className="w-3.5 h-3.5" />
          </button>

          {pageNumbers.map((item, idx) =>
            item === 'ellipsis' ? (
              <span
                key={`el-${idx}`}
                className="h-7 w-6 inline-flex items-center justify-center text-[var(--c-text-muted)] select-none"
              >
                …
              </span>
            ) : (
              <button
                key={item}
                type="button"
                aria-current={page === item ? 'page' : undefined}
                onClick={() => onPageChange(item)}
                className={[
                  'h-7 min-w-[28px] px-1.5 inline-flex items-center justify-center rounded-full font-mono text-[12px] tabular-nums transition-all cursor-pointer',
                  page === item
                    ? 'bg-gradient-to-b from-[var(--accent3)] to-[var(--accent4)] text-white font-semibold shadow-sm'
                    : 'text-[var(--c-text-secondary)] hover:bg-[var(--c-bg-hover)] hover:text-[var(--c-text)]',
                ].join(' ')}
              >
                {item}
              </button>
            )
          )}

          <button
            type="button"
            disabled={page >= totalPages}
            aria-label="下一页"
            onClick={() => onPageChange(Math.min(totalPages, page + 1))}
            className="h-7 w-7 inline-flex items-center justify-center rounded-full text-[var(--c-text-muted)] hover:bg-[var(--c-bg-hover)] hover:text-[var(--c-text)] disabled:opacity-35 disabled:pointer-events-none transition-colors cursor-pointer"
          >
            <ChevronRight className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            disabled={page >= totalPages}
            aria-label="最后一页"
            onClick={() => onPageChange(totalPages)}
            className="h-7 w-7 inline-flex items-center justify-center rounded-full text-[var(--c-text-muted)] hover:bg-[var(--c-bg-hover)] hover:text-[var(--c-text)] disabled:opacity-35 disabled:pointer-events-none transition-colors cursor-pointer"
          >
            <ChevronsRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </div>
  );
}
