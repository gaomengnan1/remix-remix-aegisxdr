import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import { Check, ChevronRight, MoreHorizontal } from 'lucide-react';

export type AegisTableVariant = 'glass' | 'dense' | 'bordered' | 'expandable' | 'card-rows';
export type AegisTableRowLines = 1 | 2;

/**
 * 悬浮磨砂表格（glass）布局与操作列规范常量
 * - 表头固定高度：40px（h-10）
 * - 单行内容固定高度：48px（h-12）
 * - 双行内容固定高度：64px（h-16）
 * - 操作列规则：≤ 3 项以按钮平铺展示；> 3 项全部收起至悬浮菜单
 */
export const AEGIS_GLASS_TABLE_SPEC = {
  headerHeightPx: 40,
  singleLineHeightPx: 48,
  doubleLineHeightPx: 64,
  inlineActionMaxCount: 3,
} as const;

export interface AegisTableRowActionChild<T> {
  id: string;
  label: string;
  disabled?: boolean;
  /** 当前是否选中（二级菜单勾选态） */
  checked?: boolean | ((row: T) => boolean);
  onClick: (row: T) => void;
}

export interface AegisTableRowAction<T> {
  id: string;
  label: string;
  tone?: 'primary' | 'default' | 'danger';
  icon?: React.ReactNode;
  disabled?: boolean;
  hidden?: (row: T) => boolean;
  /** 有 children 时可不传；点击仅用于展开二级菜单 */
  onClick?: (row: T) => void;
  /** 二级操作菜单（如更改状态） */
  children?:
    | AegisTableRowActionChild<T>[]
    | ((row: T) => AegisTableRowActionChild<T>[]);
}

export interface AegisTableColumn<T> {
  key: string;
  header: string;
  align?: 'left' | 'right' | 'center';
  sortable?: boolean;
  widthClass?: string;
  columnClassName?: string;
  width?: string;
  render: (row: T) => React.ReactNode;
}

interface AegisTableProps<T> {
  columns: AegisTableColumn<T>[];
  data: T[];
  rowKey: (row: T) => string;
  variant?: AegisTableVariant;
  /** 悬浮磨砂模式固定行高：1 = 单行固定 48px，2 = 双行固定 64px */
  rowLines?: AegisTableRowLines;
  /** 高密工作台紧凑模式：缩减表头/行高与单元格横向留白 */
  compact?: boolean;
  /** 表格内置操作列定义；≤3 项以按钮平铺，>3 项全部收起 */
  rowActions?: AegisTableRowAction<T>[] | ((row: T) => AegisTableRowAction<T>[]);
  rowActionsHeader?: string;
  selectable?: boolean;
  selectedKeys?: string[];
  onToggleRow?: (key: string) => void;
  onToggleAll?: () => void;
  onRowClick?: (row: T) => void;
  activeRowKey?: string | null;
  renderExpanded?: (row: T) => React.ReactNode;
  sortKey?: string;
  sortOrder?: 'asc' | 'desc';
  onSort?: (key: string) => void;
  emptyText?: string;
  /** 占满父级剩余高度并在表内滚动（表头吸顶），用于一屏自适应页面 */
  fillHeight?: boolean;
  /** 可展开表格的初始展开行。传入空数组时默认全部收起。 */
  defaultExpandedKeys?: string[];
  /** 可选自定义行样式（如僵尸资产视觉区分） */
  rowClassName?: (row: T) => string;
  /** 可选行操作按钮中性色降权（避免和风险主色抢注意力） */
  rowActionsNeutral?: (row: T) => boolean;
  tableClassName?: string;
  className?: string;
}

function resolveCardRowTrack<T>(col: AegisTableColumn<T>, idx: number): string {
  if (col.width) return col.width;
  const k = col.key.toLowerCase();
  if (k === '__actions__' || k === 'actions') return 'minmax(112px, 1.05fr)';
  if (k === 'id' || k === 'code' || k === 'index') return 'minmax(76px, 0.7fr)';
  if (k === 'status' || k === 'state') return 'minmax(76px, 0.72fr)';
  if (k === 'severity' || k === 'level' || k === 'risk') return 'minmax(88px, 0.82fr)';
  if (col.align === 'right') return 'minmax(84px, 0.78fr)';
  if (col.sortable || idx === 1) return 'minmax(168px, 1.65fr)';
  return 'minmax(96px, 1fr)';
}

function TableSortIcon({
  active,
  order,
}: {
  active: boolean;
  order?: 'asc' | 'desc';
}) {
  const upActive = active && order === 'asc';
  const downActive = active && order === 'desc';

  return (
    <svg
      viewBox="0 0 10 14"
      fill="none"
      aria-hidden="true"
      className="w-2.5 h-3.5 shrink-0"
    >
      <path
        d="M5 2.1L7.8 5.3H2.2L5 2.1Z"
        fill="currentColor"
        stroke="currentColor"
        strokeWidth="0.9"
        strokeLinejoin="round"
        className={`transition-colors duration-150 ${
          upActive
            ? 'text-violet-600 dark:text-violet-400'
            : active
            ? 'text-slate-300/80 dark:text-slate-600/75'
            : 'text-slate-400/45 dark:text-slate-500/45 group-hover/sort:text-slate-500/85 dark:group-hover/sort:text-slate-400/85 group-focus-visible/sort:text-violet-500'
        }`}
      />
      <path
        d="M5 11.9L2.2 8.7H7.8L5 11.9Z"
        fill="currentColor"
        stroke="currentColor"
        strokeWidth="0.9"
        strokeLinejoin="round"
        className={`transition-colors duration-150 ${
          downActive
            ? 'text-violet-600 dark:text-violet-400'
            : active
            ? 'text-slate-300/80 dark:text-slate-600/75'
            : 'text-slate-400/45 dark:text-slate-500/45 group-hover/sort:text-slate-500/85 dark:group-hover/sort:text-slate-400/85 group-focus-visible/sort:text-violet-500'
        }`}
      />
    </svg>
  );
}

interface TableRowActionsCellProps<T> {
  row: T;
  actions: AegisTableRowAction<T>[];
  neutral?: boolean;
}

function resolveActionChildren<T>(
  act: AegisTableRowAction<T>,
  row: T
): AegisTableRowActionChild<T>[] {
  if (!act.children) return [];
  return typeof act.children === 'function' ? act.children(row) : act.children;
}

function TableRowActionsCell<T>({
  row,
  actions,
  neutral = false,
}: TableRowActionsCellProps<T>) {
  const prefersReducedMotion = useReducedMotion();
  const [open, setOpen] = useState(false);
  const [submenuId, setSubmenuId] = useState<string | null>(null);
  const [menuPos, setMenuPos] = useState<{
    top: number;
    left: number;
    openUp: boolean;
    openLeft: boolean;
  }>({
    top: 0,
    left: 0,
    openUp: false,
    openLeft: true,
  });
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const submenuRef = useRef<HTMLDivElement>(null);

  const visibleActions = useMemo(
    () => actions.filter((a) => !a.hidden?.(row)),
    [actions, row]
  );
  const hasNestedActions = visibleActions.some((a) => resolveActionChildren(a, row).length > 0);
  // 含二级菜单时强制收起，避免平铺无法承载子级
  const useCollapsedMenu =
    visibleActions.length > AEGIS_GLASS_TABLE_SPEC.inlineActionMaxCount || hasNestedActions;

  useEffect(() => {
    if (!open) {
      setSubmenuId(null);
      return;
    }

    const updatePosition = () => {
      const btn = triggerRef.current;
      if (!btn) return;
      const rect = btn.getBoundingClientRect();
      const menuWidth = 192;
      const submenuWidth = 168;
      const estMenuHeight = visibleActions.length * 36 + 44;
      const openUp =
        window.innerHeight - rect.bottom < estMenuHeight + 12 && rect.top > estMenuHeight;
      const preferredLeft = Math.max(
        12,
        Math.min(rect.right - menuWidth, window.innerWidth - menuWidth - 12)
      );
      // 优先把二级菜单开在左侧（靠近表格右缘时更稳妥）
      const openLeft = preferredLeft + menuWidth + submenuWidth + 8 > window.innerWidth
        ? true
        : preferredLeft > submenuWidth + 20;
      setMenuPos({
        top: openUp ? rect.top - 6 : rect.bottom + 6,
        left: preferredLeft,
        openUp,
        openLeft,
      });
    };

    updatePosition();

    const handleOutside = (e: MouseEvent) => {
      const target = e.target as Node;
      if (
        triggerRef.current?.contains(target) ||
        menuRef.current?.contains(target) ||
        submenuRef.current?.contains(target)
      ) {
        return;
      }
      setOpen(false);
      setSubmenuId(null);
    };
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (submenuId) {
          setSubmenuId(null);
          return;
        }
        setOpen(false);
      }
    };
    const handleScroll = () => {
      setOpen(false);
      setSubmenuId(null);
    };

    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleEsc);
    window.addEventListener('scroll', handleScroll, true);
    window.addEventListener('resize', updatePosition);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleEsc);
      window.removeEventListener('scroll', handleScroll, true);
      window.removeEventListener('resize', updatePosition);
    };
  }, [open, visibleActions.length, submenuId]);

  if (visibleActions.length === 0) {
    return <span className="text-xs text-slate-400 dark:text-slate-500">—</span>;
  }

  // 规范：操作不超过三个且无二级菜单时，统一以轻量按钮平铺展示
  if (!useCollapsedMenu) {
    return (
      <div
        className="inline-flex items-center justify-end gap-1.5 whitespace-nowrap"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={(e) => e.stopPropagation()}
      >
        {visibleActions.map((act) => {
          const toneClass = neutral
            ? 'bg-slate-100/80 dark:bg-white/[0.04] border border-slate-200/80 dark:border-white/[0.09] text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/[0.08] hover:text-slate-800 dark:hover:text-white'
            : act.tone === 'primary'
            ? 'bg-violet-600/[0.09] dark:bg-violet-500/[0.15] text-violet-700 dark:text-violet-300 border border-violet-500/20 dark:border-violet-400/25 hover:bg-violet-600/[0.15] dark:hover:bg-violet-500/[0.24] hover:border-violet-500/35'
            : act.tone === 'danger'
            ? 'bg-rose-500/[0.04] dark:bg-rose-500/[0.06] border border-rose-200/90 dark:border-rose-500/25 text-rose-600 dark:text-rose-400 hover:bg-rose-500/[0.10] dark:hover:bg-rose-500/[0.14] hover:border-rose-300 dark:hover:border-rose-400/40'
            : 'bg-white/80 dark:bg-white/[0.04] border border-slate-200/90 dark:border-white/[0.10] text-slate-700 dark:text-slate-200 hover:bg-white dark:hover:bg-white/[0.09] hover:border-slate-300 dark:hover:border-white/20';

          return (
            <button
              key={act.id}
              type="button"
              disabled={act.disabled}
              onClick={() => act.onClick?.(row)}
              className={`inline-flex items-center gap-1 h-[26px] px-2.5 rounded-lg text-xs font-medium transition-colors duration-150 focus-visible:outline-none focus-visible:border-violet-500 disabled:opacity-45 disabled:pointer-events-none ${toneClass}`}
            >
              {act.icon && <span className="w-3 h-3 shrink-0 flex items-center">{act.icon}</span>}
              <span>{act.label}</span>
            </button>
          );
        })}
      </div>
    );
  }

  // 规范：超过三个操作或含二级菜单时，全部收起展示
  const normalActions = visibleActions.filter((a) => a.tone !== 'danger');
  const dangerActions = visibleActions.filter((a) => a.tone === 'danger');
  const activeSubAction = submenuId
    ? visibleActions.find((a) => a.id === submenuId) ?? null
    : null;
  const submenuItems = activeSubAction ? resolveActionChildren(activeSubAction, row) : [];
  const submenuLeft = menuPos.openLeft
    ? menuPos.left - 168 - 6
    : menuPos.left + 192 + 6;

  const renderMenuItem = (act: AegisTableRowAction<T>) => {
    const children = resolveActionChildren(act, row);
    const hasChildren = children.length > 0;
    const isSubOpen = submenuId === act.id;
    const isPrimary = act.tone === 'primary';
    const isDanger = act.tone === 'danger';

    return (
      <button
        key={act.id}
        type="button"
        role="menuitem"
        aria-haspopup={hasChildren ? 'menu' : undefined}
        aria-expanded={hasChildren ? isSubOpen : undefined}
        disabled={act.disabled}
        onClick={() => {
          if (hasChildren) {
            setSubmenuId((prev) => (prev === act.id ? null : act.id));
            return;
          }
          setOpen(false);
          setSubmenuId(null);
          act.onClick?.(row);
        }}
        className={`w-full flex items-center gap-2.5 px-2.5 py-2 rounded-xl text-[13px] font-medium transition-colors duration-120 focus-visible:outline-none disabled:opacity-45 disabled:pointer-events-none ${
          isDanger
            ? 'text-rose-600 dark:text-rose-400 hover:bg-rose-500/[0.09] dark:hover:bg-rose-500/[0.14] focus-visible:bg-rose-500/[0.09]'
            : isSubOpen || isPrimary
            ? 'text-violet-700 dark:text-violet-300 bg-violet-500/[0.10] dark:bg-violet-500/[0.16]'
            : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100/90 dark:hover:bg-white/[0.07] focus-visible:bg-slate-100/90 dark:focus-visible:bg-white/[0.07]'
        }`}
      >
        {act.icon && (
          <span className="w-3.5 h-3.5 shrink-0 flex items-center justify-center opacity-80">
            {act.icon}
          </span>
        )}
        <span className="truncate flex-1 text-left">{act.label}</span>
        {hasChildren ? (
          <ChevronRight
            className={`w-3.5 h-3.5 shrink-0 opacity-70 transition-transform ${
              menuPos.openLeft ? 'rotate-180' : ''
            }`}
          />
        ) : null}
      </button>
    );
  };

  return (
    <div
      className="inline-flex items-center justify-end"
      onClick={(e) => e.stopPropagation()}
      onKeyDown={(e) => e.stopPropagation()}
    >
      <button
        ref={triggerRef}
        type="button"
        aria-expanded={open}
        aria-haspopup="menu"
        aria-label={`全部操作（${visibleActions.length} 项）`}
        onClick={() => setOpen((v) => !v)}
        className={`inline-flex items-center justify-center h-[26px] w-[26px] rounded-lg border text-xs font-medium transition-colors duration-150 focus-visible:outline-none focus-visible:border-violet-500 ${
          open
            ? 'border-violet-400/70 bg-violet-500/12 text-violet-700 dark:text-violet-300'
            : neutral
            ? 'border-slate-200/80 dark:border-white/[0.08] bg-slate-100/80 dark:bg-white/[0.03] text-slate-500 dark:text-slate-400 hover:border-slate-300 dark:hover:border-white/15 hover:text-slate-700 dark:hover:text-slate-200'
            : 'border-slate-200/90 dark:border-white/[0.10] bg-white/80 dark:bg-white/[0.04] text-slate-600 dark:text-slate-300 hover:border-slate-300 dark:hover:border-white/20 hover:text-slate-900 dark:hover:text-white'
        }`}
      >
        <MoreHorizontal className="w-3.5 h-3.5" />
      </button>

      {typeof document !== 'undefined' &&
        createPortal(
          <AnimatePresence>
            {open && (
              <>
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
                  transition={{ duration: 0.13 }}
                  style={{
                    position: 'fixed',
                    top: menuPos.top,
                    left: menuPos.left,
                    transform: menuPos.openUp ? 'translateY(-100%)' : undefined,
                  }}
                  className="w-48 rounded-2xl bg-white/95 dark:bg-[#162033]/96 backdrop-blur-2xl border border-slate-200/90 dark:border-white/[0.11] shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_16px_38px_-12px_rgba(15,23,42,0.18),0_4px_12px_-4px_rgba(15,23,42,0.06)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.10),0_20px_44px_-12px_rgba(0,0,0,0.82),0_4px_12px_-2px_rgba(0,0,0,0.45)] p-2 z-50 text-left"
                >
                  <div className="px-2.5 pt-0.5 pb-1.5 mb-1 border-b border-slate-200/65 dark:border-white/[0.06] flex items-center justify-between text-[11px] font-medium text-slate-400 dark:text-slate-500 select-none">
                    <span>可执行操作</span>
                    <span className="font-mono tabular-nums">{visibleActions.length} 项</span>
                  </div>

                  <div className="space-y-0.5">{normalActions.map(renderMenuItem)}</div>

                  {dangerActions.length > 0 && normalActions.length > 0 && (
                    <div className="my-1.5 mx-1 h-px bg-slate-200/70 dark:bg-white/[0.07]" />
                  )}

                  {dangerActions.length > 0 && (
                    <div className="space-y-0.5">{dangerActions.map(renderMenuItem)}</div>
                  )}
                </motion.div>

                {submenuItems.length > 0 && (
                  <motion.div
                    ref={submenuRef}
                    role="menu"
                    initial={
                      prefersReducedMotion
                        ? false
                        : {
                            opacity: 0,
                            x: menuPos.openLeft ? 6 : -6,
                            scale: 0.97,
                          }
                    }
                    animate={{ opacity: 1, x: 0, scale: 1 }}
                    exit={
                      prefersReducedMotion
                        ? undefined
                        : {
                            opacity: 0,
                            x: menuPos.openLeft ? 6 : -6,
                            scale: 0.97,
                          }
                    }
                    transition={{ duration: 0.12 }}
                    style={{
                      position: 'fixed',
                      top: menuPos.top,
                      left: Math.max(12, Math.min(submenuLeft, window.innerWidth - 180)),
                      transform: menuPos.openUp ? 'translateY(-100%)' : undefined,
                    }}
                    className="w-[168px] rounded-2xl bg-white/95 dark:bg-[#162033]/96 backdrop-blur-2xl border border-slate-200/90 dark:border-white/[0.11] shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_16px_38px_-12px_rgba(15,23,42,0.18)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.10),0_20px_44px_-12px_rgba(0,0,0,0.82)] p-1.5 z-[51] text-left"
                  >
                    <div className="space-y-0.5">
                      {submenuItems.map((child) => {
                        const checked =
                          typeof child.checked === 'function'
                            ? child.checked(row)
                            : Boolean(child.checked);
                        return (
                          <button
                            key={child.id}
                            type="button"
                            role="menuitemradio"
                            aria-checked={checked}
                            disabled={child.disabled}
                            onClick={() => {
                              setOpen(false);
                              setSubmenuId(null);
                              child.onClick(row);
                            }}
                            className={`w-full flex items-center gap-2 px-2.5 py-2 rounded-xl text-[13px] font-medium transition-colors duration-120 focus-visible:outline-none disabled:opacity-45 disabled:pointer-events-none ${
                              checked
                                ? 'text-violet-700 dark:text-violet-300 bg-violet-500/[0.10] dark:bg-violet-500/[0.16]'
                                : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100/90 dark:hover:bg-white/[0.07]'
                            }`}
                          >
                            <span className="truncate flex-1 text-left">{child.label}</span>
                            {checked ? (
                              <Check className="w-3.5 h-3.5 shrink-0 text-violet-600 dark:text-violet-300" />
                            ) : (
                              <span className="w-3.5 h-3.5 shrink-0" />
                            )}
                          </button>
                        );
                      })}
                    </div>
                  </motion.div>
                )}
              </>
            )}
          </AnimatePresence>,
          document.body
        )}
    </div>
  );
}

export function AegisTable<T>({
  columns,
  data,
  rowKey,
  variant = 'glass',
  rowLines = 1,
  compact = false,
  rowActions,
  rowActionsHeader = '操作',
  selectable = false,
  selectedKeys = [],
  onToggleRow,
  onToggleAll,
  onRowClick,
  activeRowKey,
  renderExpanded,
  sortKey,
  sortOrder,
  onSort,
  emptyText = '暂无数据',
  fillHeight = false,
  defaultExpandedKeys,
  rowClassName,
  rowActionsNeutral,
  tableClassName = '',
  className = '',
}: AegisTableProps<T>) {
  const prefersReducedMotion = useReducedMotion();
  const [expandedKeys, setExpandedKeys] = useState<string[]>(() =>
    defaultExpandedKeys !== undefined
      ? defaultExpandedKeys
      : data[0]
        ? [rowKey(data[0])]
        : []
  );

  const effectiveColumns = useMemo<AegisTableColumn<T>[]>(() => {
    if (!rowActions) return columns;
    const actionColumn: AegisTableColumn<T> = {
      key: '__actions__',
      header: rowActionsHeader,
      align: 'right',
      width: 'minmax(120px, 1.05fr)',
      widthClass: 'w-[1%] whitespace-nowrap pl-2 pr-3',
      columnClassName:
        'sticky right-0 z-[2] shadow-[-10px_0_14px_-12px_rgba(15,23,42,0.14)] dark:shadow-[-10px_0_16px_-12px_rgba(0,0,0,0.55)]',
      render: (row) => {
        const resolved = typeof rowActions === 'function' ? rowActions(row) : rowActions;
        return (
          <TableRowActionsCell
            row={row}
            actions={resolved}
            neutral={rowActionsNeutral?.(row) ?? false}
          />
        );
      },
    };
    return [...columns, actionColumn];
  }, [columns, rowActions, rowActionsHeader, rowActionsNeutral]);

  const allSelected = data.length > 0 && data.every((r) => selectedKeys.includes(rowKey(r)));
  const someSelected = data.some((r) => selectedKeys.includes(rowKey(r))) && !allSelected;
  const isExpandable = variant === 'expandable';
  const isCardRows = variant === 'card-rows';
  const isGlassFixed = variant === 'glass';
  const isGlassLike = variant === 'glass' || variant === 'expandable';

  const actionStickyBg = (opts: {
    isHeader?: boolean;
    isSelected?: boolean;
    isFocused?: boolean;
    isNeutral?: boolean;
  }) => {
    if (opts.isHeader) {
      if (isGlassLike) {
        return 'bg-slate-100/95 dark:bg-[#1a2438]/96 backdrop-blur-md';
      }
      if (variant === 'bordered') {
        return 'bg-slate-100/95 dark:bg-slate-800/95 backdrop-blur-md';
      }
      return 'bg-slate-50/95 dark:bg-[#090E1A]/96 backdrop-blur-md';
    }
    if (opts.isSelected) {
      return isGlassLike
        ? 'bg-violet-50/95 dark:bg-[#221F3A]/96 backdrop-blur-md'
        : 'bg-violet-50/95 dark:bg-violet-950/80 backdrop-blur-md';
    }
    if (opts.isFocused && isGlassLike) {
      return 'bg-violet-50/80 dark:bg-[#1E2440]/96 backdrop-blur-md';
    }
    if (opts.isNeutral && isGlassLike) {
      return 'bg-slate-100/92 dark:bg-[#1a2438]/94 backdrop-blur-md group-hover/row:bg-slate-200/75 dark:group-hover/row:bg-[#1e2940]/96';
    }
    if (isGlassLike) {
      return 'bg-white/94 dark:bg-[#172136]/96 backdrop-blur-md group-hover/row:bg-slate-50/95 dark:group-hover/row:bg-[#1a2438]/96';
    }
    if (variant === 'bordered') {
      return 'bg-white dark:bg-slate-900/95 backdrop-blur-md';
    }
    return 'bg-white dark:bg-[#0D1322]/96 backdrop-blur-md';
  };

  const toggleExpand = (key: string) => {
    setExpandedKeys((prev) =>
      prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key]
    );
  };

  if (isCardRows) {
    const gridTemplateColumns = effectiveColumns
      .map((col, idx) => resolveCardRowTrack(col, idx))
      .join(' ');

    return (
      <div className={`overflow-x-auto workspace-scroll ${className}`}>
        <div className="min-w-[680px] space-y-1.5">
          {/* Clean Architectural Open Header */}
          <div className="px-4 py-2 flex items-center gap-4 border-b border-slate-200/75 dark:border-white/[0.06] text-xs font-medium tracking-[0.02em] text-slate-500 dark:text-slate-400 select-none">
            {selectable && (
              <div className="w-4 shrink-0 flex items-center">
                <button
                  type="button"
                  aria-label={allSelected ? '取消全选' : '全选'}
                  onClick={onToggleAll}
                  className={`w-4 h-4 rounded-[5px] flex items-center justify-center border transition-colors duration-150 focus-visible:outline-none focus-visible:border-violet-500 dark:focus-visible:border-violet-400 ${
                    allSelected || someSelected
                      ? 'bg-violet-600 border-violet-600 text-white'
                      : 'border-slate-300 dark:border-slate-600/90 bg-white/80 dark:bg-[#141D2F] hover:border-slate-400 dark:hover:border-slate-500'
                  }`}
                >
                  {allSelected ? (
                    <Check className="w-2.5 h-2.5" />
                  ) : someSelected ? (
                    <span className="w-2 h-0.5 rounded-full bg-white" />
                  ) : null}
                </button>
              </div>
            )}
            <div
              className="flex-1 grid gap-4 items-center"
              style={{ gridTemplateColumns }}
            >
              {effectiveColumns.map((col) => {
                const alignClass =
                  col.align === 'right'
                    ? 'text-right justify-end'
                    : col.align === 'center'
                    ? 'text-center justify-center'
                    : 'text-left justify-start';
                const isSorted = sortKey === col.key;

                return (
                  <div
                    key={col.key}
                    className={`min-w-0 flex items-center ${alignClass} ${col.widthClass || ''}`}
                  >
                    {col.sortable && onSort ? (
                      <button
                        type="button"
                        onClick={() => onSort(col.key)}
                        className={`group/sort inline-flex items-center gap-1.5 py-0.5 transition-colors duration-150 focus-visible:outline-none focus-visible:text-violet-600 dark:focus-visible:text-violet-300 ${
                          isSorted
                            ? 'text-slate-900 dark:text-slate-100 font-semibold'
                            : 'hover:text-slate-800 dark:hover:text-slate-200'
                        }`}
                      >
                        <span className="truncate">{col.header}</span>
                        <TableSortIcon active={isSorted} order={sortOrder} />
                      </button>
                    ) : (
                      <span className="truncate">{col.header}</span>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Crisp Tactile Relief Row Cards (tight rhythm, shadow-free focus/hover) */}
          <div className="space-y-1.5 pt-0.5">
            {data.map((row) => {
              const key = rowKey(row);
              const isSelected = selectedKeys.includes(key);
              const isInteractive = Boolean(onRowClick);

              return (
                <div
                  key={key}
                  tabIndex={isInteractive ? 0 : undefined}
                  role={isInteractive ? 'button' : undefined}
                  aria-pressed={isInteractive && selectable ? isSelected : undefined}
                  onClick={() => onRowClick?.(row)}
                  onKeyDown={(e) => {
                    if (!isInteractive) return;
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      onRowClick?.(row);
                    }
                  }}
                  className={`group relative px-4 py-2.5 rounded-xl border transition-colors duration-150 flex items-center gap-4 focus-visible:outline-none ${
                    isInteractive ? 'cursor-pointer' : ''
                  } ${
                    isSelected
                      ? 'bg-violet-50/85 dark:bg-[#1C1A36] border-violet-400/75 dark:border-violet-400/50 shadow-[inset_0_1px_0_rgba(255,255,255,0.9)] dark:shadow-[inset_0_1px_0_rgba(196,181,253,0.16)] focus-visible:border-violet-600 dark:focus-visible:border-violet-300'
                      : 'bg-gradient-to-b from-white to-slate-50/80 dark:from-[#182236] dark:to-[#131B2C] border-slate-200/85 dark:border-white/[0.07] shadow-[inset_0_1px_0_rgba(255,255,255,0.96),inset_0_-1px_0_rgba(15,23,42,0.03)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.09),inset_0_-1px_0_rgba(0,0,0,0.4)] hover:from-white hover:to-white dark:hover:from-[#1D2840] dark:hover:to-[#172135] hover:border-slate-300/95 dark:hover:border-white/[0.15] focus-visible:border-violet-500/80 dark:focus-visible:border-violet-400/70 focus-visible:from-white focus-visible:to-white dark:focus-visible:from-[#1D2840] dark:focus-visible:to-[#172135]'
                  }`}
                >
                  {selectable && (
                    <div className="w-4 shrink-0 flex items-center" onClick={(e) => e.stopPropagation()}>
                      <button
                        type="button"
                        aria-label={`选择行 ${key}`}
                        onClick={() => onToggleRow?.(key)}
                        className={`w-4 h-4 rounded-[5px] flex items-center justify-center border transition-colors duration-150 focus-visible:outline-none focus-visible:border-violet-500 dark:focus-visible:border-violet-400 ${
                          isSelected
                            ? 'bg-violet-600 border-violet-600 text-white'
                            : 'border-slate-300 dark:border-slate-600/85 bg-white dark:bg-[#0F1729] group-hover:border-slate-400 dark:group-hover:border-slate-500'
                        }`}
                      >
                        {isSelected && <Check className="w-2.5 h-2.5" />}
                      </button>
                    </div>
                  )}
                  <div
                    className="flex-1 grid gap-4 items-center text-[13px] text-slate-700 dark:text-slate-300 tabular-nums"
                    style={{ gridTemplateColumns }}
                  >
                    {effectiveColumns.map((col) => (
                      <div
                        key={col.key}
                        className={`min-w-0 ${
                          col.align === 'right'
                            ? 'text-right'
                            : col.align === 'center'
                            ? 'text-center'
                            : 'text-left'
                        }`}
                      >
                        {col.render(row)}
                      </div>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>

          {data.length === 0 && (
            <div className="py-10 rounded-xl border border-slate-200/80 dark:border-white/[0.07] bg-white/75 dark:bg-[#141D2F]/80 text-center text-[13px] text-slate-400 dark:text-slate-500">
              {emptyText}
            </div>
          )}
        </div>
      </div>
    );
  }

  const wrapperClass = isGlassLike
    ? 'rounded-2xl bg-white/86 dark:bg-[#172136]/82 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.09] shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_8px_24px_-14px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.10),0_10px_28px_-16px_rgba(0,0,0,0.65)] overflow-hidden'
    : variant === 'bordered'
    ? 'rounded-xl bg-white dark:bg-slate-900/90 border border-slate-200 dark:border-slate-800 overflow-hidden'
    : 'rounded-xl bg-white dark:bg-[#0D1322] border border-slate-200/90 dark:border-slate-800/90 overflow-hidden';

  const theadRowClass = isGlassLike
    ? `${
        isGlassFixed ? (compact ? 'h-9 ' : 'h-10 ') : ''
      }border-b border-slate-200/80 dark:border-white/[0.07] ${
        fillHeight
          ? 'bg-slate-100/95 dark:bg-[#1a2438]/96 backdrop-blur-md'
          : 'bg-slate-100/55 dark:bg-white/[0.035]'
      } text-xs font-medium tracking-[0.015em] text-slate-500 dark:text-slate-400 select-none`
    : variant === 'bordered'
    ? 'border-b border-slate-200 dark:border-slate-800 bg-slate-100/80 dark:bg-slate-800/75 text-xs font-semibold text-slate-600 dark:text-slate-300'
    : 'border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#090E1A] text-xs font-mono text-slate-500 dark:text-slate-400';

  const headerPadding = isGlassFixed
    ? compact
      ? 'py-0 px-3 align-middle'
      : 'py-0 px-4 align-middle'
    : variant === 'dense'
    ? 'py-2 px-3'
    : variant === 'bordered'
    ? 'py-2.5 px-4'
    : 'py-2.5 px-4';

  const cellPadding = isGlassFixed
    ? compact
      ? 'py-0 px-3 align-middle'
      : 'py-0 px-4 align-middle'
    : variant === 'dense'
    ? 'py-2 px-3'
    : variant === 'bordered'
    ? 'py-3 px-4'
    : 'py-3 px-4';

  const fixedBodyRowHeight = isGlassFixed
    ? rowLines === 2
      ? 'h-16'
      : compact
      ? 'h-[39px]'
      : 'h-12'
    : '';

  const rowClass = (idx: number, isSelected: boolean, isFocused: boolean) => {
    const base = `${fixedBodyRowHeight} transition-colors duration-150 focus-visible:outline-none`;
    const interactive = onRowClick || isExpandable ? 'cursor-pointer' : '';
    const selectedStyle = isSelected
      ? isGlassLike
        ? 'bg-violet-500/[0.085] dark:bg-violet-500/[0.14] hover:bg-violet-500/[0.11] dark:hover:bg-violet-500/[0.18]'
        : 'bg-violet-500/[0.08] dark:bg-violet-500/[0.15]'
      : isFocused && isGlassLike
      ? 'bg-violet-500/[0.055] dark:bg-violet-500/[0.10] hover:bg-violet-500/[0.08] dark:hover:bg-violet-500/[0.13]'
      : variant === 'dense' && idx % 2 === 1
      ? 'bg-slate-50/60 dark:bg-white/[0.02] hover:bg-violet-500/[0.06] dark:hover:bg-violet-500/[0.09]'
      : isGlassLike
      ? 'hover:bg-slate-900/[0.025] dark:hover:bg-white/[0.04] focus-visible:bg-slate-900/[0.035] dark:focus-visible:bg-white/[0.05]'
      : 'hover:bg-violet-500/[0.035] dark:hover:bg-white/[0.035]';
    return `${base} ${interactive} ${selectedStyle}`;
  };

  return (
    <div
      className={`${wrapperClass} ${
        fillHeight ? 'flex min-h-0 flex-1 flex-col' : ''
      } ${className}`}
    >
      <div
        className={`workspace-scroll ${
          fillHeight ? 'min-h-0 flex-1 overflow-auto' : 'overflow-x-auto'
        }`}
      >
        <table className={`w-full text-left border-collapse ${tableClassName}`}>
          <thead className={fillHeight ? 'sticky top-0 z-10' : undefined}>
            <tr className={theadRowClass}>
              {isExpandable && <th className={`${headerPadding} w-10`} />}
              {selectable && (
                <th
                  className={`${headerPadding} w-10 ${
                    variant === 'bordered'
                      ? 'border-r border-slate-200/70 dark:border-slate-800'
                      : ''
                  }`}
                >
                  <button
                    type="button"
                    aria-label={allSelected ? '取消全选' : '全选'}
                    onClick={onToggleAll}
                    className={`w-4 h-4 rounded-[5px] flex items-center justify-center border transition-colors duration-150 focus-visible:outline-none focus-visible:border-violet-500 dark:focus-visible:border-violet-400 ${
                      allSelected || someSelected
                        ? 'bg-violet-600 border-violet-600 text-white'
                        : 'border-slate-300 dark:border-slate-600/90 bg-white/90 dark:bg-[#0F1729] hover:border-slate-400 dark:hover:border-slate-500'
                    }`}
                  >
                    {allSelected ? (
                      <Check className="w-2.5 h-2.5" />
                    ) : someSelected ? (
                      <span className="w-2 h-0.5 rounded-full bg-white" />
                    ) : null}
                  </button>
                </th>
              )}
              {effectiveColumns.map((col, colIdx) => {
                const alignClass =
                  col.align === 'right'
                    ? 'text-right'
                    : col.align === 'center'
                    ? 'text-center'
                    : 'text-left';
                const borderedCol =
                  variant === 'bordered' && colIdx < effectiveColumns.length - 1
                    ? 'border-r border-slate-200/60 dark:border-slate-800/80'
                    : '';
                const isSorted = sortKey === col.key;
                const isActionCol = col.key === '__actions__';

                return (
                  <th
                    key={col.key}
                    className={`${headerPadding} ${alignClass} ${borderedCol} ${
                      col.widthClass || ''
                    } ${col.columnClassName || ''} ${
                      isActionCol ? actionStickyBg({ isHeader: true }) : ''
                    } whitespace-nowrap`}
                  >
                    {col.sortable && onSort ? (
                      <button
                        type="button"
                        onClick={() => onSort(col.key)}
                        className={`group/sort inline-flex items-center gap-1.5 transition-colors duration-150 focus-visible:outline-none focus-visible:text-violet-600 dark:focus-visible:text-violet-300 ${
                          isSorted
                            ? 'text-slate-900 dark:text-slate-100 font-semibold'
                            : 'hover:text-slate-800 dark:hover:text-slate-200'
                        }`}
                      >
                        <span>{col.header}</span>
                        <TableSortIcon active={isSorted} order={sortOrder} />
                      </button>
                    ) : (
                      col.header
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody
            className={`divide-y ${
              isGlassLike
                ? 'divide-slate-200/60 dark:divide-white/[0.055]'
                : 'divide-slate-100 dark:divide-slate-800/80'
            } text-[13px]`}
          >
            {data.map((row, idx) => {
              const key = rowKey(row);
              const isSelected = selectedKeys.includes(key);
              const isFocused = Boolean(activeRowKey && key === activeRowKey);
              const isExpanded = isExpandable && expandedKeys.includes(key);
              const isInteractive = Boolean(onRowClick || isExpandable);

              return (
                <React.Fragment key={key}>
                  <tr
                    data-row-key={key}
                    tabIndex={isInteractive ? 0 : undefined}
                    onClick={() => {
                      if (isExpandable) toggleExpand(key);
                      onRowClick?.(row);
                    }}
                    onKeyDown={(e) => {
                      if (!isInteractive) return;
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        if (isExpandable) toggleExpand(key);
                        onRowClick?.(row);
                      }
                    }}
                    className={`group/row ${rowClass(idx, isSelected, isFocused)} ${
                      rowClassName?.(row) ?? ''
                    }`}
                  >
                    {isExpandable && (
                      <td className={`${cellPadding} w-10`}>
                        <button
                          type="button"
                          aria-expanded={isExpanded}
                          aria-label={isExpanded ? '收起行详情' : '展开行详情'}
                          onClick={(e) => {
                            e.stopPropagation();
                            toggleExpand(key);
                          }}
                          className="p-1 rounded-md text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/10 transition-colors focus-visible:outline-none focus-visible:text-violet-600"
                        >
                          <ChevronRight
                            className={`w-3.5 h-3.5 transition-transform duration-150 ${
                              isExpanded ? 'rotate-90 text-violet-600 dark:text-violet-400' : ''
                            }`}
                          />
                        </button>
                      </td>
                    )}
                    {selectable && (
                      <td
                        className={`${cellPadding} ${
                          variant === 'bordered'
                            ? 'border-r border-slate-200/60 dark:border-slate-800/80'
                            : ''
                        }`}
                        onClick={(e) => e.stopPropagation()}
                      >
                        <button
                          type="button"
                          aria-label={`选择行 ${key}`}
                          onClick={() => onToggleRow?.(key)}
                          className={`w-4 h-4 rounded-[5px] flex items-center justify-center border transition-colors duration-150 focus-visible:outline-none focus-visible:border-violet-500 dark:focus-visible:border-violet-400 ${
                            isSelected
                              ? 'bg-violet-600 border-violet-600 text-white'
                              : 'border-slate-300 dark:border-slate-600/85 bg-white/90 dark:bg-[#0F1729] hover:border-slate-400 dark:hover:border-slate-500'
                          }`}
                        >
                          {isSelected && <Check className="w-2.5 h-2.5" />}
                        </button>
                      </td>
                    )}
                    {effectiveColumns.map((col, colIdx) => {
                      const alignClass =
                        col.align === 'right'
                          ? 'text-right'
                          : col.align === 'center'
                          ? 'text-center'
                          : 'text-left';
                      const borderedCol =
                        variant === 'bordered' && colIdx < effectiveColumns.length - 1
                          ? 'border-r border-slate-200/50 dark:border-slate-800/70'
                          : '';
                      const isActionCol = col.key === '__actions__';
                      return (
                        <td
                          key={col.key}
                          className={`${cellPadding} ${alignClass} ${borderedCol} ${
                            col.widthClass || ''
                          } ${col.columnClassName || ''} ${
                            isActionCol
                              ? actionStickyBg({
                                  isSelected,
                                  isFocused,
                                  isNeutral: rowActionsNeutral?.(row) ?? false,
                                })
                              : 'min-w-0'
                          } text-slate-700 dark:text-slate-300 tabular-nums`}
                        >
                          {col.render(row)}
                        </td>
                      );
                    })}
                  </tr>

                  {isExpandable && (
                    <AnimatePresence initial={false}>
                      {isExpanded && (
                        <tr>
                          <td
                            colSpan={effectiveColumns.length + (selectable ? 2 : 1)}
                            className="p-0 bg-slate-50/75 dark:bg-[#0B111E]/75"
                          >
                            <motion.div
                              initial={prefersReducedMotion ? false : { opacity: 0 }}
                              animate={{ opacity: 1 }}
                              exit={prefersReducedMotion ? undefined : { opacity: 0 }}
                              transition={{ duration: 0.16 }}
                              className="px-6 py-4 border-t border-slate-200/60 dark:border-white/[0.05]"
                            >
                              {renderExpanded ? (
                                renderExpanded(row)
                              ) : (
                                <div className="flex flex-wrap items-center justify-between gap-4 text-[13px] text-slate-600 dark:text-slate-300">
                                  <span>展开详情区域 · 行标识 {key}</span>
                                  <span className="font-mono text-slate-400">
                                    最近心跳校验：2 秒前
                                  </span>
                                </div>
                              )}
                            </motion.div>
                          </td>
                        </tr>
                      )}
                    </AnimatePresence>
                  )}
                </React.Fragment>
              );
            })}

            {data.length === 0 && (
              <tr>
                <td
                  colSpan={
                    effectiveColumns.length + (selectable ? 1 : 0) + (isExpandable ? 1 : 0)
                  }
                  className="py-12 text-center text-[13px] text-slate-400 dark:text-slate-500"
                >
                  {emptyText}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
