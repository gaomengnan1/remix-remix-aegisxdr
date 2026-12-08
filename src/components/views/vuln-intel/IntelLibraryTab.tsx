import React from 'react';
import {
  Eye,
  Filter,
  Layers,
  LayoutGrid,
  Play,
  Search,
  Table2,
  X,
} from 'lucide-react';
import { VulnIntelRecord } from '../../../data/vulnIntel';
import { RiskUiEdition } from '../../../context/RiskDiscoveryContext';
import { SeverityLevel } from '../../../types/aegis';
import { AegisButton } from '../../aegis/AegisButton';
import { AegisSeverityBadge } from '../../aegis/AegisBadge';
import { AegisSelect } from '../../aegis/AegisSelect';
import { AegisPagination } from '../../aegis/AegisPagination';
import { AegisEmptyState } from '../../aegis/AegisEmptyState';
import { AegisRowActions, AegisRowActionItem } from '../../aegis/AegisRowActions';

export interface IntelLibraryTabProps {
  edition?: RiskUiEdition;
  intelList: VulnIntelRecord[];
  filteredIntel: VulnIntelRecord[];
  pagedIntel: VulnIntelRecord[];
  intelViewMode: 'card' | 'severity-group' | 'table';
  setIntelViewMode: (mode: 'card' | 'severity-group' | 'table') => void;
  intelKeyword: string;
  setIntelKeyword: (v: string) => void;
  intelSeverity: 'all' | SeverityLevel;
  setIntelSeverity: (v: 'all' | SeverityLevel) => void;
  intelLifecycleFilter: 'all' | 'active' | 'offline';
  setIntelLifecycleFilter: (v: 'all' | 'active' | 'offline') => void;
  selectedIntelIds: string[];
  setSelectedIntelIds: React.Dispatch<React.SetStateAction<string[]>>;
  intelPage: number;
  setIntelPage: (page: number) => void;
  intelPageSize: number;
  setIntelPageSize: (size: number) => void;
  onBatchEnqueue: () => void;
  onOpenConditionModal: () => void;
  onOpenIntelDetail: (id: string) => void;
  onOpenFeedbackModal: (record: VulnIntelRecord) => void;
  onTriggerSingleFromIntel: (record: VulnIntelRecord) => void;
}

export function IntelLibraryTab({
  edition = 'classic',
  filteredIntel,
  pagedIntel,
  intelViewMode,
  setIntelViewMode,
  intelKeyword,
  setIntelKeyword,
  intelSeverity,
  setIntelSeverity,
  intelLifecycleFilter,
  setIntelLifecycleFilter,
  selectedIntelIds,
  setSelectedIntelIds,
  intelPage,
  setIntelPage,
  intelPageSize,
  setIntelPageSize,
  onBatchEnqueue,
  onOpenConditionModal,
  onOpenIntelDetail,
  onOpenFeedbackModal,
  onTriggerSingleFromIntel,
}: IntelLibraryTabProps) {
  const isRefined = edition === 'refined';

  const resetIntelFilters = () => {
    setIntelKeyword('');
    setIntelSeverity('all');
    setIntelLifecycleFilter('all');
    setIntelPage(1);
  };

  return (
    <div className="flex-1 min-h-0 flex flex-col gap-3.5 overflow-hidden">
      {/* 32px Unified Filter Bar */}
      <div
        className={
          isRefined
            ? 'shrink-0 rounded-xl bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/75 dark:border-white/[0.07] p-3 flex flex-wrap items-center justify-between gap-2.5'
            : 'shrink-0 flex flex-wrap items-center justify-between gap-2.5'
        }
      >
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative w-[260px]">
            <Search className="w-3.5 h-3.5 text-[var(--c-text-muted)] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={intelKeyword}
              onChange={(e) => {
                setIntelKeyword(e.target.value);
                setIntelPage(1);
              }}
              placeholder="搜索漏洞名称、CVE、指纹、组件..."
              className="w-full h-8 pl-8 pr-7 rounded-[10px] border border-[var(--c-border)] hover:border-[var(--c-border-strong)] bg-[var(--c-bg-card)] text-[12.5px] text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] focus:outline-none focus:border-[var(--c-primary)]"
            />
            {intelKeyword && (
              <button
                type="button"
                onClick={() => {
                  setIntelKeyword('');
                  if (isRefined) setIntelPage(1);
                }}
                aria-label="清空搜索"
                className="absolute right-2 top-1/2 -translate-y-1/2 text-[var(--c-text-muted)] hover:text-[var(--c-text)] cursor-pointer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <AegisSelect
            value={intelSeverity}
            onChange={(v) => {
              setIntelSeverity(v as 'all' | SeverityLevel);
              setIntelPage(1);
            }}
            groupLabel="风险等级"
            options={[
              { value: 'all', label: '全部等级' },
              { value: 'critical', label: '紧急' },
              { value: 'high', label: '高危' },
              { value: 'medium', label: '中危' },
              { value: 'low', label: '低危' },
            ]}
            className="w-[122px]"
          />

          <AegisSelect
            value={intelLifecycleFilter}
            onChange={(v) => {
              setIntelLifecycleFilter(v as 'all' | 'active' | 'offline');
              setIntelPage(1);
            }}
            groupLabel="云端情报状态"
            options={[
              { value: 'all', label: '全部情报' },
              { value: 'active', label: '有效情报' },
              { value: 'offline', label: '云端已下线' },
            ]}
            className="w-[126px]"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {selectedIntelIds.length > 0 && (
            <AegisButton
              variant="outline"
              size="sm"
              leftIcon={<Play className="w-3.5 h-3.5" />}
              onClick={onBatchEnqueue}
            >
              批量排查 ({selectedIntelIds.length})
            </AegisButton>
          )}

          {/* View Mode Switcher: 情报卡片 | 按等级分组 | 精简表格 */}
          <div
            role="tablist"
            aria-label="漏洞情报库展示方式"
            className="inline-flex items-center h-8 p-0.5 rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-hover)]/75"
          >
            {(
              [
                { id: 'card', label: '卡片', icon: <LayoutGrid className="w-3.5 h-3.5" /> },
                { id: 'severity-group', label: '等级分组', icon: <Layers className="w-3.5 h-3.5" /> },
                { id: 'table', label: '表格', icon: <Table2 className="w-3.5 h-3.5" /> },
              ] as const
            ).map((mode) => {
              const active = intelViewMode === mode.id;
              return (
                <button
                  key={mode.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setIntelViewMode(mode.id)}
                  className={`h-7 px-2.5 rounded-[8px] inline-flex items-center gap-1.5 text-[12px] font-medium transition-all cursor-pointer whitespace-nowrap ${
                    active
                      ? 'bg-[var(--c-bg-card)] text-[var(--c-text)] shadow-[var(--shadow-sm)]'
                      : 'text-[var(--c-text-muted)] hover:text-[var(--c-text-secondary)]'
                  }`}
                >
                  {mode.icon}
                  <span>{mode.label}</span>
                </button>
              );
            })}
          </div>

          <AegisButton
            variant="primary"
            size="sm"
            leftIcon={<Filter className="w-3.5 h-3.5" />}
            onClick={onOpenConditionModal}
          >
            基于条件的排查
          </AegisButton>
        </div>
      </div>

      {/* ===== View A: 情报卡片视图 (3 列语义色边情报卡片，契合宿主毛玻璃网格布局) ===== */}
      {intelViewMode === 'card' && (
        <div className="flex-1 min-h-0 flex flex-col gap-3 overflow-hidden">
          <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll overscroll-contain pr-1">
          {pagedIntel.length === 0 ? (
            <div
              className={
                isRefined
                  ? 'rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white/84 dark:bg-[#172136]/75 backdrop-blur-xl'
                  : 'rounded-[14px] border border-[var(--c-border)] bg-[var(--c-bg-card)]'
              }
            >
              <AegisEmptyState
                variant="no-results"
                size="md"
                title="未匹配到符合条件的漏洞情报"
                description="可调整搜索关键词或风险等级筛选条件后重试。"
                action={
                  <AegisButton
                    variant="outline"
                    size="sm"
                    onClick={resetIntelFilters}
                  >
                    重置筛选
                  </AegisButton>
                }
              />
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3.5 pb-1">
              {pagedIntel.map((item) => {
                const isOffline = item.lifecycleStatus === 'offline';
                const isChecked = selectedIntelIds.includes(item.id);
                const accentVar =
                  item.severity === 'critical'
                    ? 'var(--rs-level-critical)'
                    : item.severity === 'high'
                      ? 'var(--rs-level-high)'
                      : item.severity === 'medium'
                        ? 'var(--rs-level-medium)'
                        : 'var(--rs-level-low)';

                return (
                  <article
                    key={item.id}
                    className={`group relative p-4 pl-5 transition-all flex flex-col justify-between gap-3 ${
                      isRefined
                        ? `rounded-2xl backdrop-blur-xl border ${
                            isChecked
                              ? 'border-violet-500/75 bg-violet-50/75 dark:bg-violet-500/12'
                              : 'border-slate-200/85 dark:border-white/[0.08] bg-white/86 dark:bg-[#172136]/78 hover:border-slate-300 dark:hover:border-white/[0.16]'
                          }`
                        : `rounded-[14px] border bg-[var(--c-bg-card)] shadow-[var(--shadow-sm)] hover:border-[var(--c-border-strong)] ${
                            isChecked
                              ? 'border-[var(--c-primary)] bg-[var(--c-primary-bg)]/20'
                              : 'border-[var(--c-border)]'
                          }`
                    } ${isOffline ? 'opacity-65' : ''}`}
                  >
                    {/* Left Severity Semantic Stripe */}
                    <span
                      aria-hidden="true"
                      className="absolute left-0 top-3.5 bottom-3.5 w-[3px] rounded-r-full"
                      style={{ backgroundColor: isOffline ? 'var(--c-border-strong)' : accentVar }}
                    />

                    <div className="space-y-2.5">
                      {/* Top Row: Checkbox + Severity + CVE | Component Badge */}
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2 min-w-0">
                          <input
                            type="checkbox"
                            checked={isChecked}
                            disabled={isOffline}
                            aria-label={`选择 ${item.cveId}`}
                            onChange={(e) => {
                              setSelectedIntelIds((prev) =>
                                e.target.checked
                                  ? [...prev, item.id]
                                  : prev.filter((id) => id !== item.id)
                              );
                            }}
                            className="h-3.5 w-3.5 rounded accent-[var(--c-primary)] cursor-pointer disabled:opacity-35"
                          />
                          <AegisSeverityBadge severity={item.severity} size="sm" showIcon={false} />
                          <span className="font-mono text-[12px] font-semibold text-[var(--c-primary-light)] tabular-nums">
                            {item.cveId}
                          </span>
                          {isOffline && (
                            <span className="px-1.5 py-0.5 rounded-[5px] text-[10px] font-medium bg-[var(--c-neutral-bg)] text-[var(--c-text-muted)]">
                              已下线
                            </span>
                          )}
                        </div>

                        <span className="px-2 py-0.5 rounded-[6px] bg-[var(--c-bg-hover)] border border-[var(--c-border-light)] text-[11px] font-medium text-[var(--c-text-secondary)]">
                          {item.component}
                        </span>
                      </div>

                      {/* Title + Description */}
                      <div>
                        <button
                          type="button"
                          onClick={() => onOpenIntelDetail(item.id)}
                          className="text-left text-[14px] font-semibold text-[var(--c-text)] hover:text-[var(--c-primary-light)] transition-colors cursor-pointer leading-snug"
                        >
                          {item.title}
                        </button>
                        <p className="mt-1 text-[12px] text-[var(--c-text-secondary)] line-clamp-2 leading-relaxed">
                          {item.description}
                        </p>
                      </div>

                      {/* Impact Box */}
                      <div
                        className={`px-3 py-2 text-[11.5px] text-[var(--c-text-secondary)] flex items-baseline gap-2 ${
                          isRefined
                            ? 'rounded-xl bg-slate-50/85 dark:bg-white/[0.04] border border-slate-200/70 dark:border-white/[0.06]'
                            : 'rounded-[10px] bg-[var(--c-bg-hover)]/65 border border-[var(--c-border-light)]'
                        }`}
                      >
                        <span className="text-[var(--c-text-muted)] shrink-0 font-medium">影响范围</span>
                        <span className="truncate">{item.impact}</span>
                      </div>
                    </div>

                    {/* Footer: UpdatedAt + Quick Actions */}
                    <div className="pt-2.5 border-t border-[var(--c-border-light)] flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] text-[var(--c-text-muted)] tabular-nums">
                        更新于 {item.updatedAt}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <AegisButton
                          variant="ghost"
                          size="xs"
                          onClick={() => onOpenIntelDetail(item.id)}
                        >
                          详情
                        </AegisButton>
                        <AegisButton
                          variant="outline"
                          size="xs"
                          onClick={() => onOpenFeedbackModal(item)}
                        >
                          反馈
                        </AegisButton>
                        {isRefined ? (
                          <button
                            type="button"
                            disabled={isOffline}
                            onClick={() => onTriggerSingleFromIntel(item)}
                            className="inline-flex items-center justify-center h-[26px] px-2.5 rounded-lg text-xs font-medium bg-violet-600/[0.09] dark:bg-violet-500/[0.15] text-violet-700 dark:text-violet-300 border border-violet-500/20 dark:border-violet-400/25 hover:bg-violet-600/[0.16] dark:hover:bg-violet-500/[0.24] hover:border-violet-500/35 transition-colors cursor-pointer disabled:opacity-40 disabled:pointer-events-none whitespace-nowrap"
                          >
                            排查
                          </button>
                        ) : (
                          <AegisButton
                            variant="primary"
                            size="xs"
                            disabled={isOffline}
                            onClick={() => onTriggerSingleFromIntel(item)}
                          >
                            排查
                          </AegisButton>
                        )}
                      </div>
                    </div>
                  </article>
                );
              })}
            </div>
          )}
          </div>

          {filteredIntel.length > 0 && (
            <div
              className={
                isRefined
                  ? 'shrink-0 px-4 py-2.5 rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/80 dark:bg-white/[0.03]'
                  : 'shrink-0 px-4 py-2.5 rounded-[12px] border border-[var(--c-border)] bg-[var(--c-bg-card)]'
              }
            >
              <AegisPagination
                total={filteredIntel.length}
                page={intelPage}
                pageSize={intelPageSize}
                pageSizeOptions={[9, 12, 20, 50]}
                onPageChange={setIntelPage}
                onPageSizeChange={(s) => {
                  setIntelPageSize(s);
                  setIntelPage(1);
                }}
              />
            </div>
          )}
        </div>
      )}

      {/* ===== View B: 按风险等级分组视图 ===== */}
      {intelViewMode === 'severity-group' && (
        <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll overscroll-contain pr-1 space-y-4 pb-1">
          {filteredIntel.length === 0 ? (
            <div
              className={
                isRefined
                  ? 'rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white/84 dark:bg-[#172136]/75 backdrop-blur-xl'
                  : 'rounded-[14px] border border-[var(--c-border)] bg-[var(--c-bg-card)]'
              }
            >
              <AegisEmptyState
                variant="no-results"
                size="md"
                title="未匹配到符合条件的漏洞情报"
                description="请调整搜索或风险等级筛选条件。"
                action={
                  isRefined ? (
                    <AegisButton variant="outline" size="sm" onClick={resetIntelFilters}>
                      重置筛选
                    </AegisButton>
                  ) : undefined
                }
              />
            </div>
          ) : (
            (
              [
                {
                  key: 'critical',
                  title: '紧急漏洞情报',
                  subtitle: '存在远程代码执行、未授权接管等极高利用风险',
                  dotVar: 'var(--rs-level-critical)',
                  items: filteredIntel.filter((i) => i.severity === 'critical'),
                },
                {
                  key: 'high',
                  title: '高危漏洞情报',
                  subtitle: '可导致敏感数据泄露、权限绕过或核心服务中断',
                  dotVar: 'var(--rs-level-high)',
                  items: filteredIntel.filter((i) => i.severity === 'high'),
                },
                {
                  key: 'medium',
                  title: '中危漏洞情报',
                  subtitle: '需特定前置条件或局部组件配置方可能触发',
                  dotVar: 'var(--rs-level-medium)',
                  items: filteredIntel.filter((i) => i.severity === 'medium'),
                },
                {
                  key: 'low',
                  title: '低危漏洞情报',
                  subtitle: '影响范围有限，建议结合常规版本升级修复',
                  dotVar: 'var(--rs-level-low)',
                  items: filteredIntel.filter((i) => i.severity === 'low'),
                },
              ] as const
            )
              .filter((g) => g.items.length > 0)
              .map((group) => (
                <section
                  key={group.key}
                  className={
                    isRefined
                      ? 'rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white/86 dark:bg-[#172136]/78 backdrop-blur-xl overflow-hidden'
                      : 'rounded-[14px] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden shadow-[var(--shadow-sm)]'
                  }
                >
                  <div className="px-4 py-3 border-b border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/55 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5">
                      <span
                        className="w-2.5 h-2.5 rounded-full shrink-0"
                        style={{ backgroundColor: group.dotVar }}
                      />
                      <span className="text-[13px] font-semibold text-[var(--c-text)]">
                        {group.title}
                      </span>
                      <span className="font-mono text-[11px] px-2 py-0.5 rounded-[6px] bg-[var(--c-bg-card)] border border-[var(--c-border-light)] text-[var(--c-text-secondary)] tabular-nums">
                        {group.items.length}
                      </span>
                    </div>
                    <span className="text-[11.5px] text-[var(--c-text-muted)]">{group.subtitle}</span>
                  </div>

                  <div className="divide-y divide-[var(--c-border-light)]">
                    {group.items.map((item) => {
                      const isOffline = item.lifecycleStatus === 'offline';
                      const isChecked = selectedIntelIds.includes(item.id);

                      return (
                        <div
                          key={item.id}
                          className={`px-4 py-3 flex flex-wrap items-center justify-between gap-3 hover:bg-[var(--c-bg-hover)]/60 transition-colors ${
                            isOffline ? 'opacity-65' : ''
                          } ${isRefined && isChecked ? 'bg-violet-500/[0.06]' : ''}`}
                        >
                          <div className="flex items-center gap-3 min-w-0 flex-1">
                            {isRefined && (
                              <input
                                type="checkbox"
                                checked={isChecked}
                                disabled={isOffline}
                                aria-label={`选择 ${item.cveId}`}
                                onChange={(e) => {
                                  setSelectedIntelIds((prev) =>
                                    e.target.checked
                                      ? [...prev, item.id]
                                      : prev.filter((id) => id !== item.id)
                                  );
                                }}
                                className="h-3.5 w-3.5 rounded accent-[var(--c-primary)] cursor-pointer disabled:opacity-35 shrink-0"
                              />
                            )}
                            <div className="min-w-0 flex-1 space-y-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <AegisSeverityBadge severity={item.severity} size="sm" showIcon={false} />
                                <span className="font-mono text-[12px] font-semibold text-[var(--c-primary-light)]">
                                  {item.cveId}
                                </span>
                                <button
                                  type="button"
                                  onClick={() => onOpenIntelDetail(item.id)}
                                  className="text-[13px] font-semibold text-[var(--c-text)] hover:text-[var(--c-primary-light)] transition-colors cursor-pointer truncate max-w-[460px]"
                                >
                                  {item.title}
                                </button>
                                {isOffline && (
                                  <span className="px-1.5 py-0.5 rounded-[4px] text-[10px] bg-[var(--c-neutral-bg)] text-[var(--c-text-muted)]">
                                    已下线
                                  </span>
                                )}
                              </div>
                              <div className="flex flex-wrap items-center gap-x-4 gap-y-0.5 text-[11.5px] text-[var(--c-text-muted)]">
                                <span className="truncate max-w-[380px]">影响：{item.impact}</span>
                                <span className="font-mono tabular-nums">更新：{item.updatedAt}</span>
                              </div>
                            </div>
                          </div>

                          <div className="flex items-center gap-2 shrink-0">
                            <span className="px-2 py-0.5 rounded-[6px] bg-[var(--c-bg-hover)] border border-[var(--c-border-light)] text-[11px] text-[var(--c-text-secondary)]">
                              {item.component}
                            </span>
                            <AegisButton
                              variant="outline"
                              size="xs"
                              onClick={() => onOpenFeedbackModal(item)}
                            >
                              反馈
                            </AegisButton>
                            {isRefined ? (
                              <button
                                type="button"
                                disabled={isOffline}
                                onClick={() => onTriggerSingleFromIntel(item)}
                                className="inline-flex items-center justify-center h-[26px] px-2.5 rounded-lg text-xs font-medium bg-violet-600/[0.09] dark:bg-violet-500/[0.15] text-violet-700 dark:text-violet-300 border border-violet-500/20 dark:border-violet-400/25 hover:bg-violet-600/[0.16] dark:hover:bg-violet-500/[0.24] hover:border-violet-500/35 transition-colors cursor-pointer disabled:opacity-40 disabled:pointer-events-none whitespace-nowrap"
                              >
                                排查
                              </button>
                            ) : (
                              <AegisButton
                                variant="primary"
                                size="xs"
                                disabled={isOffline}
                                onClick={() => onTriggerSingleFromIntel(item)}
                              >
                                排查
                              </AegisButton>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </section>
              ))
          )}
        </div>
      )}

      {/* ===== View C: 漏洞情报库精简表格（6 核心情报字段 + 操作列） ===== */}
      {intelViewMode === 'table' && (
        <div
          className={
            isRefined
              ? 'flex-1 min-h-0 flex flex-col rounded-xl bg-white/90 dark:bg-[#172136]/82 border border-slate-200/85 dark:border-white/[0.09] overflow-hidden'
              : 'flex-1 min-h-0 flex flex-col rounded-[12px] border border-[var(--c-border)] bg-[var(--c-bg-card)] overflow-hidden shadow-[var(--shadow-sm)]'
          }
        >
          <div className="flex-1 min-h-0 overflow-auto workspace-scroll overscroll-contain">
            <table className="w-full text-left border-collapse min-w-[920px]">
              <thead className="sticky top-0 z-10">
                <tr className="border-b border-[var(--c-border)] bg-[var(--c-bg-elevated)] text-[12px] font-semibold text-[var(--c-text-muted)]">
                  <th className="w-10 pl-4 pr-2 py-3">
                    <input
                      type="checkbox"
                      aria-label="全选当前页"
                      checked={
                        pagedIntel.length > 0 &&
                        pagedIntel.every((i) => selectedIntelIds.includes(i.id))
                      }
                      onChange={(e) => {
                        if (e.target.checked) {
                          setSelectedIntelIds(pagedIntel.map((i) => i.id));
                        } else {
                          setSelectedIntelIds([]);
                        }
                      }}
                      className="h-3.5 w-3.5 rounded accent-[var(--c-primary)] cursor-pointer"
                    />
                  </th>
                  <th className="px-3 py-3 w-[230px]">漏洞名称</th>
                  <th className="px-3 py-3 w-[88px]">等级</th>
                  <th className="px-3 py-3 w-[136px]">CVE</th>
                  <th className="px-3 py-3 min-w-[230px]">描述</th>
                  <th className="px-3 py-3 w-[195px]">影响</th>
                  <th className="px-3 py-3 w-[136px]">最后更新时间</th>
                  <th className="px-4 py-3 text-right w-[124px]">操作</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--c-border-light)] text-[12.5px]">
                {pagedIntel.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="p-0">
                      <AegisEmptyState
                        variant="no-results"
                        size="md"
                        title="未匹配到符合条件的漏洞情报"
                        description="可调整搜索关键词或风险等级筛选条件后重试。"
                        action={
                          <AegisButton
                            variant="outline"
                            size="sm"
                            onClick={() => {
                              setIntelKeyword('');
                              setIntelSeverity('all');
                              setIntelLifecycleFilter('all');
                            }}
                          >
                            重置筛选
                          </AegisButton>
                        }
                      />
                    </td>
                  </tr>
                ) : (
                  pagedIntel.map((item) => {
                    const isOffline = item.lifecycleStatus === 'offline';

                    const rowActions: AegisRowActionItem[] = [
                      {
                        id: 'triage',
                        label: '排查',
                        primary: true,
                        disabled: isOffline,
                        onClick: () => onTriggerSingleFromIntel(item),
                      },
                      {
                        id: 'feedback',
                        label: '反馈',
                        onClick: () => onOpenFeedbackModal(item),
                      },
                      {
                        id: 'detail',
                        label: '查看情报详情',
                        icon: <Eye className="w-3.5 h-3.5" />,
                        onClick: () => onOpenIntelDetail(item.id),
                      },
                    ];

                    return (
                      <tr
                        key={item.id}
                        className={`hover:bg-[var(--c-bg-hover)] transition-colors ${
                          isOffline ? 'opacity-65' : ''
                        }`}
                      >
                        <td className="pl-4 pr-2 py-3 align-middle">
                          <input
                            type="checkbox"
                            checked={selectedIntelIds.includes(item.id)}
                            disabled={isOffline}
                            onChange={(e) => {
                              setSelectedIntelIds((prev) =>
                                e.target.checked
                                  ? [...prev, item.id]
                                  : prev.filter((id) => id !== item.id)
                              );
                            }}
                            className="h-3.5 w-3.5 rounded accent-[var(--c-primary)] cursor-pointer disabled:opacity-35"
                          />
                        </td>

                        {/* 1. 漏洞名称 */}
                        <td className="px-3 py-3 align-middle">
                          <button
                            type="button"
                            onClick={() => onOpenIntelDetail(item.id)}
                            className="text-left font-medium text-[var(--c-text)] hover:text-[var(--c-primary-light)] transition-colors cursor-pointer line-clamp-2 leading-snug"
                          >
                            {item.title}
                          </button>
                          {isOffline && (
                            <span className="mt-1 inline-flex items-center px-1.5 py-0.5 rounded-[4px] text-[10px] font-medium bg-[var(--c-neutral-bg)] text-[var(--c-text-muted)]">
                              已下线（保留历史）
                            </span>
                          )}
                        </td>

                        {/* 2. 等级 */}
                        <td className="px-3 py-3 align-middle whitespace-nowrap">
                          <AegisSeverityBadge severity={item.severity} size="sm" showIcon={false} />
                        </td>

                        {/* 3. CVE */}
                        <td className="px-3 py-3 align-middle whitespace-nowrap">
                          <span className="font-mono text-[12px] font-semibold text-[var(--c-primary-light)] tabular-nums">
                            {item.cveId}
                          </span>
                        </td>

                        {/* 4. 描述 */}
                        <td className="px-3 py-3 align-middle">
                          <p
                            title={item.description}
                            className="text-[12px] text-[var(--c-text-secondary)] line-clamp-2 leading-relaxed"
                          >
                            {item.description}
                          </p>
                        </td>

                        {/* 5. 影响 */}
                        <td className="px-3 py-3 align-middle">
                          <p
                            title={item.impact}
                            className="text-[12px] text-[var(--c-text-secondary)] line-clamp-2 leading-relaxed"
                          >
                            {item.impact}
                          </p>
                        </td>

                        {/* 6. 最后更新时间 */}
                        <td className="px-3 py-3 align-middle whitespace-nowrap font-mono text-[11.5px] text-[var(--c-text-muted)] tabular-nums">
                          {item.updatedAt}
                        </td>

                        {/* 7. 操作 */}
                        <td className="px-4 py-3 align-middle text-right whitespace-nowrap">
                          <AegisRowActions mode="two-plus-more" actions={rowActions} />
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {filteredIntel.length > 0 && (
            <div className="shrink-0 px-4 py-3 border-t border-[var(--c-border-light)] bg-[var(--c-bg-card)]">
              <AegisPagination
                total={filteredIntel.length}
                page={intelPage}
                pageSize={intelPageSize}
                pageSizeOptions={[9, 12, 20, 50]}
                onPageChange={setIntelPage}
                onPageSizeChange={(s) => {
                  setIntelPageSize(s);
                  setIntelPage(1);
                }}
              />
            </div>
          )}
        </div>
      )}
    </div>
  );
}
