import React, { useMemo, useState } from 'react';
import {
  ArrowRight,
  ChevronDown,
  ChevronUp,
  Crosshair,
  Flame,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { AegisDrawer, AegisInput } from '../../ui';

export type RankingTone = 'violet' | 'rose' | 'blue';

export interface ThreatRankingEntry {
  key: string;
  label: string;
  count: number;
  unit: string;
  filterValue: string;
  filterKind: 'keyword' | 'srcIp' | 'dstIp' | 'scanQuery';
}

export interface ThreatRankingGroup {
  id: string;
  title: string;
  subtitle?: string;
  totalUnit: string;
  accentClass: string;
  tone?: RankingTone;
  isMono?: boolean;
  items: ThreatRankingEntry[];
}

interface ThreatTopRankingCardsProps {
  title?: string;
  groups: ThreatRankingGroup[];
  activeFilterValue?: string | null;
  defaultCollapsed?: boolean;
  onSelectEntry: (groupId: string, entry: ThreatRankingEntry) => void;
}

const TONE_STYLES: Record<
  RankingTone,
  {
    dot: string;
    iconText: string;
    rank1Text: string;
    activeRow: string;
    countText: string;
    Icon: React.ComponentType<{ className?: string }>;
  }
> = {
  violet: {
    dot: 'bg-violet-500',
    iconText: 'text-violet-600 dark:text-violet-400',
    rank1Text: 'text-violet-600 dark:text-violet-400 font-semibold',
    activeRow: 'text-violet-700 dark:text-violet-300',
    countText: 'text-violet-600 dark:text-violet-400',
    Icon: ShieldAlert,
  },
  rose: {
    dot: 'bg-rose-500',
    iconText: 'text-rose-600 dark:text-rose-400',
    rank1Text: 'text-rose-600 dark:text-rose-400 font-semibold',
    activeRow: 'text-rose-700 dark:text-rose-300',
    countText: 'text-rose-600 dark:text-rose-400',
    Icon: Flame,
  },
  blue: {
    dot: 'bg-blue-500',
    iconText: 'text-blue-600 dark:text-blue-400',
    rank1Text: 'text-blue-600 dark:text-blue-400 font-semibold',
    activeRow: 'text-blue-700 dark:text-blue-300',
    countText: 'text-blue-600 dark:text-blue-400',
    Icon: Crosshair,
  },
};

function inferTone(group: ThreatRankingGroup, index: number): RankingTone {
  if (group.tone) return group.tone;
  if (index === 0) return 'violet';
  if (index === 1) return 'rose';
  return 'blue';
}

export function ThreatTopRankingCards({
  title = '威胁聚合概览',
  groups,
  activeFilterValue,
  defaultCollapsed = false,
  onSelectEntry,
}: ThreatTopRankingCardsProps) {
  const [collapsed, setCollapsed] = useState(defaultCollapsed);
  const [drawerGroup, setDrawerGroup] = useState<ThreatRankingGroup | null>(null);
  const [drawerSearch, setDrawerSearch] = useState('');

  const filteredEntries = useMemo(() => {
    if (!drawerGroup) return [];
    const q = drawerSearch.trim().toLowerCase();
    return drawerGroup.items.filter((i) => !q || i.label.toLowerCase().includes(q));
  }, [drawerGroup, drawerSearch]);

  const allEmpty = useMemo(
    () => groups.every((g) => g.items.length === 0),
    [groups]
  );

  const handleSelect = (groupId: string, entry: ThreatRankingEntry) => {
    onSelectEntry(groupId, entry);
    setDrawerGroup(null);
  };

  return (
    <>
      <div className="rounded-2xl bg-white/95 dark:bg-[#172136]/80 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] overflow-hidden">
        {/* 可折叠统一顶栏：无数据时保持单行极简空态，有数据时支持展开/收起 Top 3 */}
        <div
          role={allEmpty ? undefined : 'button'}
          tabIndex={allEmpty ? undefined : 0}
          aria-expanded={allEmpty ? undefined : !collapsed}
          onClick={allEmpty ? undefined : () => setCollapsed((prev) => !prev)}
          onKeyDown={
            allEmpty
              ? undefined
              : (e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    setCollapsed((prev) => !prev);
                  }
                }
          }
          className={`px-5 py-2.5 flex flex-wrap items-center justify-between gap-3 transition-colors ${
            allEmpty
              ? ''
              : 'hover:bg-slate-50/70 dark:hover:bg-white/[0.025] cursor-pointer select-none'
          } ${
            !allEmpty && !collapsed
              ? 'border-b border-slate-200/75 dark:border-white/[0.07]'
              : ''
          }`}
        >
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 min-w-0">
            <span className="text-xs font-semibold text-slate-800 dark:text-slate-100">
              {title}
            </span>
            <span
              aria-hidden="true"
              className="hidden sm:inline text-slate-300 dark:text-slate-700 text-xs"
            >
              |
            </span>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
              {groups.map((group, idx) => {
                const tone = TONE_STYLES[inferTone(group, idx)];
                return (
                  <span key={group.id} className="inline-flex items-center gap-1.5">
                    <span
                      className={`w-1.5 h-1.5 rounded-full ${
                        group.items.length === 0
                          ? 'bg-slate-300 dark:bg-slate-600'
                          : tone.dot
                      }`}
                    />
                    <span className="text-slate-500 dark:text-slate-400">{group.title}</span>
                    <span
                      className={`font-mono font-semibold tabular-nums ${
                        group.items.length === 0
                          ? 'text-slate-400 dark:text-slate-500'
                          : 'text-slate-800 dark:text-slate-100'
                      }`}
                    >
                      {group.items.length}
                    </span>
                    <span className="text-slate-400 dark:text-slate-500">{group.totalUnit}</span>
                  </span>
                );
              })}
            </div>
          </div>

          {allEmpty ? (
            <span className="text-[11px] text-slate-400 dark:text-slate-500 shrink-0">
              产生告警后自动生成 Top 聚合
            </span>
          ) : (
            <span className="inline-flex items-center gap-1 text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200 shrink-0">
              <span>{collapsed ? '展开 Top 3' : '收起'}</span>
              {collapsed ? (
                <ChevronDown className="w-3.5 h-3.5" />
              ) : (
                <ChevronUp className="w-3.5 h-3.5" />
              )}
            </span>
          )}
        </div>

        {/* 展开态：三列等高纯净排布，无数据时不展开空框 */}
        {!allEmpty && !collapsed && (
          <div className="grid grid-cols-1 lg:grid-cols-3 divide-y lg:divide-y-0 lg:divide-x divide-slate-200/75 dark:divide-white/[0.07]">
            {groups.map((group, idx) => {
              const tone = TONE_STYLES[inferTone(group, idx)];
              const Icon = tone.Icon;
              const top3 = group.items.slice(0, 3);

              return (
                <div key={group.id} className="px-5 py-3.5 flex flex-col min-w-0">
                  <div className="flex items-center justify-between gap-2 mb-2">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <Icon className={`w-3.5 h-3.5 shrink-0 ${tone.iconText}`} />
                      <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white truncate">
                        {group.title}
                      </h3>
                      {group.subtitle && (
                        <span className="text-[11px] text-slate-400 dark:text-slate-500 shrink-0">
                          · {group.subtitle}
                        </span>
                      )}
                    </div>

                    {group.items.length > 0 && (
                      <button
                        type="button"
                        onClick={() => {
                          setDrawerSearch('');
                          setDrawerGroup(group);
                        }}
                        className="inline-flex items-center gap-0.5 text-[11px] text-slate-400 dark:text-slate-500 hover:text-violet-600 dark:hover:text-violet-400 font-medium whitespace-nowrap shrink-0 transition-colors"
                      >
                        <span>全部 {group.items.length}</span>
                        <ArrowRight className="w-3 h-3" />
                      </button>
                    )}
                  </div>

                  {top3.length === 0 ? (
                    <div className="py-5 text-center text-xs text-slate-400 dark:text-slate-500">
                      当前时间范围内暂无记录
                    </div>
                  ) : (
                    <div className="divide-y divide-slate-100 dark:divide-white/[0.05]">
                      {top3.map((entry, rowIdx) => {
                        const isDrillActive = activeFilterValue === entry.filterValue;

                        return (
                          <button
                            key={entry.key}
                            type="button"
                            title={entry.label}
                            onClick={() => handleSelect(group.id, entry)}
                            className="group w-full py-2 px-1.5 -mx-1.5 rounded-lg flex items-center justify-between gap-2.5 text-left transition-colors hover:bg-slate-50/90 dark:hover:bg-white/[0.03]"
                          >
                            <div className="flex items-center gap-2 min-w-0 flex-1">
                              <span
                                className={`w-4 text-[11px] font-mono tabular-nums shrink-0 ${
                                  rowIdx === 0
                                    ? tone.rank1Text
                                    : 'text-slate-400 dark:text-slate-500'
                                }`}
                              >
                                0{rowIdx + 1}
                              </span>
                              <span
                                className={`text-xs truncate transition-colors ${
                                  isDrillActive
                                    ? `font-semibold ${tone.activeRow}`
                                    : 'font-medium text-slate-800 dark:text-slate-100 group-hover:text-violet-700 dark:group-hover:text-violet-300'
                                } ${group.isMono ? 'font-mono tabular-nums' : ''}`}
                              >
                                {entry.label}
                              </span>
                            </div>

                            <span
                              className={`text-xs font-mono font-semibold tabular-nums whitespace-nowrap shrink-0 ${tone.countText}`}
                            >
                              {entry.count.toLocaleString()}{' '}
                              <span className="font-sans font-normal text-[11px] text-slate-400 dark:text-slate-500">
                                {entry.unit}
                              </span>
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* 完整排行抽屉 */}
      <AegisDrawer
        open={Boolean(drawerGroup)}
        onClose={() => setDrawerGroup(null)}
        size="sm"
        title={drawerGroup ? `${drawerGroup.title} · 完整排行` : ''}
        subtitle={
          drawerGroup
            ? `共 ${drawerGroup.items.length} ${drawerGroup.totalUnit} · 点击任意一项即可联动筛选下方列表`
            : undefined
        }
      >
        {drawerGroup && (
          <div className="space-y-4">
            <AegisInput
              prefixIcon={<Search className="w-3.5 h-3.5" />}
              placeholder="快速搜索名称或 IP..."
              value={drawerSearch}
              onChange={(e) => setDrawerSearch(e.target.value)}
            />
            <div className="divide-y divide-slate-200/75 dark:divide-white/[0.07]">
              {filteredEntries.map((entry, idx) => (
                <button
                  key={entry.key}
                  type="button"
                  onClick={() => handleSelect(drawerGroup.id, entry)}
                  className="w-full py-2.5 px-2 -mx-2 rounded-lg flex items-center justify-between gap-3 text-left hover:bg-slate-50/85 dark:hover:bg-white/[0.04] transition-colors"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span className="w-5 font-mono text-[11px] text-slate-400 tabular-nums shrink-0">
                      {String(idx + 1).padStart(2, '0')}
                    </span>
                    <span
                      className={`text-xs font-medium text-slate-900 dark:text-slate-100 truncate ${
                        drawerGroup.isMono ? 'font-mono tabular-nums' : ''
                      }`}
                    >
                      {entry.label}
                    </span>
                  </div>
                  <span
                    className={`text-xs font-mono font-semibold tabular-nums shrink-0 ${drawerGroup.accentClass}`}
                  >
                    {entry.count.toLocaleString()} {entry.unit}
                  </span>
                </button>
              ))}
            </div>
          </div>
        )}
      </AegisDrawer>
    </>
  );
}
