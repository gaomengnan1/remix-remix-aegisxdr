import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import {
  Check,
  Clock,
  Crosshair,
  Database,
  Filter,
  Ghost,
  Network,
  Search,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import {
  AssetListRecord,
  getAssetRiskMeta,
  ZombieConfig,
} from '../../data/assetListData';
import { AegisButton } from '../ui';
import { ZombieStatusBadge } from './ZombieStatusBadge';

type CauseFilter = 'all' | 'inactive_port' | 'no_access_only';

interface ZombieAssetPanelProps {
  open: boolean;
  zombieAssets: AssetListRecord[];
  config: ZombieConfig;
  activeSearchIp: string;
  anchorRef: React.RefObject<HTMLElement | null>;
  widthAnchorRef: React.RefObject<HTMLElement | null>;
  onLocateIp: (ip: string) => void;
  onOpenPorts: (asset: AssetListRecord) => void;
  onOpenDetail: (asset: AssetListRecord) => void;
  onOpenConfig: () => void;
  onShowZombieRowsOnly: () => void;
  onCollapse: () => void;
}

interface PanelCoords {
  top: number;
  left: number;
  width: number;
  maxHeight: number;
  arrowLeft: number;
}

export function ZombieAssetPanel({
  open,
  zombieAssets,
  config,
  activeSearchIp,
  anchorRef,
  widthAnchorRef,
  onLocateIp,
  onOpenPorts,
  onOpenDetail,
  onOpenConfig,
  onShowZombieRowsOnly,
  onCollapse,
}: ZombieAssetPanelProps) {
  const prefersReducedMotion = useReducedMotion();
  const panelRef = useRef<HTMLElement | null>(null);
  const [coords, setCoords] = useState<PanelCoords>({
    top: 0,
    left: 16,
    width: 320,
    maxHeight: 400,
    arrowLeft: 40,
  });
  const [causeFilter, setCauseFilter] = useState<CauseFilter>('all');
  const [panelSearch, setPanelSearch] = useState('');

  const inactivePortCount = useMemo(
    () => zombieAssets.filter((a) => a.inactivePortZombie === 1).length,
    [zombieAssets]
  );
  const noAccessOnlyCount = useMemo(
    () =>
      zombieAssets.filter((a) => a.noAccessZombie === 1 && a.inactivePortZombie === 0).length,
    [zombieAssets]
  );

  const filteredAssets = useMemo(() => {
    const q = panelSearch.trim().toLowerCase();
    return zombieAssets.filter((asset) => {
      if (causeFilter === 'inactive_port' && asset.inactivePortZombie !== 1) return false;
      if (
        causeFilter === 'no_access_only' &&
        !(asset.noAccessZombie === 1 && asset.inactivePortZombie === 0)
      ) {
        return false;
      }
      if (!q) return true;
      return (
        asset.ip.toLowerCase().includes(q) ||
        asset.name.toLowerCase().includes(q) ||
        asset.owner.toLowerCase().includes(q) ||
        asset.os.toLowerCase().includes(q)
      );
    });
  }, [zombieAssets, causeFilter, panelSearch]);

  useEffect(() => {
    if (!open) return;

    const updatePosition = () => {
      const anchorRect = anchorRef.current?.getBoundingClientRect();
      const widthRect = widthAnchorRef.current?.getBoundingClientRect();
      if (!anchorRect) return;

      const left = widthRect ? Math.round(widthRect.left) : 16;
      const width = widthRect
        ? Math.max(320, Math.round(widthRect.width))
        : Math.max(320, window.innerWidth - 32);
      const top = Math.round(anchorRect.bottom + 10);
      const anchorCenterX = anchorRect.left + anchorRect.width / 2;
      const arrowLeft = Math.round(
        Math.max(24, Math.min(width - 24, anchorCenterX - left))
      );
      const maxHeight = Math.max(280, Math.min(540, window.innerHeight - top - 16));

      setCoords({ top, left, width, maxHeight, arrowLeft });
    };

    updatePosition();

    const handlePointerDown = (e: MouseEvent) => {
      const target = e.target as Node;
      if (panelRef.current?.contains(target)) return;
      if (anchorRef.current?.contains(target)) return;
      onCollapse();
    };
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onCollapse();
    };

    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleEsc);
    window.addEventListener('resize', updatePosition);
    window.addEventListener('scroll', updatePosition, true);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleEsc);
      window.removeEventListener('resize', updatePosition);
      window.removeEventListener('scroll', updatePosition, true);
    };
  }, [open, anchorRef, widthAnchorRef, onCollapse]);

  useEffect(() => {
    if (!open) {
      setCauseFilter('all');
      setPanelSearch('');
    }
  }, [open]);

  const causeOptions: { id: CauseFilter; label: string; count: number }[] = [
    { id: 'all', label: '全部', count: zombieAssets.length },
    { id: 'inactive_port', label: '无活跃端口', count: inactivePortCount },
    { id: 'no_access_only', label: '仅无访问', count: noAccessOnlyCount },
  ];

  if (typeof document === 'undefined') return null;

  return createPortal(
    <AnimatePresence>
      {open && (
        <motion.section
          ref={panelRef}
          aria-label="僵尸资产治理"
          initial={prefersReducedMotion ? false : { opacity: 0, y: -6, scale: 0.992 }}
          animate={{ opacity: 1, y: 0, scale: 1 }}
          exit={prefersReducedMotion ? undefined : { opacity: 0, y: -6, scale: 0.992 }}
          transition={{ duration: 0.17, ease: [0.16, 1, 0.3, 1] }}
          style={{
            top: coords.top,
            left: coords.left,
            width: coords.width,
            maxHeight: coords.maxHeight,
          }}
          className="fixed z-[450] flex flex-col rounded-2xl border border-slate-200/95 dark:border-white/[0.14] bg-white/97 dark:bg-[#131C30]/97 backdrop-blur-2xl shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_26px_64px_-14px_rgba(15,23,42,0.24),0_10px_24px_-8px_rgba(124,58,237,0.12)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.08),0_30px_72px_-12px_rgba(0,0,0,0.88)]"
        >
          <span
            aria-hidden="true"
            style={{ left: coords.arrowLeft - 6 }}
            className="absolute -top-[6px] w-3 h-3 rotate-45 rounded-[2px] border-l border-t border-slate-200/95 dark:border-white/[0.14] bg-white dark:bg-[#131C30] pointer-events-none"
          />

          {/* 头部标题与快筛工具栏 */}
          <div className="relative shrink-0 px-4 py-3 border-b border-slate-200/80 dark:border-white/[0.08] flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-3 min-w-0">
              <div className="inline-flex items-center gap-2 shrink-0">
                <span className="w-7 h-7 rounded-lg bg-violet-500/10 dark:bg-violet-500/18 border border-violet-500/20 text-violet-600 dark:text-violet-300 flex items-center justify-center">
                  <Ghost className="w-4 h-4" />
                </span>
                <h3 className="text-[14.5px] font-semibold text-slate-900 dark:text-white font-display leading-none">
                  僵尸资产治理
                </h3>
                <span className="font-mono text-xs font-semibold text-violet-700 dark:text-violet-300 tabular-nums">
                  {zombieAssets.length} 台
                </span>
              </div>

              <span
                aria-hidden="true"
                className="hidden sm:inline-block w-px h-4 bg-slate-200 dark:bg-white/[0.1]"
              />

              <div className="inline-flex items-center p-0.5 rounded-xl bg-slate-100/90 dark:bg-slate-900/80 border border-slate-200/80 dark:border-white/[0.08]">
                {causeOptions.map((opt) => {
                  const active = causeFilter === opt.id;
                  return (
                    <button
                      key={opt.id}
                      type="button"
                      onClick={() => setCauseFilter(opt.id)}
                      className={`inline-flex items-center gap-1 h-[25px] px-2.5 rounded-lg text-xs transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        active
                          ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 font-semibold shadow-xs ring-1 ring-violet-500/20'
                          : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
                      }`}
                    >
                      <span>{opt.label}</span>
                      <span className="font-mono text-[11px] tabular-nums opacity-75">
                        {opt.count}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0 ml-auto">
              <div className="relative w-48">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  value={panelSearch}
                  onChange={(e) => setPanelSearch(e.target.value)}
                  placeholder="搜索 IP / 名称"
                  className="w-full h-[26px] pl-8 pr-6 rounded-lg border border-slate-200/90 dark:border-white/[0.1] bg-slate-50/85 dark:bg-slate-900/70 text-xs text-slate-800 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-violet-500"
                />
                {panelSearch && (
                  <button
                    type="button"
                    aria-label="清空搜索"
                    onClick={() => setPanelSearch('')}
                    className="absolute right-1.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-600 dark:hover:text-slate-200 cursor-pointer"
                  >
                    <X className="w-3 h-3" />
                  </button>
                )}
              </div>

              <AegisButton
                variant="default"
                size="table"
                leftIcon={<Filter className="w-3.5 h-3.5" />}
                onClick={onShowZombieRowsOnly}
              >
                仅看僵尸行
              </AegisButton>
              <AegisButton
                variant="subtle"
                size="table"
                leftIcon={<SlidersHorizontal className="w-3.5 h-3.5" />}
                onClick={onOpenConfig}
              >
                判定配置
              </AegisButton>
              <button
                type="button"
                aria-label="关闭僵尸资产面板"
                onClick={onCollapse}
                className="inline-flex items-center justify-center w-[26px] h-[26px] rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-white/[0.08] transition-colors cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          {/* 规则阈值微摘要条 */}
          <div className="shrink-0 px-4 py-2 bg-slate-50/80 dark:bg-white/[0.025] border-b border-slate-200/70 dark:border-white/[0.06] flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 font-mono tabular-nums">
              <span>
                <span className="text-slate-700 dark:text-slate-200 font-semibold">
                  {config.noAccessThresholdDays}
                </span>
                <span className="font-sans text-slate-400 dark:text-slate-500"> 天无访问</span>
              </span>
              <span className="text-slate-300 dark:text-slate-600">·</span>
              <span>
                <span className="text-slate-700 dark:text-slate-200 font-semibold">
                  {config.inactivePortThresholdDays}
                </span>
                <span className="font-sans text-slate-400 dark:text-slate-500"> 天探活失败</span>
              </span>
              <span className="text-slate-300 dark:text-slate-600">·</span>
              <span
                className={
                  config.probeEnabled
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : 'text-amber-600 dark:text-amber-400'
                }
              >
                定时探活{config.probeEnabled ? '运行中' : '已冻结'}
              </span>
            </div>
            <span className="hidden sm:inline text-[11px] text-slate-400 dark:text-slate-500">
              点击 IP 可定位下方台账对应行
            </span>
          </div>

          {/* 卡片滚动区 */}
          <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll p-4 rounded-b-2xl">
            {filteredAssets.length === 0 ? (
              <div className="py-12 text-center space-y-1.5">
                <p className="text-[13px] font-medium text-slate-600 dark:text-slate-300">
                  {zombieAssets.length === 0
                    ? '当前阈值下暂无僵尸资产'
                    : '没有匹配当前筛选条件的僵尸资产'}
                </p>
                <p className="text-xs text-slate-400 dark:text-slate-500">
                  {zombieAssets.length === 0
                    ? '所有资产均存在有效访问流量或活跃端口'
                    : '可尝试切换原因筛选或清空搜索词'}
                </p>
              </div>
            ) : (
              <div className="grid grid-cols-1 sm:grid-cols-[repeat(auto-fill,minmax(min(290px,calc((100%-26px)/3)),1fr))] gap-3">
                {filteredAssets.map((asset) => {
                  const isLocated = activeSearchIp.trim() === asset.ip;
                  const riskMeta = getAssetRiskMeta(asset.riskScore);
                  return (
                    <div
                      key={asset.id}
                      className={`group rounded-xl border p-3.5 transition-all flex flex-col justify-between gap-3 ${
                        isLocated
                          ? 'border-violet-400/85 dark:border-violet-400/55 bg-violet-50/65 dark:bg-violet-500/[0.1] shadow-[0_6px_20px_-8px_rgba(124,58,237,0.22)]'
                          : 'border-slate-200/90 dark:border-white/[0.08] bg-white dark:bg-[#172136]/85 hover:border-violet-300/80 dark:hover:border-violet-400/35 hover:shadow-[0_8px_24px_-10px_rgba(124,58,237,0.16)]'
                      }`}
                    >
                      <div className="space-y-2.5 min-w-0">
                        <div className="flex items-start justify-between gap-2.5">
                          <button
                            type="button"
                            title="点击定位下方台账对应行"
                            onClick={() => onLocateIp(asset.ip)}
                            className={`group/ip inline-flex items-center gap-1.5 px-2 py-1 -ml-1 min-w-0 rounded-lg font-mono text-[15px] font-semibold tabular-nums transition-colors cursor-pointer ${
                              isLocated
                                ? 'bg-violet-600 text-white'
                                : 'text-slate-900 dark:text-white hover:bg-violet-500/10 hover:text-violet-700 dark:hover:text-violet-300'
                            }`}
                          >
                            {isLocated ? (
                              <Check className="w-3.5 h-3.5 shrink-0" />
                            ) : (
                              <Crosshair className="w-3.5 h-3.5 shrink-0 text-slate-400 group-hover/ip:text-violet-500 transition-colors" />
                            )}
                            <span className="truncate">{asset.ip}</span>
                          </button>

                          {asset.inactivePortZombie === 1 ? (
                            <span className="shrink-0 rounded-md border border-slate-200/85 dark:border-white/[0.08] bg-slate-100/80 dark:bg-white/[0.05] px-2 py-0.5 text-[11px] font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap">
                              无活跃端口（已清零）
                            </span>
                          ) : (
                            <span
                              className={`shrink-0 font-mono text-xs font-semibold tabular-nums whitespace-nowrap ${riskMeta.textClass}`}
                            >
                              风险 {asset.riskScore}
                            </span>
                          )}
                        </div>

                        <div className="flex flex-wrap items-center gap-1.5">
                          <ZombieStatusBadge asset={asset} size="compact" mode="all" nowrap />
                        </div>

                        <div className="grid grid-cols-2 divide-x divide-slate-200/75 dark:divide-white/[0.07] rounded-xl bg-slate-50/90 dark:bg-white/[0.03] border border-slate-200/65 dark:border-white/[0.06] py-2">
                          <div className="px-3 flex items-center justify-between gap-2 text-[11px] tabular-nums">
                            <span className="text-slate-500 dark:text-slate-400">连续无访问</span>
                            <span
                              className={`font-mono font-semibold ${
                                asset.noAccessZombie === 1
                                  ? 'text-violet-700 dark:text-violet-300'
                                  : 'text-slate-700 dark:text-slate-200'
                              }`}
                            >
                              {asset.noAccessDays}d
                            </span>
                          </div>
                          <div className="px-3 flex items-center justify-between gap-2 text-[11px] tabular-nums">
                            <span className="text-slate-500 dark:text-slate-400">探活失败</span>
                            <span
                              className={`font-mono font-semibold ${
                                asset.inactivePortZombie === 1
                                  ? 'text-amber-600 dark:text-amber-400'
                                  : 'text-slate-700 dark:text-slate-200'
                              }`}
                            >
                              {asset.probeFailDays}d
                            </span>
                          </div>
                        </div>
                      </div>

                      <div className="pt-2.5 border-t border-slate-100 dark:border-white/[0.06] flex items-center justify-between gap-2">
                        <span className="inline-flex items-center gap-1 text-[11px] font-mono text-slate-400 dark:text-slate-500 tabular-nums truncate">
                          <Clock className="w-3 h-3 shrink-0" />
                          <span className="truncate">{asset.lastAccessAt}</span>
                        </span>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <button
                            type="button"
                            onClick={() => onOpenPorts(asset)}
                            className="inline-flex items-center gap-1 h-[26px] px-2.5 rounded-lg border border-slate-200/90 dark:border-white/[0.1] bg-slate-50/85 dark:bg-white/[0.04] text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-white dark:hover:bg-white/[0.09] hover:border-slate-300 transition-colors cursor-pointer whitespace-nowrap"
                          >
                            <Network className="w-3 h-3" />
                            <span>端口 ({asset.ports.length})</span>
                          </button>
                          <button
                            type="button"
                            onClick={() => onOpenDetail(asset)}
                            className="inline-flex items-center gap-1 h-[26px] px-2.5 rounded-lg border border-violet-500/25 dark:border-violet-400/25 bg-violet-500/[0.08] dark:bg-violet-500/[0.14] text-xs font-medium text-violet-700 dark:text-violet-300 hover:bg-violet-500/[0.14] transition-colors cursor-pointer whitespace-nowrap"
                          >
                            <Database className="w-3 h-3" />
                            <span>详情</span>
                          </button>
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </motion.section>
      )}
    </AnimatePresence>,
    document.body
  );
}
