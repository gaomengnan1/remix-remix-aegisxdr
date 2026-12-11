import React, { useMemo, useState } from 'react';
import {
  ArrowLeft,
  ChevronRight,
  Eye,
  History,
  Layers,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Waypoints,
  X,
} from 'lucide-react';
import { DrillLevel, NetworkAsset, NetworkSubnet, NetworkZone } from '../types/topology';
import {
  ExposureQueryResult,
  IndirectLayoutStyle,
  IpTrafficDirectionFilter,
  V2RelationSearchQuery,
  View3VersionSnapshot,
  ViewKey,
} from '../types/threeView';
import { ScalePreset, SubnetCountPreset, ZoneCountPreset } from '../data/scaleGenerator';
import { AggregationMode } from '../engine/clusterLayoutEngine';

interface ThreeViewTopBarProps {
  /** 返回 AegisXDR 主平台 */
  onExitPlatform?: () => void;
  activeView: ViewKey;
  onChangeView: (v: ViewKey) => void;
  scalePreset: ScalePreset;
  onChangeScale: (s: ScalePreset) => void;
  zoneCountPreset: ZoneCountPreset;
  onChangeZoneCount: (z: ZoneCountPreset) => void;
  subnetCountPreset: SubnetCountPreset;
  onChangeSubnetCount: (s: SubnetCountPreset) => void;
  zones: NetworkZone[];
  subnets: NetworkSubnet[];
  visibleZones?: NetworkZone[];
  visibleSubnets?: NetworkSubnet[];
  assets: NetworkAsset[];
  drillLevel: DrillLevel;
  activeZoneId: string | null;
  activeSubnetId: string | null;
  activeIpId: string | null;
  activePortId: string | null;
  onResetGlobal: () => void;
  onStepUp: () => void;
  onDrillZone: (id: string) => void;
  onDrillSubnet: (id: string) => void;
  onDrillIp: (id: string) => void;
  onDrillPort: (assetId: string, portId: string) => void;
  onOpenHistory: () => void;
  onReplayGuide?: () => void;
  onResetCamera: () => void;
  aggregationMode: AggregationMode;
  onChangeAggregationMode: (m: AggregationMode) => void;
  // Status banners
  exposureQuery: ExposureQueryResult | null;
  onClearExposureQuery: () => void;
  v2RelationQuery?: V2RelationSearchQuery;
  v2RelationMatchCount?: number;
  onClearV2RelationQuery?: () => void;
  isSimulatingDrafts: boolean;
  pendingDraftCount: number;
  onStopSimulation: () => void;
  previewSnapshot: View3VersionSnapshot | null;
  onExitPreviewSnapshot: () => void;
  onRestoreFromPreview: (snap: View3VersionSnapshot) => void;
  // Temporary L4 layout comparison toggle (环形极简 vs 左右分区)
  ipTrafficFilter?: IpTrafficDirectionFilter;
  indirectLayoutStyle?: IndirectLayoutStyle;
  onChangeIndirectLayoutStyle?: (style: IndirectLayoutStyle) => void;
}

const VIEW_TABS: Array<{
  key: ViewKey;
  short: string;
  label: string;
  icon: React.FC<{ className?: string }>;
}> = [
  { key: 'view1', short: '图一', label: '全网可达', icon: Waypoints },
  { key: 'view2', short: '图二', label: '真实访问与规范治理', icon: ShieldAlert },
  { key: 'view3', short: '图三', label: '实际策略可达', icon: ShieldCheck },
];

const SCALE_OPTIONS: ScalePreset[] = [14, 500, 1000, 2000, 3000];
const ZONE_OPTIONS: ZoneCountPreset[] = [1, 2, 4, 6, 8];
const SUBNET_OPTIONS: Array<{ value: SubnetCountPreset; label: string }> = [
  { value: 'auto', label: '自动网段' },
  { value: 1, label: '1 网段/区' },
  { value: 2, label: '2 网段/区' },
  { value: 3, label: '3 网段/区' },
  { value: 4, label: '4 网段/区' },
  { value: 6, label: '6 网段/区' },
  { value: 8, label: '8 网段/区' },
  { value: 'mixed', label: '混合(含单段)' },
];

export const ThreeViewTopBar: React.FC<ThreeViewTopBarProps> = ({
  onExitPlatform,
  activeView,
  onChangeView,
  scalePreset,
  onChangeScale,
  zoneCountPreset,
  onChangeZoneCount,
  subnetCountPreset,
  onChangeSubnetCount,
  zones,
  subnets,
  visibleZones,
  visibleSubnets,
  assets,
  drillLevel,
  activeZoneId,
  activeSubnetId,
  activeIpId,
  activePortId,
  onResetGlobal,
  onStepUp,
  onDrillZone,
  onDrillSubnet,
  onDrillIp,
  onDrillPort,
  onOpenHistory,
  onReplayGuide,
  onResetCamera,
  aggregationMode,
  onChangeAggregationMode,
  exposureQuery,
  onClearExposureQuery,
  v2RelationQuery,
  v2RelationMatchCount,
  onClearV2RelationQuery,
  isSimulatingDrafts,
  pendingDraftCount,
  onStopSimulation,
  previewSnapshot,
  onExitPreviewSnapshot,
  onRestoreFromPreview,
  ipTrafficFilter,
  indirectLayoutStyle,
  onChangeIndirectLayoutStyle,
}) => {
  const [query, setQuery] = useState('');
  const [searchFocused, setSearchFocused] = useState(false);

  const searchResults = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return [];
    const items: Array<{
      key: string;
      tag: string;
      title: string;
      sub: string;
      action: () => void;
    }> = [];

    for (const z of zones) {
      if (z.name.toLowerCase().includes(q) || z.code.toLowerCase().includes(q)) {
        items.push({
          key: `z-${z.id}`,
          tag: '区域',
          title: z.name,
          sub: z.code,
          action: () => onDrillZone(z.id),
        });
      }
      if (items.length >= 10) return items;
    }

    for (const s of subnets) {
      if (s.cidr.toLowerCase().includes(q) || s.name.toLowerCase().includes(q)) {
        items.push({
          key: `s-${s.id}`,
          tag: '网段',
          title: s.cidr,
          sub: s.name,
          action: () => onDrillSubnet(s.id),
        });
      }
      if (items.length >= 10) return items;
    }

    for (const a of assets) {
      if (a.ip.toLowerCase().includes(q) || a.hostname.toLowerCase().includes(q)) {
        items.push({
          key: `ip-${a.id}`,
          tag: 'IP',
          title: a.ip,
          sub: `${a.hostname} · ${a.ports.length} 端口`,
          action: () => onDrillIp(a.id),
        });
      } else {
        for (const pt of a.ports) {
          if (
            String(pt.port) === q ||
            pt.service.toLowerCase().includes(q) ||
            `${a.ip}:${pt.port}`.includes(q)
          ) {
            items.push({
              key: `pt-${pt.id}`,
              tag: '端口',
              title: `${a.ip}:${pt.port}`,
              sub: `${pt.protocol} · ${pt.service}`,
              action: () => onDrillPort(a.id, pt.id),
            });
            break;
          }
        }
      }
      if (items.length >= 12) break;
    }
    return items;
  }, [query, zones, subnets, assets, onDrillZone, onDrillSubnet, onDrillIp, onDrillPort]);

  const effZones = visibleZones && visibleZones.length > 0 ? visibleZones : zones;
  const effSubnets = visibleSubnets && visibleSubnets.length > 0 ? visibleSubnets : subnets;
  const isSingleZone = effZones.length <= 1;
  const activeZone =
    zones.find((z) => z.id === activeZoneId) ?? (isSingleZone ? effZones[0] : undefined);
  const activeZoneSubnets = activeZone
    ? effSubnets.filter((s) => s.zoneId === activeZone.id)
    : [];
  const isSingleSubnetZone = Boolean(activeZone) && activeZoneSubnets.length <= 1;
  const activeSubnet = subnets.find((s) => s.id === activeSubnetId);
  const activeAsset = assets.find((a) => a.id === activeIpId);
  const activePort = activeAsset?.ports.find((p) => p.id === activePortId);

  const levelBadge =
    drillLevel === 'port'
      ? 'L4 端口'
      : drillLevel === 'ip'
      ? 'L4 单 IP'
      : drillLevel === 'subnet'
      ? isSingleSubnetZone
        ? 'L3 IP 展开'
        : 'L3 网段 IP'
      : drillLevel === 'zone'
      ? 'L2 区域网段'
      : isSingleZone
      ? 'L2 区域网段'
      : 'L1 全网区域';

  const canStepUp =
    isSingleZone && isSingleSubnetZone
      ? drillLevel === 'ip' || drillLevel === 'port'
      : isSingleZone
      ? drillLevel !== 'global' && drillLevel !== 'zone'
      : drillLevel !== 'global';

  return (
    <div className="pointer-events-none fixed inset-x-0 top-0 z-30 flex flex-col items-center gap-2 px-3 pt-2.5">
      {/* Main Slim Top Bar */}
      <div className="aegis-panel pointer-events-auto flex w-full max-w-[1680px] flex-wrap items-center justify-between gap-2 rounded-2xl px-3 py-1.5">
        {/* Brand + Three Views */}
        <div className="flex items-center gap-2.5">
          <div className="flex items-center gap-2 pr-1">
            {onExitPlatform && (
              <button
                type="button"
                onClick={onExitPlatform}
                title="返回安全运营平台"
                aria-label="返回安全运营平台"
                className="flex h-7 items-center gap-1 rounded-lg border border-slate-700/70 bg-slate-950/55 px-2 text-[11px] text-slate-300 transition-colors hover:border-indigo-400/45 hover:bg-indigo-500/15 hover:text-white cursor-pointer"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">返回平台</span>
              </button>
            )}
            <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-gradient-to-br from-indigo-500/80 to-teal-400/70 text-white shadow-sm">
              <Layers className="h-4 w-4" />
            </div>
            <div className="hidden leading-tight xl:block">
              <div className="text-[12px] font-semibold tracking-wide text-slate-100">
                全局风险可视化视图
              </div>
              <div className="text-[10px] text-slate-400">四级拓扑 · 三维联动</div>
            </div>
          </div>

          <div className="flex items-center gap-1 rounded-xl border border-slate-700/60 bg-slate-950/60 p-0.5">
            {VIEW_TABS.map((t) => {
              const Icon = t.icon;
              const active = activeView === t.key;
              return (
                <button
                  key={t.key}
                  type="button"
                  onClick={() => onChangeView(t.key)}
                  className={`flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-[11.5px] font-medium transition-all cursor-pointer ${
                    active
                      ? 'bg-indigo-500/25 text-white shadow-inner ring-1 ring-indigo-400/50'
                      : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
                  }`}
                >
                  <Icon className={`h-3.5 w-3.5 ${active ? 'text-teal-300' : 'text-slate-500'}`} />
                  <span className="text-[10px] text-slate-400">{t.short}</span>
                  <span>{t.label}</span>
                  {t.key === 'view3' && pendingDraftCount > 0 && (
                    <span className="rounded-full bg-amber-500/25 px-1.5 py-0.2 text-[10px] font-semibold text-amber-300 ring-1 ring-amber-400/40">
                      {pendingDraftCount}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </div>

        {/* Unified Search + Scale Presets + History */}
        <div className="flex items-center gap-2">
          {/* Search */}
          <div className="relative">
            <div className="flex items-center gap-1.5 rounded-xl border border-slate-700/60 bg-slate-950/60 px-2.5 py-1 text-[11.5px] text-slate-200 focus-within:border-indigo-400/60">
              <Search className="h-3.5 w-3.5 text-slate-400" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                onFocus={() => setSearchFocused(true)}
                onBlur={() => setTimeout(() => setSearchFocused(false), 180)}
                placeholder="搜 IP / 主机 / 端口 / 网段..."
                className="w-36 bg-transparent text-[11.5px] text-slate-100 placeholder-slate-500 outline-none sm:w-44"
              />
              {query && (
                <button
                  type="button"
                  onClick={() => setQuery('')}
                  className="text-slate-500 hover:text-slate-200 cursor-pointer"
                >
                  <X className="h-3 w-3" />
                </button>
              )}
            </div>
            {searchFocused && query.trim().length > 0 && (
              <div className="aegis-panel aegis-scroll absolute right-0 top-9 z-50 max-h-64 w-72 overflow-y-auto rounded-xl p-1.5 shadow-2xl">
                {searchResults.length === 0 ? (
                  <div className="px-2.5 py-3 text-center text-[11px] text-slate-400">
                    未找到匹配资产或端口
                  </div>
                ) : (
                  searchResults.map((item) => (
                    <button
                      key={item.key}
                      type="button"
                      onMouseDown={(e) => {
                        e.preventDefault();
                        item.action();
                        setQuery('');
                        setSearchFocused(false);
                      }}
                      className="flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-1.5 text-left hover:bg-slate-800/70 cursor-pointer"
                    >
                      <div className="min-w-0">
                        <div className="truncate font-mono text-[11.5px] text-slate-100">
                          {item.title}
                        </div>
                        <div className="truncate text-[10px] text-slate-400">{item.sub}</div>
                      </div>
                      <span className="shrink-0 rounded bg-indigo-500/20 px-1.5 py-0.5 text-[10px] text-indigo-300">
                        {item.tag}
                      </span>
                    </button>
                  ))
                )}
              </div>
            )}
          </div>

          {/* Scale Preset */}
          <div className="hidden items-center gap-1 rounded-xl border border-slate-700/60 bg-slate-950/60 px-2 py-1 text-[11px] text-slate-300 md:flex">
            <span className="text-[10px] text-slate-500">规模</span>
            <select
              value={scalePreset}
              onChange={(e) => onChangeScale(Number(e.target.value) as ScalePreset)}
              className="bg-transparent font-mono text-[11px] text-slate-100 outline-none cursor-pointer"
            >
              {SCALE_OPTIONS.map((opt) => (
                <option key={opt} value={opt} className="bg-slate-900 text-slate-100">
                  {opt} IP
                </option>
              ))}
            </select>
            <span className="text-slate-700">|</span>
            <select
              value={zoneCountPreset}
              onChange={(e) => onChangeZoneCount(Number(e.target.value) as ZoneCountPreset)}
              className="bg-transparent text-[11px] text-slate-100 outline-none cursor-pointer"
              title="模拟安全区域数量"
            >
              {ZONE_OPTIONS.map((z) => (
                <option key={z} value={z} className="bg-slate-900 text-slate-100">
                  {z} 区域
                </option>
              ))}
            </select>
            <span className="text-slate-700">|</span>
            <select
              value={String(subnetCountPreset)}
              onChange={(e) => {
                const raw = e.target.value;
                const next: SubnetCountPreset =
                  raw === 'auto' || raw === 'mixed'
                    ? raw
                    : (Number(raw) as SubnetCountPreset);
                onChangeSubnetCount(next);
              }}
              className="bg-transparent text-[11px] text-slate-100 outline-none cursor-pointer"
              title="模拟每个区域包含的网段数量（单网段区域自动直展 IP）"
            >
              {SUBNET_OPTIONS.map((opt) => (
                <option
                  key={String(opt.value)}
                  value={String(opt.value)}
                  className="bg-slate-900 text-slate-100"
                >
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          {/* Cluster Aggregation Toggle (applies to L1 Zone / L2 Subnet overview; L4 IP/Port unchanged) */}
          <div
            className="flex items-center rounded-xl border border-slate-700/60 bg-slate-950/60 p-0.5 text-[11px]"
            title="切换区域/网段粒子球聚合或全量展开（单 IP 与端口聚焦保持不变）"
          >
            <button
              type="button"
              onClick={() => onChangeAggregationMode('auto')}
              className={`rounded-lg px-2 py-1 font-medium transition-colors cursor-pointer ${
                aggregationMode === 'auto'
                  ? 'bg-indigo-500/30 text-indigo-100 ring-1 ring-indigo-400/50'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              聚合
            </button>
            <button
              type="button"
              onClick={() => onChangeAggregationMode('expanded')}
              className={`rounded-lg px-2 py-1 font-medium transition-colors cursor-pointer ${
                aggregationMode === 'expanded'
                  ? 'bg-indigo-500/30 text-indigo-100 ring-1 ring-indigo-400/50'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              展开
            </button>
          </div>

          <button
            type="button"
            onClick={onResetCamera}
            title="重置视角"
            className="flex items-center gap-1 rounded-xl border border-slate-700/60 bg-slate-950/60 px-2 py-1.5 text-[11px] text-slate-300 hover:border-slate-500 hover:text-white cursor-pointer"
          >
            <RotateCcw className="h-3.5 w-3.5" />
          </button>

          {onReplayGuide && (
            <button
              type="button"
              onClick={onReplayGuide}
              title="重新播放 3D 全局视图操作指引"
              className="flex items-center gap-1.5 rounded-xl border border-cyan-400/35 bg-cyan-500/12 px-2.5 py-1.5 text-[11px] font-medium text-cyan-200 transition hover:border-cyan-400/65 hover:bg-cyan-500/22 hover:text-white cursor-pointer"
            >
              <Sparkles className="h-3.5 w-3.5 text-cyan-300" />
              <span className="hidden sm:inline">操作指引</span>
            </button>
          )}

          <button
            type="button"
            onClick={onOpenHistory}
            className="flex items-center gap-1.5 rounded-xl border border-slate-700/60 bg-slate-950/60 px-2.5 py-1.5 text-[11px] font-medium text-slate-200 hover:border-indigo-400/60 hover:text-white cursor-pointer"
          >
            <History className="h-3.5 w-3.5 text-indigo-300" />
            <span className="hidden sm:inline">
              {activeView === 'view1'
                ? '沙盘对比'
                : activeView === 'view2'
                ? '变化记录'
                : '变更历史'}
            </span>
          </button>
        </div>
      </div>

      {/* Floating Breadcrumb + Active Mode Banner Row */}
      <div className="flex flex-wrap items-center justify-center gap-2">
        <div className="aegis-capsule pointer-events-auto flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[11px] text-slate-300">
          {canStepUp && (
            <button
              type="button"
              onClick={onStepUp}
              className="flex items-center gap-1 rounded-full bg-slate-800/80 px-2 py-0.5 text-[10.5px] text-slate-200 hover:bg-indigo-500/30 cursor-pointer"
            >
              <ArrowLeft className="h-3 w-3" />
              上一级
            </button>
          )}
          <span className="rounded-full bg-indigo-500/20 px-2 py-0.5 text-[10px] font-semibold text-indigo-300">
            {levelBadge}
          </span>

          {!isSingleZone && (
            <button
              type="button"
              onClick={onResetGlobal}
              className={`hover:text-white cursor-pointer ${
                drillLevel === 'global' ? 'font-semibold text-white' : 'text-slate-400'
              }`}
            >
              全网
            </button>
          )}

          {activeZone && (
            <>
              {!isSingleZone && <ChevronRight className="h-3 w-3 text-slate-600" />}
              <button
                type="button"
                onClick={() => (isSingleZone ? onResetGlobal() : onDrillZone(activeZone.id))}
                className={`flex items-center gap-1 hover:text-white cursor-pointer ${
                  drillLevel === 'zone' || (isSingleZone && drillLevel === 'global')
                    ? 'font-semibold text-white'
                    : 'text-slate-400'
                }`}
              >
                <span
                  className="inline-block h-1.5 w-1.5 rounded-full"
                  style={{ background: activeZone.color }}
                />
                <span>{activeZone.name}</span>
                {activeZoneSubnets.length > 1 && (
                  <span className="rounded bg-slate-800/90 px-1 py-0.2 text-[9.5px] font-normal text-slate-400">
                    {activeZoneSubnets.length} 网段
                  </span>
                )}
              </button>
            </>
          )}

          {activeSubnet && (
            <>
              <ChevronRight className="h-3 w-3 text-slate-600" />
              <button
                type="button"
                onClick={() => onDrillSubnet(activeSubnet.id)}
                className={`flex items-center gap-1 font-mono hover:text-white cursor-pointer ${
                  drillLevel === 'subnet' ? 'font-semibold text-white' : 'text-slate-400'
                }`}
              >
                <span>{activeSubnet.cidr}</span>
                {isSingleSubnetZone && (
                  <span className="rounded bg-teal-500/20 px-1 py-0.2 font-sans text-[9.5px] font-medium text-teal-300">
                    单网段直展
                  </span>
                )}
              </button>
            </>
          )}

          {activeAsset && (
            <>
              <ChevronRight className="h-3 w-3 text-slate-600" />
              <button
                type="button"
                onClick={() => onDrillIp(activeAsset.id)}
                className={`font-mono hover:text-white cursor-pointer ${
                  drillLevel === 'ip' ? 'font-semibold text-amber-300' : 'text-slate-400'
                }`}
              >
                {activeAsset.ip}
              </button>
            </>
          )}

          {activePort && (
            <>
              <ChevronRight className="h-3 w-3 text-slate-600" />
              <span className="font-mono font-semibold text-teal-300">
                {activePort.port} · {activePort.service}
              </span>
            </>
          )}
        </div>

        {/* Temporary L4 Layout Comparison Switcher (环形极简 vs 左右分区) */}
        {drillLevel === 'ip' &&
          (activeView === 'view2' || activeView === 'view3') &&
          (ipTrafficFilter === 'indirect' || ipTrafficFilter === 'both') &&
          onChangeIndirectLayoutStyle && (
            <div className="aegis-capsule pointer-events-auto flex items-center gap-1.5 rounded-full border border-indigo-400/45 bg-slate-950/85 px-2.5 py-1 text-[11px] shadow-lg">
              <span className="text-[10px] text-slate-400">布局对比(临时)</span>
              <div className="flex items-center gap-0.5 rounded-full bg-slate-900/90 p-0.5">
                <button
                  type="button"
                  onClick={() => onChangeIndirectLayoutStyle('radial_clean')}
                  className={`rounded-full px-2.5 py-0.5 text-[10.5px] font-medium transition cursor-pointer ${
                    (indirectLayoutStyle ?? 'radial_clean') === 'radial_clean'
                      ? 'bg-indigo-500/35 text-indigo-100 ring-1 ring-indigo-400/55'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  环形极简
                </button>
                <button
                  type="button"
                  onClick={() => onChangeIndirectLayoutStyle('split_lr')}
                  className={`rounded-full px-2.5 py-0.5 text-[10.5px] font-medium transition cursor-pointer ${
                    indirectLayoutStyle === 'split_lr'
                      ? 'bg-teal-500/30 text-teal-100 ring-1 ring-teal-400/55'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  左右分区
                </button>
              </div>
            </div>
          )}

        {/* View 2 Active Exposure Query Banner */}
        {activeView === 'view2' && exposureQuery && (
          <div className="aegis-capsule pointer-events-auto flex items-center gap-2 rounded-full border border-amber-400/40 bg-amber-950/60 px-3 py-1 text-[11px] text-amber-100">
            <span className="h-2 w-2 rounded-full bg-amber-400" />
            <span>
              规范查询：{exposureQuery.ruleKind === 'ops_port' ? '运维端口' : '数据库端口'}（阈值{' '}
              {exposureQuery.threshold}）
            </span>
            <span className="text-amber-300 font-semibold">
              异常端口 {exposureQuery.anomalyPorts.length} / {exposureQuery.checkedPortCount}
            </span>
            <button
              type="button"
              onClick={onClearExposureQuery}
              className="rounded-full bg-amber-400/20 px-1.5 py-0.5 text-[10px] hover:bg-amber-400/35 cursor-pointer"
            >
              清除高亮
            </button>
          </div>
        )}

        {/* View 2 Active Relation Search Banner */}
        {activeView === 'view2' &&
          v2RelationQuery &&
          (v2RelationQuery.srcIp.trim() ||
            v2RelationQuery.dstIp.trim() ||
            v2RelationQuery.dstPort.trim()) && (
            <div className="aegis-capsule pointer-events-auto flex items-center gap-2 rounded-full border border-indigo-400/45 bg-indigo-950/70 px-3 py-1 text-[11px] text-indigo-100">
              <Search className="h-3 w-3 text-indigo-300" />
              <span className="font-mono text-[10.5px]">
                {[
                  v2RelationQuery.srcIp.trim() ? `源:${v2RelationQuery.srcIp.trim()}` : '',
                  v2RelationQuery.dstIp.trim() ? `目:${v2RelationQuery.dstIp.trim()}` : '',
                  v2RelationQuery.dstPort.trim() ? `端口:${v2RelationQuery.dstPort.trim()}` : '',
                ]
                  .filter(Boolean)
                  .join(' · ')}
              </span>
              <span className="font-semibold text-teal-300">
                命中 {v2RelationMatchCount ?? 0} 条
              </span>
              {onClearV2RelationQuery && (
                <button
                  type="button"
                  onClick={onClearV2RelationQuery}
                  className="rounded-full bg-indigo-400/20 px-1.5 py-0.5 text-[10px] hover:bg-indigo-400/35 cursor-pointer"
                >
                  清除检索
                </button>
              )}
            </div>
          )}

        {/* View 3 Draft Simulation Banner */}
        {activeView === 'view3' && isSimulatingDrafts && !previewSnapshot && (
          <div className="aegis-capsule pointer-events-auto flex items-center gap-2 rounded-full border border-cyan-400/45 bg-cyan-950/65 px-3 py-1 text-[11px] text-cyan-100">
            <Eye className="h-3.5 w-3.5 text-cyan-300" />
            <span>正在模拟预览策略草稿变化（未下发生效）</span>
            <button
              type="button"
              onClick={onStopSimulation}
              className="rounded-full bg-cyan-400/20 px-1.5 py-0.5 text-[10px] hover:bg-cyan-400/35 cursor-pointer"
            >
              退出模拟
            </button>
          </div>
        )}

        {/* View 3 Read-Only Historical Version Banner */}
        {activeView === 'view3' && previewSnapshot && (
          <div className="aegis-capsule pointer-events-auto flex items-center gap-2 rounded-full border border-indigo-400/50 bg-indigo-950/75 px-3 py-1 text-[11px] text-indigo-100">
            <History className="h-3.5 w-3.5 text-indigo-300" />
            <span>只读历史版本：{previewSnapshot.version}（不可直接修改）</span>
            <button
              type="button"
              onClick={() => onRestoreFromPreview(previewSnapshot)}
              className="rounded-full bg-indigo-500/40 px-2 py-0.5 text-[10px] font-medium hover:bg-indigo-500/60 cursor-pointer"
            >
              生成恢复草稿
            </button>
            <button
              type="button"
              onClick={onExitPreviewSnapshot}
              className="rounded-full bg-slate-700/70 px-1.5 py-0.5 text-[10px] hover:bg-slate-600 cursor-pointer"
            >
              返回当前
            </button>
          </div>
        )}
      </div>
    </div>
  );
};
