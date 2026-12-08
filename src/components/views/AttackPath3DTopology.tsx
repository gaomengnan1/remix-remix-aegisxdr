import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { motion, useReducedMotion } from 'motion/react';
import { ChevronDown, PanelLeftClose, ShieldAlert, ShieldBan, ShieldCheck, X } from 'lucide-react';

export type SubnetId = '10.24.0.0/16' | '172.16.0.0/16' | '192.168.40.0/24';

export interface SubnetSummary {
  id: SubnetId;
  name: string;
  totalIps: number;
  unresolvedIps: number;
  hasExp: boolean;
  publicExposedIps?: number;
  lateralOnlyIps?: number;
  lateralExposedPorts?: number;
}

interface AttackPath3DTopologyProps {
  activeIp: string;
  activeHostname: string;
  activeSubnet: SubnetId;
  activeExternalEndpoint: string;
  activeProtocol: string;
  isEntryExposed: boolean;
  isLateralExposed?: boolean;
  lateralExposedPortsCount?: number;
  hasActivePublicEndpoint?: boolean;
  isFullyConverged: boolean;
  subnets: SubnetSummary[];
  selectedSubnetFilter: SubnetId | 'all';
  isExposedEntryFilterActive: boolean;
  onSelectSubnet: (subnet: SubnetId) => void;
  onToggleExposedEntryFilter: () => void;
  onResetTopologyFilters?: () => void;
  singleIpFocus?: boolean;
}

const EASE_OUT_EXPO: [number, number, number, number] = [0.16, 1, 0.3, 1];

/** 2.5D 玻璃悬浮基座圆盘 */
function IsoGlassPad({
  cx,
  cy,
  rx,
  ry,
  accentColor,
  active,
  ripple = false,
}: {
  cx: number;
  cy: number;
  rx: number;
  ry: number;
  accentColor?: string;
  active?: boolean;
  ripple?: boolean;
}) {
  return (
    <g>
      <ellipse
        cx={cx}
        cy={cy + 9}
        rx={rx * 1.06}
        ry={ry * 1.08}
        className="fill-slate-900/[0.1] dark:fill-black/55"
      />
      {ripple && active && accentColor && (
        <ellipse
          cx={cx}
          cy={cy + 1}
          rx={rx + 4}
          ry={ry + 2}
          fill="none"
          stroke={accentColor}
          strokeWidth="1.5"
          className="animate-iso-ripple"
        />
      )}
      {active && accentColor && (
        <ellipse
          cx={cx}
          cy={cy + 2}
          rx={rx + 5}
          ry={ry + 3}
          fill="none"
          stroke={accentColor}
          strokeWidth="1.5"
          strokeOpacity="0.45"
        />
      )}
      <path
        d={`M ${cx - rx} ${cy} A ${rx} ${ry} 0 0 0 ${cx + rx} ${cy} L ${cx + rx} ${cy + 6} A ${rx} ${ry} 0 0 1 ${cx - rx} ${cy + 6} Z`}
        className="fill-slate-300/80 dark:fill-slate-800/95"
      />
      <ellipse
        cx={cx}
        cy={cy}
        rx={rx}
        ry={ry}
        className="fill-white/95 dark:fill-[#1A2642] stroke-slate-300/90 dark:stroke-white/15"
        strokeWidth="1.2"
      />
      {active && accentColor && (
        <ellipse
          cx={cx}
          cy={cy}
          rx={rx}
          ry={ry}
          fill={accentColor}
          fillOpacity="0.09"
          stroke={accentColor}
          strokeWidth="1.4"
        />
      )}
      <ellipse
        cx={cx}
        cy={cy}
        rx={rx * 0.74}
        ry={ry * 0.72}
        fill="none"
        className="stroke-slate-200 dark:stroke-white/[0.09]"
        strokeWidth="0.9"
        strokeDasharray="3 3"
      />
    </g>
  );
}

/** 2.5D 立体等轴测立方模块辅助 */
function IsoBox({
  cx,
  cy,
  dx,
  dy,
  h,
  topFill,
  leftFill,
  rightFill,
  stroke = 'rgba(255,255,255,0.28)',
}: {
  cx: number;
  cy: number;
  dx: number;
  dy: number;
  h: number;
  topFill: string;
  leftFill: string;
  rightFill: string;
  stroke?: string;
}) {
  const topY = cy - h;
  const pTop = `M ${cx} ${topY - dy} L ${cx + dx} ${topY} L ${cx} ${topY + dy} L ${cx - dx} ${topY} Z`;
  const pLeft = `M ${cx - dx} ${topY} L ${cx} ${topY + dy} L ${cx} ${cy + dy} L ${cx - dx} ${cy} Z`;
  const pRight = `M ${cx} ${topY + dy} L ${cx + dx} ${topY} L ${cx + dx} ${cy} L ${cx} ${cy + dy} Z`;

  return (
    <g strokeLinejoin="round">
      <path d={pLeft} fill={leftFill} />
      <path d={pRight} fill={rightFill} />
      <path d={pTop} fill={topFill} stroke={stroke} strokeWidth="0.8" />
    </g>
  );
}

/** 2.5D 互联网威胁球体图标 */
function Icon25DInternet({
  cx,
  cy,
  active,
  uid,
}: {
  cx: number;
  cy: number;
  active: boolean;
  uid: string;
}) {
  const gradSphere = active ? `inetHot-${uid}` : `inetSafe-${uid}`;
  return (
    <g transform={`translate(${cx}, ${cy}) scale(0.84) translate(${-cx}, ${-cy})`}>
      <IsoGlassPad
        cx={cx}
        cy={cy + 26}
        rx={42}
        ry={18}
        accentColor={active ? '#F43F5E' : '#10B981'}
        active
        ripple={active}
      />
      <g className={active ? 'animate-iso-float' : ''}>
        <ellipse
          cx={cx}
          cy={cy - 2}
          rx="32"
          ry="10.5"
          transform={`rotate(-18 ${cx} ${cy - 2})`}
          fill="none"
          stroke={active ? '#FB7185' : '#34D399'}
          strokeWidth="1.2"
          strokeOpacity="0.65"
          strokeDasharray="5 4"
        />
        <circle cx={cx} cy={cy - 4} r="22" fill={`url(#${gradSphere})`} />
        <ellipse
          cx={cx}
          cy={cy - 4}
          rx="22"
          ry="8"
          fill="none"
          stroke="rgba(255,255,255,0.45)"
          strokeWidth="0.95"
        />
        <ellipse
          cx={cx}
          cy={cy - 4}
          rx="9"
          ry="22"
          fill="none"
          stroke="rgba(255,255,255,0.35)"
          strokeWidth="0.95"
        />
        <path
          d={`M ${cx - 18} ${cy - 14} Q ${cx} ${cy - 8} ${cx + 18} ${cy - 14}`}
          fill="none"
          stroke="rgba(255,255,255,0.3)"
          strokeWidth="0.85"
        />
        <circle
          cx={cx - 26}
          cy={cy + 6}
          r="2.6"
          className={active ? 'fill-rose-300' : 'fill-emerald-200'}
        />
        <circle
          cx={cx + 25}
          cy={cy - 11}
          r="2.2"
          className={active ? 'fill-amber-300' : 'fill-emerald-200'}
        />
        <circle cx={cx - 8} cy={cy - 13} r="5" fill="rgba(255,255,255,0.35)" />
      </g>
    </g>
  );
}

/** 2.5D 边界防火墙 NGFW 图标 */
function Icon25DFirewall({
  cx,
  cy,
  isBlocked,
  reducedMotion,
  uid,
}: {
  cx: number;
  cy: number;
  isBlocked: boolean;
  reducedMotion: boolean;
  uid: string;
}) {
  const accent = isBlocked ? '#10B981' : '#F43F5E';
  return (
    <g transform={`translate(${cx}, ${cy}) scale(0.84) translate(${-cx}, ${-cy})`}>
      <IsoGlassPad
        cx={cx}
        cy={cy + 26}
        rx={46}
        ry={20}
        accentColor={accent}
        active
        ripple={isBlocked}
      />

      <IsoBox
        cx={cx + 3}
        cy={cy + 20}
        dx={22}
        dy={11}
        h={36}
        topFill={isBlocked ? `url(#fwTopSafe-${uid})` : `url(#fwTopHot-${uid})`}
        leftFill={isBlocked ? '#059669' : '#E11D48'}
        rightFill={isBlocked ? '#065F46' : '#9F1239'}
      />

      <g stroke="rgba(255,255,255,0.42)" strokeWidth="0.9" strokeLinecap="round">
        <line x1={cx - 17} y1={cy - 8} x2={cx + 1} y2={cy + 1} />
        <line x1={cx - 17} y1={cy + 2} x2={cx + 1} y2={cy + 11} />
        <line x1={cx - 17} y1={cy + 12} x2={cx + 1} y2={cy + 21} />
        <line x1={cx - 8} y1={cy - 13} x2={cx - 8} y2={cy - 4} />
        <line x1={cx - 3} y1={cy} x2={cx - 3} y2={cy + 9} />
        <line x1={cx - 12} y1={cy + 5} x2={cx - 12} y2={cy + 14} />
      </g>

      <circle cx={cx + 10} cy={cy - 2} r="1.5" className="fill-white/85" />
      <circle cx={cx + 15} cy={cy - 4.5} r="1.5" className="fill-white/60" />

      {isBlocked && (
        <motion.g
          initial={reducedMotion ? false : { opacity: 0, scale: 0.85 }}
          animate={{ opacity: 1, scale: 1 }}
          transition={{ duration: 0.35, ease: EASE_OUT_EXPO }}
        >
          <path
            d={`M ${cx - 32} ${cy - 22} L ${cx - 19} ${cy - 29} L ${cx - 19} ${cy + 22} L ${cx - 32} ${cy + 29} Z`}
            fill={`url(#shieldPane-${uid})`}
            stroke="#34D399"
            strokeWidth="1.3"
            className="animate-shield-glow"
          />
          <circle
            cx={cx - 26}
            cy={cy + 2}
            r="7"
            fill="none"
            stroke="#6EE7B7"
            strokeWidth="1.4"
            strokeOpacity="0.85"
            className="animate-iso-ripple"
          />
        </motion.g>
      )}
    </g>
  );
}

/** 2.5D NAT 网关 / 边界映射设备图标 */
function Icon25DNATRouter({
  cx,
  cy,
  active,
}: {
  cx: number;
  cy: number;
  active: boolean;
}) {
  return (
    <g transform={`translate(${cx}, ${cy}) scale(0.84) translate(${-cx}, ${-cy})`}>
      <IsoGlassPad
        cx={cx}
        cy={cy + 24}
        rx={42}
        ry={18}
        accentColor={active ? '#F43F5E' : '#10B981'}
        active={active}
      />
      <IsoBox
        cx={cx}
        cy={cy + 19}
        dx={24}
        dy={11}
        h={16}
        topFill={active ? '#A78BFA' : '#94A3B8'}
        leftFill={active ? '#6D28D9' : '#64748B'}
        rightFill={active ? '#4C1D95' : '#475569'}
      />
      <g
        stroke="rgba(255,255,255,0.88)"
        strokeWidth="1.35"
        strokeLinecap="round"
        strokeLinejoin="round"
      >
        <line x1={cx - 9} y1={cy + 2} x2={cx + 9} y2={cy - 5} />
        <polyline
          points={`${cx + 4},${cy - 6} ${cx + 9},${cy - 5} ${cx + 7},${cy - 1}`}
          fill="none"
        />
        <line x1={cx - 7} y1={cy - 5} x2={cx + 7} y2={cy + 2} />
      </g>
      <circle cx={cx - 14} cy={cy + 14} r="1.4" className="fill-emerald-300" />
      <circle cx={cx - 9} cy={cy + 16.5} r="1.4" className="fill-amber-300" />
      <circle cx={cx - 4} cy={cy + 19} r="1.4" className="fill-emerald-300" />
    </g>
  );
}

/** 2.5D 网段服务器集群岛台图标 */
function Icon25DSubnetIsland({
  cx,
  cy,
  state,
  isTarget,
  isFiltered,
  uid,
}: {
  cx: number;
  cy: number;
  state: 'danger' | 'warning' | 'safe';
  isTarget: boolean;
  isFiltered: boolean;
  uid: string;
}) {
  const accent =
    state === 'danger' ? '#F43F5E' : state === 'warning' ? '#F59E0B' : '#10B981';

  const topFill =
    state === 'danger'
      ? `url(#srvTopDanger-${uid})`
      : state === 'warning'
      ? `url(#srvTopWarn-${uid})`
      : `url(#srvTopSafe-${uid})`;

  const leftFill =
    state === 'danger' ? '#E11D48' : state === 'warning' ? '#D97706' : '#059669';
  const rightFill =
    state === 'danger' ? '#881337' : state === 'warning' ? '#92400E' : '#064E3B';

  return (
    <g transform={`translate(${cx}, ${cy}) scale(0.76) translate(${-cx}, ${-cy})`}>
      <IsoGlassPad
        cx={cx}
        cy={cy + 20}
        rx={56}
        ry={22}
        accentColor={accent}
        active={isTarget || isFiltered}
        ripple={isTarget}
      />

      <IsoBox
        cx={cx - 15}
        cy={cy + 15}
        dx={13}
        dy={6.5}
        h={30}
        topFill={topFill}
        leftFill={leftFill}
        rightFill={rightFill}
      />
      <IsoBox
        cx={cx + 15}
        cy={cy + 19}
        dx={12}
        dy={6}
        h={23}
        topFill={topFill}
        leftFill={leftFill}
        rightFill={rightFill}
      />

      <g stroke="rgba(255,255,255,0.5)" strokeWidth="1" strokeLinecap="round">
        <line x1={cx - 24} y1={cy - 8} x2={cx - 18} y2={cy - 5} />
        <line x1={cx - 24} y1={cy - 2} x2={cx - 18} y2={cy + 1} />
        <line x1={cx - 24} y1={cy + 4} x2={cx - 18} y2={cy + 7} />
        <line x1={cx + 6} y1={cy + 2} x2={cx + 12} y2={cy + 5} />
        <line x1={cx + 6} y1={cy + 8} x2={cx + 12} y2={cy + 11} />
      </g>

      <circle
        cx={cx - 8}
        cy={cy - 9}
        r="1.5"
        className={
          state === 'danger'
            ? 'fill-rose-200'
            : state === 'warning'
            ? 'fill-amber-200'
            : 'fill-emerald-200'
        }
      />
    </g>
  );
}

function FlowConduit({
  d,
  color,
  reducedMotion,
  delay = 0,
  duration = 1.9,
  dashed = false,
}: {
  d: string;
  color: string;
  reducedMotion: boolean;
  delay?: number;
  duration?: number;
  dashed?: boolean;
}) {
  return (
    <motion.g
      fill="none"
      initial={reducedMotion ? false : { opacity: 0 }}
      animate={{ opacity: 1 }}
      transition={{ duration: 0.35, delay }}
    >
      <motion.path
        d={d}
        stroke={color}
        strokeWidth={dashed ? '4.5' : '6'}
        strokeOpacity={dashed ? '0.13' : '0.16'}
        strokeLinecap="round"
        initial={reducedMotion ? false : { pathLength: 0 }}
        animate={{ pathLength: 1 }}
        transition={{ duration: 0.5, delay, ease: EASE_OUT_EXPO }}
      />
      <path
        d={d}
        stroke={color}
        strokeWidth={dashed ? '1.85' : '2.2'}
        strokeDasharray={dashed ? '5 7' : '10 14'}
        strokeLinecap="round"
        className="animate-attack-beam"
      />
      {!reducedMotion && (
        <>
          <circle r={dashed ? '3.4' : '4.2'} fill={color} fillOpacity="0.28">
            <animateMotion dur={`${duration}s`} repeatCount="indefinite" path={d} />
          </circle>
          <circle r={dashed ? '1.8' : '2.2'} fill="#FFFFFF" stroke={color} strokeWidth="1.2">
            <animateMotion dur={`${duration}s`} repeatCount="indefinite" path={d} />
          </circle>
        </>
      )}
    </motion.g>
  );
}

export function AttackPath3DTopology({
  activeIp,
  activeHostname,
  activeSubnet,
  activeExternalEndpoint,
  activeProtocol,
  isEntryExposed,
  isLateralExposed = false,
  lateralExposedPortsCount = 0,
  hasActivePublicEndpoint = true,
  isFullyConverged,
  subnets,
  selectedSubnetFilter,
  isExposedEntryFilterActive,
  onSelectSubnet,
  onToggleExposedEntryFilter,
  onResetTopologyFilters,
  singleIpFocus = false,
}: AttackPath3DTopologyProps) {
  const prefersReducedMotion = Boolean(useReducedMotion());
  const uid = useId().replace(/:/g, '');

  const isBlockedAtFirewall = !isEntryExposed;
  const isLateralOnly = !isEntryExposed && isLateralExposed;

  const subnetCoords: Record<SubnetId, { x: number; y: number }> = {
    '10.24.0.0/16': { x: 486, y: 36 },
    '172.16.0.0/16': { x: 486, y: 98 },
    '192.168.40.0/24': { x: 486, y: 160 },
  };

  const targetCoord = subnetCoords[activeSubnet];

  // 寻找可作为跨子网跳板源的已暴露子网（优先非当前子网；若都在同子网则展示同网段横向弧）
  const pivotSourceSubnet = useMemo(() => {
    const externalOther = subnets.find(
      (s) => s.id !== activeSubnet && (s.publicExposedIps ?? 0) > 0
    );
    if (externalOther) return externalOther;
    return subnets.find((s) => (s.publicExposedIps ?? 0) > 0) ?? null;
  }, [subnets, activeSubnet]);

  const anySubnetPublicExposed = subnets.some((s) => (s.publicExposedIps ?? 0) > 0);
  const lateralSubnets = subnets.filter((s) => (s.lateralExposedPorts ?? 0) > 0);

  const pInternetToFw = 'M 110 98 L 166 98';
  const pFwToNat = 'M 244 98 L 298 98';
  const pNatToTarget = (y: number) => `M 370 98 C 408 98, 422 ${y}, 442 ${y}`;
  const pLateralArc = (fromY: number, toY: number) =>
    fromY === toY
      ? `M 446 ${toY - 14} C 410 ${toY - 24}, 410 ${toY + 24}, 446 ${toY + 14}`
      : `M 442 ${fromY} C 402 ${fromY}, 402 ${toY}, 442 ${toY}`;

  const maskGrid = `isoMask-${uid}`;
  const conduitKey = `${activeIp}-${isBlockedAtFirewall}-${isLateralExposed}`;

  const headerStatusClass = isEntryExposed
    ? 'text-rose-600 dark:text-rose-400'
    : isLateralOnly
    ? 'text-amber-600 dark:text-amber-400'
    : 'text-emerald-600 dark:text-emerald-400';

  const summaryPathText = isEntryExposed
    ? `互联网 → 防火墙(穿透放通) → NAT(${activeExternalEndpoint} · ${activeProtocol}) → ${activeSubnet} (${activeIp})${
        isLateralExposed ? ` · 含 ${lateralExposedPortsCount || ''} 个内网跳板端口` : ''
      }`
    : isLateralOnly
    ? `互联网 → 防火墙(无公网入口) ｜ 跳板/跨网段横向 → ${activeSubnet} (${activeIp} · ${
        lateralExposedPortsCount || 1
      } 个无公网端口待微隔离)`
    : `互联网 → 防火墙(已拦截) → NAT(${
        hasActivePublicEndpoint ? activeExternalEndpoint : '无公网映射'
      }) → ${activeSubnet} (${activeIp} · ${activeHostname})`;

  return (
    <div className="flex flex-col h-full justify-between gap-2">
      {/* 单行紧凑顶条：穿透链摘要 + 内联精简图例 + 仅筛选态出现清除 */}
      <div className="flex items-center justify-between gap-3 min-w-0">
        <div className="flex items-center gap-2 min-w-0 text-xs">
          <span className={`inline-flex items-center gap-1.5 font-semibold shrink-0 ${headerStatusClass}`}>
            {isEntryExposed || isLateralOnly ? (
              <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
            ) : (
              <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
            )}
            <span>{singleIpFocus ? '单机外部攻击路径' : '攻防穿透路径'}</span>
          </span>

          <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
            ·
          </span>

          <p className="font-mono text-[11px] text-slate-600 dark:text-slate-300 truncate">
            {summaryPathText}
          </p>
        </div>

        <div className="flex items-center gap-3 shrink-0 text-[11px] text-slate-500 dark:text-slate-400">
          <span className="hidden sm:inline-flex items-center gap-1.5 whitespace-nowrap">
            <span className="w-2.5 h-0.5 bg-rose-500 rounded-full" />
            <span>公网穿透</span>
          </span>
          <span className="hidden sm:inline-flex items-center gap-1.5 whitespace-nowrap">
            <span className="w-3 border-t-2 border-dashed border-amber-500" />
            <span>跳板/横向</span>
          </span>
          <span className="hidden sm:inline-flex items-center gap-1.5 whitespace-nowrap">
            <span className="w-2.5 h-0.5 bg-emerald-500 rounded-full" />
            <span>已拦截</span>
          </span>
          {!singleIpFocus &&
            (selectedSubnetFilter !== 'all' || isExposedEntryFilterActive) &&
            onResetTopologyFilters && (
              <button
                type="button"
                onClick={onResetTopologyFilters}
                className="px-2 py-0.5 rounded-md text-[11px] font-medium text-violet-700 dark:text-violet-300 bg-violet-500/10 hover:bg-violet-500/15 transition-colors whitespace-nowrap"
              >
                清除筛选
              </button>
            )}
        </div>
      </div>

      {/* 紧凑 2.5D 等轴测外部暴露拓扑舞台 */}
      <div className="relative flex-1 flex items-center justify-center rounded-xl bg-gradient-to-br from-slate-50 via-white to-violet-50/40 dark:from-[#090F1E] dark:via-[#0E1629] dark:to-[#151E37] border border-slate-200/75 dark:border-white/[0.07] overflow-hidden">
        <svg
          viewBox="0 0 760 192"
          className={`w-full h-auto select-none ${
            singleIpFocus ? 'max-h-[248px]' : 'max-h-[186px]'
          }`}
          role="img"
          aria-label="2.5D 外部攻击路径拓扑"
        >
          <defs>
            <radialGradient id={`inetHot-${uid}`} cx="32%" cy="28%" r="72%">
              <stop offset="0%" stopColor="#FDA4AF" />
              <stop offset="45%" stopColor="#F43F5E" />
              <stop offset="100%" stopColor="#6D28D9" />
            </radialGradient>
            <radialGradient id={`inetSafe-${uid}`} cx="32%" cy="28%" r="72%">
              <stop offset="0%" stopColor="#A7F3D0" />
              <stop offset="55%" stopColor="#10B981" />
              <stop offset="100%" stopColor="#047857" />
            </radialGradient>

            <linearGradient id={`fwTopHot-${uid}`} x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="#FDA4AF" />
              <stop offset="100%" stopColor="#F43F5E" />
            </linearGradient>
            <linearGradient id={`fwTopSafe-${uid}`} x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="#6EE7B7" />
              <stop offset="100%" stopColor="#10B981" />
            </linearGradient>
            <linearGradient id={`shieldPane-${uid}`} x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="#34D399" stopOpacity="0.65" />
              <stop offset="100%" stopColor="#10B981" stopOpacity="0.16" />
            </linearGradient>

            <linearGradient id={`srvTopDanger-${uid}`} x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="#FDA4AF" />
              <stop offset="100%" stopColor="#F43F5E" />
            </linearGradient>
            <linearGradient id={`srvTopWarn-${uid}`} x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="#FDE68A" />
              <stop offset="100%" stopColor="#F59E0B" />
            </linearGradient>
            <linearGradient id={`srvTopSafe-${uid}`} x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="#A7F3D0" />
              <stop offset="100%" stopColor="#10B981" />
            </linearGradient>

            <radialGradient id={`fadeGrad-${uid}`} cx="50%" cy="50%" r="55%">
              <stop offset="0%" stopColor="white" stopOpacity="1" />
              <stop offset="75%" stopColor="white" stopOpacity="0.5" />
              <stop offset="100%" stopColor="white" stopOpacity="0" />
            </radialGradient>
            <mask id={maskGrid}>
              <rect x="0" y="0" width="760" height="192" fill={`url(#fadeGrad-${uid})`} />
            </mask>
          </defs>

          {/* 30° 等轴测背景网格 */}
          <g
            mask={`url(#${maskGrid})`}
            className="stroke-slate-300/60 dark:stroke-white/[0.06]"
            strokeWidth="0.9"
          >
            {Array.from({ length: 13 }).map((_, i) => {
              const offset = -180 + i * 72;
              return (
                <React.Fragment key={`iso-${i}`}>
                  <line x1={offset} y1={210} x2={offset + 380} y2={0} />
                  <line x1={offset} y1={0} x2={offset + 380} y2={210} />
                </React.Fragment>
              );
            })}
          </g>

          {/* 静态电路底槽 */}
          <g fill="none" strokeLinecap="round">
            <g className="stroke-slate-200/85 dark:stroke-slate-800/90" strokeWidth="5">
              <path d={pInternetToFw} />
              <path d={pFwToNat} />
              <path d={pNatToTarget(36)} />
              <path d={pNatToTarget(98)} />
              <path d={pNatToTarget(160)} />
            </g>
            <g className="stroke-slate-300/75 dark:stroke-slate-600/55" strokeWidth="1.1">
              <path d={pInternetToFw} />
              <path d={pFwToNat} />
              <path d={pNatToTarget(36)} />
              <path d={pNatToTarget(98)} />
              <path d={pNatToTarget(160)} />
            </g>
          </g>

          {/* 其余未收敛网段虚线底流（单机专注模式隐藏无关网段流） */}
          {!singleIpFocus &&
            subnets
              .filter((s) => s.unresolvedIps > 0 && s.id !== activeSubnet)
              .map((s) => {
                const y = subnetCoords[s.id].y;
                const hasPublic = (s.publicExposedIps ?? 0) > 0;
                return (
                  <g key={`bg-route-${s.id}`} fill="none" opacity={0.35}>
                    <path
                      d={pNatToTarget(y)}
                      stroke={hasPublic && s.hasExp ? '#F43F5E' : '#F59E0B'}
                      strokeWidth="1.5"
                      strokeDasharray="5 10"
                      className="animate-attack-beam-slow"
                    />
                  </g>
                );
              })}

          {/* 子网间东西向横向 / 跳板底流（当有公网失陷入口且多个网段存在未隔离内网端口时显现） */}
          {!singleIpFocus && anySubnetPublicExposed && lateralSubnets.length >= 2 && (
            <g fill="none" opacity={0.42}>
              <path
                d="M 454 36 C 426 60, 426 136, 454 160"
                stroke="#F59E0B"
                strokeWidth="1.35"
                strokeDasharray="4 6"
                className="animate-attack-beam-slow"
              />
            </g>
          )}

          {/* 激活态外部穿透链路光束 + 跳板/横向间接链路 */}
          <g key={conduitKey}>
            <FlowConduit
              d={pInternetToFw}
              color={isEntryExposed ? '#F43F5E' : '#10B981'}
              reducedMotion={prefersReducedMotion}
              delay={0.12}
              duration={1.35}
            />
            {!isBlockedAtFirewall && (
              <>
                <FlowConduit
                  d={pFwToNat}
                  color="#F43F5E"
                  reducedMotion={prefersReducedMotion}
                  delay={0.2}
                  duration={1.3}
                />
                <FlowConduit
                  d={pNatToTarget(targetCoord.y)}
                  color="#F43F5E"
                  reducedMotion={prefersReducedMotion}
                  delay={0.28}
                  duration={1.8}
                />
              </>
            )}

            {/* 当前资产存在无公网暴露但未做微隔离的端口时，展示同网段/跨网段跳板间接穿透弧 */}
            {isLateralExposed && (
              <g>
                <FlowConduit
                  d={pLateralArc(
                    pivotSourceSubnet ? subnetCoords[pivotSourceSubnet.id].y : targetCoord.y,
                    targetCoord.y
                  )}
                  color="#F59E0B"
                  reducedMotion={prefersReducedMotion}
                  delay={0.34}
                  duration={2.05}
                  dashed
                />
                {isLateralOnly && (
                  <text
                    x="398"
                    y={
                      pivotSourceSubnet && pivotSourceSubnet.id !== activeSubnet
                        ? (subnetCoords[pivotSourceSubnet.id].y + targetCoord.y) / 2 + 3
                        : targetCoord.y - 26
                    }
                    textAnchor="end"
                    className="fill-amber-600 dark:fill-amber-400 text-[9px] font-semibold"
                  >
                    {pivotSourceSubnet && pivotSourceSubnet.id !== activeSubnet
                      ? '跨网段跳板横向'
                      : '同网段横向穿透'}
                  </text>
                )}
              </g>
            )}
          </g>

          {/* 节点 1：互联网外部威胁 */}
          <motion.g
            onClick={singleIpFocus ? undefined : onToggleExposedEntryFilter}
            whileHover={prefersReducedMotion || singleIpFocus ? undefined : { y: -3 }}
            transition={{ duration: 0.25, ease: EASE_OUT_EXPO }}
            className={singleIpFocus ? 'cursor-default' : 'cursor-pointer'}
          >
            <Icon25DInternet cx={74} cy={98} active={isEntryExposed} uid={uid} />
            <text
              x="74"
              y="150"
              textAnchor="middle"
              className="fill-slate-800 dark:fill-slate-100 text-[10.5px] font-semibold"
            >
              互联网外部威胁
            </text>
            <text
              x="74"
              y="163"
              textAnchor="middle"
              className={`text-[9.5px] ${
                !singleIpFocus && isExposedEntryFilterActive
                  ? 'fill-rose-600 dark:fill-rose-400 font-semibold'
                  : isLateralOnly
                  ? 'fill-amber-600 dark:fill-amber-400 font-medium'
                  : 'fill-slate-400 dark:fill-slate-500'
              }`}
            >
              {singleIpFocus
                ? isEntryExposed
                  ? '公网扫描与利用源'
                  : isLateralOnly
                  ? '无直连 · 需防跳板'
                  : '入向风险已收敛'
                : isExposedEntryFilterActive
                ? '已筛选暴露入口'
                : isLateralOnly
                ? '无公网直连入口'
                : '点击筛选暴露端口'}
            </text>
          </motion.g>

          {/* 节点 2：边界防火墙 (NGFW) */}
          <motion.g
            onClick={singleIpFocus ? undefined : onToggleExposedEntryFilter}
            whileHover={prefersReducedMotion || singleIpFocus ? undefined : { y: -3 }}
            transition={{ duration: 0.25, ease: EASE_OUT_EXPO }}
            className={singleIpFocus ? 'cursor-default' : 'cursor-pointer'}
          >
            <Icon25DFirewall
              cx={204}
              cy={98}
              isBlocked={isBlockedAtFirewall}
              reducedMotion={prefersReducedMotion}
              uid={uid}
            />
            <text
              x="204"
              y="150"
              textAnchor="middle"
              className="fill-slate-800 dark:fill-slate-100 text-[10.5px] font-semibold"
            >
              边界防火墙 (NGFW)
            </text>
            <text
              x="204"
              y="163"
              textAnchor="middle"
              className={`text-[9.5px] font-semibold ${
                isBlockedAtFirewall
                  ? isLateralOnly
                    ? 'fill-amber-600 dark:fill-amber-400'
                    : 'fill-emerald-600 dark:fill-emerald-400'
                  : 'fill-rose-600 dark:fill-rose-400'
              }`}
            >
              {isBlockedAtFirewall
                ? isLateralOnly
                  ? '公网已阻 · 横向可达'
                  : '规则拦截生效'
                : '高危端口穿透'}
            </text>
          </motion.g>

          {/* 节点 3：NAT 网关 / 边界映射 */}
          <motion.g
            onClick={singleIpFocus ? undefined : onToggleExposedEntryFilter}
            whileHover={prefersReducedMotion || singleIpFocus ? undefined : { y: -3 }}
            transition={{ duration: 0.25, ease: EASE_OUT_EXPO }}
            className={singleIpFocus ? 'cursor-default' : 'cursor-pointer'}
          >
            <Icon25DNATRouter cx={334} cy={98} active={!isBlockedAtFirewall} />
            <text
              x="334"
              y="150"
              textAnchor="middle"
              className="fill-slate-700 dark:fill-slate-200 text-[10.5px] font-semibold"
            >
              NAT 网关映射
            </text>
            <text
              x="334"
              y="163"
              textAnchor="middle"
              className="fill-slate-400 dark:fill-slate-400 font-mono text-[9.5px]"
            >
              {hasActivePublicEndpoint ? activeExternalEndpoint : '无公网映射'}
            </text>
          </motion.g>

          {/* 节点 4：3 个网段岛台 */}
          {subnets.map((subnet) => {
            const coord = subnetCoords[subnet.id];
            const isTargetSubnet = activeSubnet === subnet.id;
            const isFilteredSubnet = !singleIpFocus && selectedSubnetFilter === subnet.id;
            const hasDanger = subnet.unresolvedIps > 0;
            const hasPublic = (subnet.publicExposedIps ?? 0) > 0;
            const islandState: 'danger' | 'warning' | 'safe' = singleIpFocus && isTargetSubnet
              ? isFullyConverged || (isBlockedAtFirewall && !isLateralExposed)
                ? 'safe'
                : isEntryExposed
                ? 'danger'
                : 'warning'
              : !hasDanger
              ? 'safe'
              : hasPublic && subnet.hasExp
              ? 'danger'
              : 'warning';

            return (
              <motion.g
                key={subnet.id}
                onClick={singleIpFocus ? undefined : () => onSelectSubnet(subnet.id)}
                whileHover={prefersReducedMotion || singleIpFocus ? undefined : { y: -2 }}
                transition={{ duration: 0.22, ease: EASE_OUT_EXPO }}
                opacity={singleIpFocus && !isTargetSubnet ? 0.35 : 1}
                className={singleIpFocus ? 'cursor-default' : 'cursor-pointer'}
              >
                <Icon25DSubnetIsland
                  cx={coord.x}
                  cy={coord.y}
                  state={islandState}
                  isTarget={isTargetSubnet}
                  isFiltered={isFilteredSubnet}
                  uid={uid}
                />

                <text
                  x={coord.x + 56}
                  y={coord.y - 6}
                  className="fill-slate-900 dark:fill-white text-[11.5px] font-semibold font-mono"
                >
                  {subnet.id}
                </text>
                <text
                  x={coord.x + 56}
                  y={coord.y + 8}
                  className="fill-slate-500 dark:fill-slate-400 text-[10px]"
                >
                  {subnet.name} · 共 {subnet.totalIps} 台
                </text>
                <text
                  x={coord.x + 56}
                  y={coord.y + 21}
                  className={`text-[10px] font-semibold ${
                    singleIpFocus && isTargetSubnet
                      ? isBlockedAtFirewall && !isLateralExposed
                        ? 'fill-emerald-600 dark:fill-emerald-400 font-mono'
                        : isLateralOnly
                        ? 'fill-amber-600 dark:fill-amber-400 font-mono'
                        : 'fill-violet-700 dark:fill-violet-300 font-mono'
                      : hasDanger
                      ? hasPublic && subnet.hasExp
                        ? 'fill-rose-600 dark:fill-rose-400'
                        : 'fill-amber-600 dark:fill-amber-400'
                      : 'fill-emerald-600 dark:fill-emerald-400'
                  }`}
                >
                  {singleIpFocus && isTargetSubnet
                    ? `目标资产: ${activeIp}`
                    : hasDanger
                    ? `${subnet.unresolvedIps} 台待治 · 公网${subnet.publicExposedIps ?? 0} / 横向${subnet.lateralExposedPorts ?? 0}口`
                    : '全网段已受控'}
                </text>
              </motion.g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}

export interface VerticalLinkedVulnItem {
  id: string;
  cve: string;
  title: string;
  severity: 'key-vuln' | 'urgent' | 'high' | 'medium' | 'low';
  cvss: number;
  hasExp: boolean;
}

export interface VerticalExposedPortItem {
  id: string;
  port: number;
  portType: string;
  exposureChannel: 'direct-public' | 'lateral-jump';
  exposureLabel: string;
  publicEndpoint?: string;
  linkedVulnCount: number;
  linkedVulns: VerticalLinkedVulnItem[];
  status: 'exposed' | 'converged';
  whitelistCount?: number;
  convergenceMethod?: 'agent-microseg' | 'bypass-policy';
}

const VULN_SEVERITY_ORDER: Record<VerticalLinkedVulnItem['severity'], number> = {
  'key-vuln': 5,
  urgent: 4,
  high: 3,
  medium: 2,
  low: 1,
};

const VULN_SEVERITY_DISPLAY: Record<
  VerticalLinkedVulnItem['severity'],
  { label: string; textClass: string; dotClass: string; chipClass: string }
> = {
  'key-vuln': {
    label: '关键漏洞',
    textClass: 'text-rose-600 dark:text-rose-400',
    dotClass: 'bg-rose-500',
    chipClass:
      'bg-rose-500/[0.1] border-rose-300/70 dark:border-rose-500/30 text-rose-700 dark:text-rose-300',
  },
  urgent: {
    label: '紧急',
    textClass: 'text-amber-700 dark:text-amber-300',
    dotClass: 'bg-amber-500',
    chipClass:
      'bg-amber-500/[0.1] border-amber-300/70 dark:border-amber-500/30 text-amber-700 dark:text-amber-300',
  },
  high: {
    label: '高危',
    textClass: 'text-amber-600 dark:text-amber-400',
    dotClass: 'bg-amber-500',
    chipClass:
      'bg-amber-500/[0.08] border-amber-200/80 dark:border-amber-500/25 text-amber-700 dark:text-amber-300',
  },
  medium: {
    label: '中危',
    textClass: 'text-violet-700 dark:text-violet-300',
    dotClass: 'bg-violet-500',
    chipClass:
      'bg-violet-500/[0.08] border-violet-200/80 dark:border-violet-500/25 text-violet-700 dark:text-violet-300',
  },
  low: {
    label: '低危',
    textClass: 'text-slate-600 dark:text-slate-300',
    dotClass: 'bg-slate-400',
    chipClass:
      'bg-slate-100 dark:bg-white/[0.06] border-slate-200/80 dark:border-white/[0.1] text-slate-600 dark:text-slate-300',
  },
};

interface VerticalAttackPathTopologyProps {
  ip: string;
  hostname: string;
  subnet: SubnetId;
  subnetLabel: string;
  externalEndpoint: string;
  protocol: string;
  agentInstalled: boolean;
  ports: VerticalExposedPortItem[];
  openExpCount: number;
  isFullyConverged: boolean;
  onConvergePort: (portId: string) => void;
  onConvergeAllPorts?: () => void;
  onCollapse?: () => void;
}

/** 单 IP 全屏模式专用：2.5D 纵向等轴测攻击穿透拓扑链（延伸至高危端口分支，支持部分收敛动态演化、多端口聚合与点击查看已隔绝漏洞明细） */
export function VerticalAttackPathTopology({
  ip,
  hostname,
  subnet,
  subnetLabel,
  externalEndpoint,
  protocol,
  agentInstalled,
  ports,
  openExpCount,
  isFullyConverged,
  onConvergePort,
  onConvergeAllPorts,
  onCollapse,
}: VerticalAttackPathTopologyProps) {
  const uid = useId().replace(/:/g, '');
  const prefersReducedMotion = Boolean(useReducedMotion());
  const [portFilter, setPortFilter] = useState<'all' | 'exposed' | 'converged'>('all');
  const [showAllPortsList, setShowAllPortsList] = useState(false);
  const [convergedPopover, setConvergedPopover] = useState<{
    portId: string;
    trigger: Element;
    top: number;
    left: number;
  } | null>(null);
  const popoverRef = useRef<HTMLDivElement>(null);

  const computePopoverPos = useCallback((trigger: Element) => {
    const rect = trigger.getBoundingClientRect();
    const POPOVER_W = 312;
    const ESTIMATED_H = 320;
    const vw = window.innerWidth;
    const vh = window.innerHeight;

    const canPlaceRight = vw - rect.right >= POPOVER_W + 22;
    const left = canPlaceRight
      ? rect.right + 10
      : Math.max(12, Math.min(rect.left, vw - POPOVER_W - 12));

    let top = canPlaceRight ? rect.top - 16 : rect.bottom + 8;
    if (!canPlaceRight && rect.bottom + ESTIMATED_H + 12 > vh && rect.top > vh - rect.bottom) {
      top = Math.max(12, rect.top - ESTIMATED_H - 8);
    }
    top = Math.max(12, Math.min(top, vh - ESTIMATED_H - 12));
    return { top, left };
  }, []);

  const toggleConvergedPopover = useCallback(
    (portId: string, trigger: Element) => {
      setConvergedPopover((prev) => {
        if (prev?.portId === portId) return null;
        const pos = computePopoverPos(trigger);
        return { portId, trigger, ...pos };
      });
    },
    [computePopoverPos]
  );

  useEffect(() => {
    setConvergedPopover(null);
    setShowAllPortsList(false);
    setPortFilter('all');
  }, [ip]);

  const selectedConvergedPort = useMemo(
    () =>
      convergedPopover
        ? ports.find((p) => p.id === convergedPopover.portId && p.status === 'converged') ?? null
        : null,
    [ports, convergedPopover]
  );

  useEffect(() => {
    if (!convergedPopover) return;
    if (!selectedConvergedPort) {
      setConvergedPopover(null);
      return;
    }

    const handlePointerDown = (e: PointerEvent) => {
      const target = e.target as Element | null;
      if (
        target?.closest('[data-converged-port-popover="true"]') ||
        target?.closest('[data-converged-port-trigger="true"]')
      ) {
        return;
      }
      setConvergedPopover(null);
    };

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        setConvergedPopover(null);
      }
    };

    const handleScrollOrResize = (e: Event) => {
      if (e.type === 'scroll' && e.target instanceof Node && popoverRef.current?.contains(e.target)) {
        return;
      }
      const { trigger, portId } = convergedPopover;
      if (!trigger.isConnected) {
        setConvergedPopover(null);
        return;
      }
      const rect = trigger.getBoundingClientRect();
      if (rect.bottom < 0 || rect.top > window.innerHeight) {
        setConvergedPopover(null);
        return;
      }
      const pos = computePopoverPos(trigger);
      setConvergedPopover((prev) =>
        prev && prev.portId === portId ? { ...prev, ...pos } : prev
      );
    };

    document.addEventListener('pointerdown', handlePointerDown);
    window.addEventListener('keydown', handleKeyDown, true);
    window.addEventListener('scroll', handleScrollOrResize, true);
    window.addEventListener('resize', handleScrollOrResize);
    return () => {
      document.removeEventListener('pointerdown', handlePointerDown);
      window.removeEventListener('keydown', handleKeyDown, true);
      window.removeEventListener('scroll', handleScrollOrResize, true);
      window.removeEventListener('resize', handleScrollOrResize);
    };
  }, [convergedPopover, selectedConvergedPort, computePopoverPos]);

  const sortedSelectedVulns = useMemo(() => {
    if (!selectedConvergedPort) return [];
    return [...selectedConvergedPort.linkedVulns].sort((a, b) => {
      if (a.hasExp !== b.hasExp) return a.hasExp ? -1 : 1;
      const sevDiff = VULN_SEVERITY_ORDER[b.severity] - VULN_SEVERITY_ORDER[a.severity];
      if (sevDiff !== 0) return sevDiff;
      return b.cvss - a.cvss;
    });
  }, [selectedConvergedPort]);

  const selectedSeverityCounts = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    sortedSelectedVulns.forEach((v) => {
      if (v.severity === 'key-vuln') counts.critical += 1;
      else if (v.severity === 'urgent' || v.severity === 'high') counts.high += 1;
      else if (v.severity === 'medium') counts.medium += 1;
      else counts.low += 1;
    });
    return counts;
  }, [sortedSelectedVulns]);

  // 智能价值排序：公网未收敛优先 -> 无公网横向未收敛其次 -> 已收敛最后 -> 关联漏洞数降序 -> 端口号升序
  const sortedPorts = useMemo(() => {
    return [...ports].sort((a, b) => {
      if (a.status !== b.status) return a.status === 'exposed' ? -1 : 1;
      if (a.status === 'exposed' && a.exposureChannel !== b.exposureChannel) {
        return a.exposureChannel === 'direct-public' ? -1 : 1;
      }
      if (b.linkedVulnCount !== a.linkedVulnCount) {
        return b.linkedVulnCount - a.linkedVulnCount;
      }
      return a.port - b.port;
    });
  }, [ports]);

  const exposedPorts = useMemo(
    () => sortedPorts.filter((p) => p.status === 'exposed'),
    [sortedPorts]
  );
  const convergedPorts = useMemo(
    () => sortedPorts.filter((p) => p.status === 'converged'),
    [sortedPorts]
  );

  const publicExposedCount = exposedPorts.filter((p) => p.exposureChannel === 'direct-public').length;
  const lateralExposedCount = exposedPorts.filter((p) => p.exposureChannel === 'lateral-jump').length;
  const exposedCount = exposedPorts.length;
  const convergedCount = convergedPorts.length;
  const totalCount = sortedPorts.length;

  const hasPublicThreat = publicExposedCount > 0;
  const hasLateralThreat = lateralExposedCount > 0;

  // 三态演化：公网直连穿透 / 仅跳板横向风险（无公网直连但内网口未微隔离）/ 全端口阻断
  const pathPhase: 'public-exposed' | 'lateral-only' | 'blocked' =
    exposedCount === 0
      ? 'blocked'
      : hasPublicThreat
      ? 'public-exposed'
      : 'lateral-only';

  const trunkColor =
    pathPhase === 'blocked' ? '#10B981' : pathPhase === 'lateral-only' ? '#F59E0B' : '#F43F5E';

  const targetState: 'danger' | 'warning' | 'safe' =
    pathPhase === 'blocked' && isFullyConverged
      ? 'safe'
      : pathPhase === 'public-exposed'
      ? 'danger'
      : pathPhase === 'lateral-only'
      ? 'warning'
      : 'safe';

  // 拓扑分支展示策略：<= 4 个全展开；> 4 个展示 Top-3 + 1 个聚合溢出节点（避免多端口爆版）
  const filteredForDrawer = useMemo(() => {
    if (portFilter === 'exposed') return exposedPorts;
    if (portFilter === 'converged') return convergedPorts;
    return sortedPorts;
  }, [portFilter, exposedPorts, convergedPorts, sortedPorts]);

  const MAX_DIRECT_BRANCHES = 4;
  const hasOverflow = sortedPorts.length > MAX_DIRECT_BRANCHES;
  const svgBranchPorts = hasOverflow ? sortedPorts.slice(0, 3) : sortedPorts;
  const overflowPorts = hasOverflow ? sortedPorts.slice(3) : [];
  const overflowExposedCount = overflowPorts.filter((p) => p.status === 'exposed').length;
  const overflowConvergedCount = overflowPorts.length - overflowExposedCount;

  const branchRowCount = svgBranchPorts.length + (hasOverflow ? 1 : 0);
  const firstBranchY = 342;
  const branchStep = 46;
  const lastBranchY =
    branchRowCount > 0 ? firstBranchY + (branchRowCount - 1) * branchStep : 326;
  const svgHeight = Math.max(350, lastBranchY + 28);

  const shortHost = hostname.length > 21 ? `${hostname.slice(0, 20)}…` : hostname;
  const gridPatternId = `vIsoGrid-${uid}`;
  const fadeGradId = `vFadeGrad-${uid}`;
  const maskId = `vIsoMask-${uid}`;

  return (
    <div className="flex flex-col h-full justify-between min-h-0">
      {/* 顶部三态态势头 */}
      <div className="px-4 py-3 border-b border-slate-200/75 dark:border-white/[0.08] flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2 min-w-0">
          {pathPhase === 'blocked' ? (
            <ShieldCheck className="w-4 h-4 text-emerald-500 shrink-0" />
          ) : (
            <ShieldAlert
              className={`w-4 h-4 shrink-0 ${
                pathPhase === 'lateral-only' ? 'text-amber-500' : 'text-rose-500'
              }`}
            />
          )}
          <span className="text-xs font-semibold text-slate-900 dark:text-white truncate">
            2.5D 攻防穿透链
          </span>
          <span
            className={`text-[11px] font-medium shrink-0 tabular-nums ${
              pathPhase === 'blocked'
                ? 'text-emerald-600 dark:text-emerald-400'
                : pathPhase === 'lateral-only'
                ? 'text-amber-600 dark:text-amber-400'
                : 'text-rose-600 dark:text-rose-400'
            }`}
          >
            {pathPhase === 'blocked'
              ? '全端口阻断'
              : pathPhase === 'lateral-only'
              ? `跳板/横向 ${lateralExposedCount} 口`
              : hasLateralThreat
              ? `公网${publicExposedCount} · 横向${lateralExposedCount}`
              : '穿透放通'}
          </span>
        </div>

        {onCollapse && (
          <button
            type="button"
            onClick={onCollapse}
            title="收起攻击链路，扩大右侧处置区"
            className="inline-flex items-center gap-1 px-2 py-1 rounded-md text-[11px] font-medium text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-white/[0.06] transition-colors shrink-0"
          >
            <PanelLeftClose className="w-3.5 h-3.5" />
            <span>收起</span>
          </button>
        )}
      </div>

      {/* 中部可滚动区：2.5D 纵向拓扑舞台 + 多端口展开列表 */}
      <div className="p-3 flex-1 min-h-0 overflow-y-auto workspace-scroll space-y-2.5">
        <div className="relative rounded-xl bg-gradient-to-b from-slate-50 via-white to-violet-50/45 dark:from-[#090F1E] dark:via-[#0E1629] dark:to-[#151E37] border border-slate-200/75 dark:border-white/[0.07] overflow-hidden">
          <svg
            viewBox={`0 0 296 ${svgHeight}`}
            className="w-full h-auto select-none"
            role="img"
            aria-label={`${ip} 2.5D 纵向外部攻击至高危端口路径拓扑`}
          >
            <defs>
              <radialGradient id={`inetHot-${uid}`} cx="32%" cy="28%" r="72%">
                <stop offset="0%" stopColor="#FDA4AF" />
                <stop offset="45%" stopColor="#F43F5E" />
                <stop offset="100%" stopColor="#6D28D9" />
              </radialGradient>
              <radialGradient id={`inetSafe-${uid}`} cx="32%" cy="28%" r="72%">
                <stop offset="0%" stopColor="#A7F3D0" />
                <stop offset="55%" stopColor="#10B981" />
                <stop offset="100%" stopColor="#047857" />
              </radialGradient>

              <linearGradient id={`fwTopHot-${uid}`} x1="0" y1="0" x2="1" y2="1">
                <stop offset="0%" stopColor="#FDA4AF" />
                <stop offset="100%" stopColor="#F43F5E" />
              </linearGradient>
              <linearGradient id={`fwTopSafe-${uid}`} x1="0" y1="0" x2="1" y2="1">
                <stop offset="0%" stopColor="#6EE7B7" />
                <stop offset="100%" stopColor="#10B981" />
              </linearGradient>
              <linearGradient id={`shieldPane-${uid}`} x1="0" y1="0" x2="1" y2="1">
                <stop offset="0%" stopColor="#34D399" stopOpacity="0.65" />
                <stop offset="100%" stopColor="#10B981" stopOpacity="0.16" />
              </linearGradient>

              <linearGradient id={`srvTopDanger-${uid}`} x1="0" y1="0" x2="1" y2="1">
                <stop offset="0%" stopColor="#FDA4AF" />
                <stop offset="100%" stopColor="#F43F5E" />
              </linearGradient>
              <linearGradient id={`srvTopWarn-${uid}`} x1="0" y1="0" x2="1" y2="1">
                <stop offset="0%" stopColor="#FDE68A" />
                <stop offset="100%" stopColor="#F59E0B" />
              </linearGradient>
              <linearGradient id={`srvTopSafe-${uid}`} x1="0" y1="0" x2="1" y2="1">
                <stop offset="0%" stopColor="#A7F3D0" />
                <stop offset="100%" stopColor="#10B981" />
              </linearGradient>

              <radialGradient id={fadeGradId} cx="46%" cy="44%" r="60%">
                <stop offset="0%" stopColor="white" stopOpacity="1" />
                <stop offset="78%" stopColor="white" stopOpacity="0.45" />
                <stop offset="100%" stopColor="white" stopOpacity="0" />
              </radialGradient>
              <mask id={maskId}>
                <rect x="0" y="0" width="296" height={svgHeight} fill={`url(#${fadeGradId})`} />
              </mask>

              <pattern id={gridPatternId} width="44" height="22" patternUnits="userSpaceOnUse">
                <path
                  d="M 22 0 L 44 11 L 22 22 L 0 11 Z"
                  fill="none"
                  className="stroke-slate-300/40 dark:stroke-indigo-300/[0.08]"
                  strokeWidth="0.7"
                />
              </pattern>
            </defs>

            {/* 底层等轴测纹理背景 */}
            <rect
              x="0"
              y="0"
              width="296"
              height={svgHeight}
              fill={`url(#${gridPatternId})`}
              mask={`url(#${maskId})`}
            />

            {/* 1. 上游主干能源通道：区分公网直连（红） vs 公网已阻但仍存在跳板/横向通道（琥珀虚线） vs 全阻断（绿） */}
            {hasPublicThreat ? (
              <>
                <FlowConduit
                  key={`v1-${ip}-${pathPhase}`}
                  d="M 50 60 L 50 102"
                  color="#F43F5E"
                  reducedMotion={prefersReducedMotion}
                  duration={1.35}
                />
                <FlowConduit
                  key={`v2-${ip}-${pathPhase}`}
                  d="M 50 144 L 50 184"
                  color="#F43F5E"
                  reducedMotion={prefersReducedMotion}
                  delay={0.08}
                  duration={1.35}
                />
                <FlowConduit
                  key={`v3-${ip}-${pathPhase}`}
                  d="M 50 226 L 50 264"
                  color="#F43F5E"
                  reducedMotion={prefersReducedMotion}
                  delay={0.16}
                  duration={1.35}
                />
              </>
            ) : pathPhase === 'lateral-only' ? (
              <g>
                {/* 外网直连段：绿色已阻断 */}
                <line
                  x1="50"
                  y1="60"
                  x2="50"
                  y2="102"
                  stroke="#10B981"
                  strokeOpacity="0.45"
                  strokeWidth="1.8"
                  strokeDasharray="4 4"
                />
                <line
                  x1="50"
                  y1="144"
                  x2="50"
                  y2="184"
                  stroke="#10B981"
                  strokeOpacity="0.28"
                  strokeWidth="1.6"
                  strokeDasharray="3 5"
                />
                <line
                  x1="32"
                  y1="164"
                  x2="68"
                  y2="164"
                  stroke="#10B981"
                  strokeWidth="2"
                  strokeLinecap="round"
                />
                <circle cx="50" cy="164" r="3.6" fill="#10B981" />
                <text
                  x="76"
                  y="167"
                  className="fill-emerald-600 dark:fill-emerald-400 text-[9.5px] font-semibold"
                >
                  外网直连已阻（无公网直达入口）
                </text>

                {/* 跳板/横向绕过边界进入主机：琥珀色虚线脉冲流 */}
                <FlowConduit
                  key={`v-lat-${ip}-${lateralExposedCount}`}
                  d="M 50 226 L 50 264"
                  color="#F59E0B"
                  reducedMotion={prefersReducedMotion}
                  delay={0.12}
                  duration={1.75}
                  dashed
                />
              </g>
            ) : (
              <g>
                <line
                  x1="50"
                  y1="60"
                  x2="50"
                  y2="102"
                  stroke="#10B981"
                  strokeOpacity="0.45"
                  strokeWidth="1.8"
                  strokeDasharray="4 4"
                />
                <line
                  x1="50"
                  y1="144"
                  x2="50"
                  y2="184"
                  stroke="#10B981"
                  strokeOpacity="0.28"
                  strokeWidth="1.6"
                  strokeDasharray="3 5"
                />
                <line
                  x1="50"
                  y1="226"
                  x2="50"
                  y2="264"
                  stroke="#10B981"
                  strokeOpacity="0.28"
                  strokeWidth="1.6"
                  strokeDasharray="3 5"
                />
                {/* 全端口收敛：边界光盾横切阻断线 */}
                <line
                  x1="30"
                  y1="164"
                  x2="70"
                  y2="164"
                  stroke="#10B981"
                  strokeWidth="2"
                  strokeLinecap="round"
                />
                <circle cx="50" cy="164" r="3.8" fill="#10B981" />
                <text
                  x="78"
                  y="167"
                  className="fill-emerald-600 dark:fill-emerald-400 text-[9.5px] font-semibold"
                >
                  已切断外网直连与横向跳板路径
                </text>
              </g>
            )}

            {/* Hop 1: 互联网威胁源 */}
            <g>
              <g transform="translate(50, 40) scale(0.62) translate(-50, -40)">
                <Icon25DInternet cx={50} cy={40} active={hasPublicThreat} uid={uid} />
              </g>
              <text
                x="94"
                y="31"
                className="fill-slate-900 dark:fill-white text-[11px] font-semibold"
              >
                互联网威胁源
              </text>
              <text
                x="94"
                y="45"
                className="fill-slate-500 dark:fill-slate-400 text-[9.5px] font-mono"
              >
                0.0.0.0/0 · 公网入口
              </text>
              <text
                x="94"
                y="58"
                className={`text-[9.5px] font-semibold ${
                  pathPhase === 'blocked'
                    ? 'fill-emerald-600 dark:fill-emerald-400'
                    : hasPublicThreat
                    ? openExpCount > 0
                      ? 'fill-rose-600 dark:fill-rose-400'
                      : 'fill-amber-600 dark:fill-amber-400'
                    : 'fill-amber-600 dark:fill-amber-400'
                }`}
              >
                {pathPhase === 'blocked'
                  ? '外网与跳板探测已隔离'
                  : hasPublicThreat
                  ? '公网自动化扫描入口'
                  : '无公网直连 · 仍可经跳板间接利用'}
              </text>
            </g>

            {/* Hop 2: 边界防火墙 NGFW */}
            <g>
              <g transform="translate(50, 122) scale(0.62) translate(-50, -122)">
                <Icon25DFirewall
                  cx={50}
                  cy={122}
                  isBlocked={!hasPublicThreat}
                  reducedMotion={prefersReducedMotion}
                  uid={uid}
                />
              </g>
              <text
                x="94"
                y="114"
                className="fill-slate-900 dark:fill-white text-[11px] font-semibold"
              >
                边界防火墙 (NGFW)
              </text>
              <text
                x="94"
                y="128"
                className={`text-[9.5px] font-semibold ${
                  pathPhase === 'blocked'
                    ? 'fill-emerald-600 dark:fill-emerald-400'
                    : hasPublicThreat
                    ? 'fill-rose-600 dark:fill-rose-400'
                    : 'fill-amber-600 dark:fill-amber-400'
                }`}
              >
                {pathPhase === 'blocked'
                  ? '全端口白名单阻断生效'
                  : hasPublicThreat
                  ? `公网放通 ${publicExposedCount} 口${
                      hasLateralThreat ? ` · 横向 ${lateralExposedCount} 口` : ''
                    }`
                  : `公网直连已阻 · 尚余 ${lateralExposedCount} 内网口`}
              </text>
              <text
                x="94"
                y="141"
                className="fill-slate-500 dark:fill-slate-400 text-[9px]"
              >
                {pathPhase === 'blocked'
                  ? '非白名单源 IP 已命中 ALL 拒绝'
                  : hasPublicThreat
                  ? '公网暴露可作内网跳板，需逐口收敛'
                  : '边界无法拦截同网段/跳板横向攻击'}
              </text>
            </g>

            {/* Hop 3: NAT 边界映射 或 内网跳板/横向枢纽 */}
            <g>
              <g transform="translate(50, 204) scale(0.62) translate(-50, -204)">
                <Icon25DNATRouter
                  cx={50}
                  cy={204}
                  active={hasPublicThreat || pathPhase === 'lateral-only'}
                />
              </g>
              <text
                x="94"
                y="196"
                className="fill-slate-900 dark:fill-white text-[11px] font-semibold"
              >
                {pathPhase === 'lateral-only' ? '同网段跳板 / 横向源' : 'NAT 边界映射'}
              </text>
              <text
                x="94"
                y="210"
                className={`text-[9.5px] font-mono ${
                  pathPhase === 'lateral-only'
                    ? 'fill-amber-600 dark:fill-amber-400 font-semibold'
                    : 'fill-slate-600 dark:fill-slate-300'
                }`}
              >
                {pathPhase === 'lateral-only'
                  ? `${subnetLabel} · 失陷节点/同机代理`
                  : externalEndpoint}
              </text>
              <text
                x="94"
                y="223"
                className="fill-slate-400 dark:fill-slate-500 text-[9px] font-mono"
              >
                {pathPhase === 'lateral-only'
                  ? '未微隔离 · 绕过防火墙直达内网口'
                  : `协议 ${protocol}${hasLateralThreat ? ' · 可横向转跳至内网口' : ''}`}
              </text>
            </g>

            {/* Hop 4: 目标内网主机 */}
            <g>
              <g transform="translate(50, 286) scale(0.66) translate(-50, -286)">
                <Icon25DSubnetIsland
                  cx={50}
                  cy={286}
                  state={targetState}
                  isTarget
                  isFiltered={false}
                  uid={uid}
                />
              </g>
              <text
                x="94"
                y="275"
                className="fill-slate-900 dark:fill-white text-[11.5px] font-semibold font-mono"
              >
                {ip}
              </text>
              <text
                x="94"
                y="289"
                className="fill-slate-600 dark:fill-slate-300 text-[9.5px]"
              >
                {shortHost}
              </text>
              <text
                x="94"
                y="302"
                className="fill-slate-400 dark:fill-slate-500 text-[9px]"
              >
                {subnetLabel} · {agentInstalled ? 'Agent 微隔离' : '未装 Agent（不可微隔离）'}
              </text>
            </g>

            {/* 2. 主机延伸至高危端口分支（区分公网直连红线 vs 无公网跳板横向琥珀虚线 vs 已阻断绿盾） */}
            {branchRowCount > 0 && (
              <g>
                {/* 主机向下延伸分叉主干 */}
                <line
                  x1="50"
                  y1="308"
                  x2="50"
                  y2={lastBranchY - 12}
                  stroke={trunkColor}
                  strokeOpacity={pathPhase === 'blocked' ? 0.35 : 0.4}
                  strokeWidth="1.8"
                />

                {svgBranchPorts.map((portItem, idx) => {
                  const y = firstBranchY + idx * branchStep;
                  const isPortExposed = portItem.status === 'exposed';
                  const isDirectPublic = portItem.exposureChannel === 'direct-public';
                  const isInspected = !isPortExposed && convergedPopover?.portId === portItem.id;
                  const branchPath = `M 50 ${y - 14} Q 50 ${y} 68 ${y} L 92 ${y}`;

                  return (
                    <g
                      key={portItem.id}
                      data-converged-port-trigger={!isPortExposed ? 'true' : undefined}
                      onClick={(e) => {
                        if (isPortExposed) {
                          onConvergePort(portItem.id);
                        } else {
                          toggleConvergedPopover(portItem.id, e.currentTarget);
                        }
                      }}
                      className="cursor-pointer"
                    >
                      {/* 分支连线：公网直连红线、无公网跳板/横向琥珀虚线、收敛端口翠绿虚线+光盾 */}
                      {isPortExposed ? (
                        isDirectPublic ? (
                          <FlowConduit
                            key={`port-conduit-${portItem.id}-pub`}
                            d={branchPath}
                            color="#F43F5E"
                            reducedMotion={prefersReducedMotion}
                            delay={0.05 * idx}
                            duration={1.25}
                          />
                        ) : (
                          <g>
                            <FlowConduit
                              key={`port-conduit-${portItem.id}-lat`}
                              d={branchPath}
                              color="#F59E0B"
                              reducedMotion={prefersReducedMotion}
                              delay={0.07 * idx}
                              duration={1.65}
                              dashed
                            />
                            {/* 跳板/横向绕行标记圆点 */}
                            <circle cx="64" cy={y - 1} r="2.6" fill="#F59E0B" />
                          </g>
                        )
                      ) : (
                        <g>
                          <path
                            d={branchPath}
                            fill="none"
                            stroke="#10B981"
                            strokeOpacity="0.48"
                            strokeWidth="1.7"
                            strokeDasharray="3 3.5"
                          />
                          {/* 端口分支截断光盾节点 */}
                          <line
                            x1="74"
                            y1={y - 7}
                            x2="74"
                            y2={y + 7}
                            stroke="#10B981"
                            strokeWidth="2"
                            strokeLinecap="round"
                          />
                          <circle cx="74" cy={y} r="3" fill="#10B981" />
                        </g>
                      )}

                      {/* 端口分支卡片节点 */}
                      <rect
                        x="94"
                        y={y - 17}
                        width="192"
                        height="34"
                        rx="8"
                        className={
                          isPortExposed
                            ? isDirectPublic
                              ? 'fill-rose-500/[0.08] hover:fill-rose-500/[0.14] stroke-rose-400/50 transition-colors'
                              : 'fill-amber-500/[0.08] hover:fill-amber-500/[0.14] stroke-amber-400/55 transition-colors'
                            : isInspected
                            ? 'fill-emerald-500/[0.15] stroke-emerald-500 transition-colors'
                            : 'fill-emerald-500/[0.08] hover:fill-emerald-500/[0.13] stroke-emerald-400/45 transition-colors'
                        }
                        strokeWidth={isInspected ? '1.5' : '1'}
                      />

                      <circle
                        cx="106"
                        cy={y}
                        r="3"
                        fill={
                          isPortExposed
                            ? isDirectPublic
                              ? '#F43F5E'
                              : '#F59E0B'
                            : '#10B981'
                        }
                      />

                      <text
                        x="115"
                        y={y - 2}
                        className="fill-slate-900 dark:fill-white text-[10.5px] font-mono font-semibold"
                      >
                        :{portItem.port}
                      </text>
                      <text
                        x="156"
                        y={y - 2}
                        className="fill-slate-500 dark:fill-slate-400 text-[9px]"
                      >
                        {isDirectPublic ? portItem.portType : `${portItem.portType} · 无公网`}
                      </text>
                      <text
                        x="115"
                        y={y + 10}
                        className={`text-[9px] font-medium ${
                          isPortExposed
                            ? isDirectPublic
                              ? 'fill-rose-600 dark:fill-rose-400'
                              : 'fill-amber-600 dark:fill-amber-400'
                            : 'fill-emerald-600 dark:fill-emerald-400'
                        }`}
                      >
                        {isPortExposed
                          ? isDirectPublic
                            ? `公网穿透 · 关联 ${portItem.linkedVulnCount} 漏洞`
                            : `跳板/横向 · 关联 ${portItem.linkedVulnCount} 漏洞`
                          : `微隔离阻断 · 隔绝 ${portItem.linkedVulnCount} 漏洞`}
                      </text>

                      <text
                        x="278"
                        y={y + 3}
                        textAnchor="end"
                        className={`text-[9px] font-semibold ${
                          isPortExposed
                            ? 'fill-violet-700 dark:fill-violet-300'
                            : 'fill-emerald-700 dark:fill-emerald-300'
                        }`}
                      >
                        {isPortExposed ? '收敛 →' : isInspected ? '收起 ▴' : '查隔绝 ▾'}
                      </text>
                    </g>
                  );
                })}

                {/* 多端口溢出聚合节点（> 4 端口时展示） */}
                {hasOverflow && (
                  <g
                    onClick={() => setShowAllPortsList((v) => !v)}
                    className="cursor-pointer"
                  >
                    <path
                      d={`M 50 ${lastBranchY - 14} Q 50 ${lastBranchY} 68 ${lastBranchY} L 92 ${lastBranchY}`}
                      fill="none"
                      stroke={overflowExposedCount > 0 ? '#8B5CF6' : '#10B981'}
                      strokeOpacity="0.55"
                      strokeWidth="1.6"
                      strokeDasharray="3 3"
                    />
                    <rect
                      x="94"
                      y={lastBranchY - 17}
                      width="192"
                      height="34"
                      rx="8"
                      className="fill-violet-500/[0.08] hover:fill-violet-500/[0.15] stroke-violet-400/45 transition-colors"
                      strokeWidth="1"
                    />
                    <text
                      x="105"
                      y={lastBranchY - 2}
                      className="fill-violet-700 dark:fill-violet-300 text-[10px] font-semibold"
                    >
                      其余 +{overflowPorts.length} 个高危端口汇聚
                    </text>
                    <text
                      x="105"
                      y={lastBranchY + 10}
                      className="fill-slate-500 dark:fill-slate-400 text-[9px] tabular-nums"
                    >
                      {overflowExposedCount} 待收敛 · {overflowConvergedCount} 已阻断
                    </text>
                    <text
                      x="278"
                      y={lastBranchY + 3}
                      textAnchor="end"
                      className="fill-violet-700 dark:fill-violet-300 text-[9px] font-semibold"
                    >
                      {showAllPortsList ? '收起列表 ▴' : '展开全部 ▾'}
                    </text>
                  </g>
                )}
              </g>
            )}
          </svg>
        </div>

        {/* 多端口展开交互清单（点击聚合节点或端口数量 > 4 时按状态筛选与直达收敛） */}
        {(showAllPortsList || hasOverflow) && (
          <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/70 dark:bg-white/[0.02] p-2.5 space-y-2">
            <div className="flex items-center justify-between gap-1.5">
              <div className="inline-flex items-center gap-1 text-[10.5px] bg-white dark:bg-[#131C31] p-0.5 rounded-lg border border-slate-200/80 dark:border-white/[0.08]">
                {(
                  [
                    { id: 'all', label: `全部 ${totalCount}` },
                    { id: 'exposed', label: `待治 ${exposedCount}` },
                    { id: 'converged', label: `已收 ${convergedCount}` },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setPortFilter(tab.id)}
                    className={`px-1.5 py-0.5 rounded-md font-medium tabular-nums transition-colors ${
                      portFilter === tab.id
                        ? 'bg-violet-600 text-white'
                        : 'text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              {hasOverflow && (
                <button
                  type="button"
                  onClick={() => setShowAllPortsList((v) => !v)}
                  className="inline-flex items-center gap-0.5 text-[10.5px] font-medium text-violet-700 dark:text-violet-300 hover:underline"
                >
                  <span>{showAllPortsList ? '折叠明细' : '展开全部'}</span>
                  <ChevronDown
                    className={`w-3 h-3 transition-transform ${
                      showAllPortsList ? 'rotate-180' : ''
                    }`}
                  />
                </button>
              )}
            </div>

            {showAllPortsList && (
              <div className="max-h-[190px] overflow-y-auto workspace-scroll space-y-1 pr-0.5">
                {filteredForDrawer.map((p) => {
                  const isOpen = p.status === 'exposed';
                  const isDirectPublic = p.exposureChannel === 'direct-public';
                  const isInspected = !isOpen && convergedPopover?.portId === p.id;
                  return (
                    <div
                      key={p.id}
                      className={`flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-[11px] border ${
                        isOpen
                          ? isDirectPublic
                            ? 'bg-white dark:bg-[#161F33] border-rose-200/70 dark:border-rose-500/25'
                            : 'bg-white dark:bg-[#161F33] border-amber-200/70 dark:border-amber-500/25'
                          : isInspected
                          ? 'bg-emerald-500/[0.12] border-emerald-400/70'
                          : 'bg-emerald-500/[0.05] border-emerald-200/60 dark:border-emerald-500/20'
                      }`}
                    >
                      <div className="min-w-0 flex items-center gap-1.5">
                        <span
                          className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                            isOpen
                              ? isDirectPublic
                                ? 'bg-rose-500'
                                : 'bg-amber-500'
                              : 'bg-emerald-500'
                          }`}
                        />
                        <span className="font-mono font-semibold text-slate-900 dark:text-white tabular-nums">
                          :{p.port}
                        </span>
                        <span className="text-[10px] text-slate-500 dark:text-slate-400 truncate">
                          {p.portType} ·{' '}
                          {isOpen
                            ? `${isDirectPublic ? '公网' : '横向'} · ${p.linkedVulnCount} 漏洞`
                            : `隔绝 ${p.linkedVulnCount} 漏洞`}
                        </span>
                      </div>
                      {isOpen ? (
                        <button
                          type="button"
                          onClick={() => onConvergePort(p.id)}
                          className="text-[10.5px] font-semibold text-violet-700 dark:text-violet-300 hover:underline shrink-0"
                        >
                          收敛
                        </button>
                      ) : (
                        <button
                          type="button"
                          data-converged-port-trigger="true"
                          onClick={(e) => toggleConvergedPopover(p.id, e.currentTarget)}
                          className="text-[10.5px] font-semibold text-emerald-600 dark:text-emerald-400 hover:underline shrink-0"
                        >
                          {isInspected ? '收起' : '查隔绝'}
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

      </div>

      {/* 点击已收敛端口后以 Popover 弹出框呈现收敛隔绝成果，避免挤压底部区域 */}
      {typeof document !== 'undefined' &&
        selectedConvergedPort &&
        convergedPopover &&
        createPortal(
          <motion.div
            ref={popoverRef}
            role="dialog"
            aria-label={`端口 ${selectedConvergedPort.port} 收敛成果明细`}
            data-converged-port-popover="true"
            initial={prefersReducedMotion ? false : { opacity: 0, scale: 0.97, x: -4 }}
            animate={{ opacity: 1, scale: 1, x: 0 }}
            transition={{ duration: 0.16, ease: EASE_OUT_EXPO }}
            style={{
              position: 'fixed',
              top: convergedPopover.top,
              left: convergedPopover.left,
              width: 312,
              maxWidth: 'calc(100vw - 24px)',
            }}
            className="z-[720] rounded-xl border border-emerald-300/80 dark:border-emerald-500/35 bg-white/97 dark:bg-[#131C31]/96 backdrop-blur-2xl shadow-[0_20px_48px_-12px_rgba(15,23,42,0.22)] dark:shadow-[0_24px_56px_-12px_rgba(0,0,0,0.75)] p-3.5 space-y-2.5"
          >
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="flex items-center gap-1.5 text-xs">
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                  <span className="font-mono font-semibold text-slate-900 dark:text-white tabular-nums">
                    :{selectedConvergedPort.port}
                  </span>
                  <span className="text-[11px] text-slate-600 dark:text-slate-300 truncate">
                    {selectedConvergedPort.portType}
                  </span>
                </div>
                <p className="text-[10.5px] text-emerald-700 dark:text-emerald-300 mt-1 leading-snug">
                  {selectedConvergedPort.convergenceMethod === 'bypass-policy'
                    ? '旁路策略已阻断入向路径'
                    : 'Agent 微隔离已阻断入向路径'}
                  {selectedConvergedPort.whitelistCount !== undefined
                    ? `（白名单 ${selectedConvergedPort.whitelistCount} 条 + ALL 拒绝）`
                    : ''}
                  · 仅隔绝暴露面，漏洞本体仍需修复
                </p>
              </div>
              <button
                type="button"
                aria-label="关闭端口隔绝详情"
                onClick={() => setConvergedPopover(null)}
                className="p-0.5 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition-colors shrink-0"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>

            {/* 隔绝漏洞等级分布汇总 */}
            <div className="grid grid-cols-4 gap-1.5 text-center text-[10px]">
              <div className="rounded-lg bg-rose-50/70 dark:bg-rose-500/[0.08] px-1.5 py-1 border border-rose-200/70 dark:border-rose-500/20">
                <span className="text-rose-600 dark:text-rose-400 block">关键</span>
                <strong className="font-mono text-xs text-rose-700 dark:text-rose-300 tabular-nums">
                  {selectedSeverityCounts.critical}
                </strong>
              </div>
              <div className="rounded-lg bg-amber-50/70 dark:bg-amber-500/[0.08] px-1.5 py-1 border border-amber-200/70 dark:border-amber-500/20">
                <span className="text-amber-600 dark:text-amber-400 block">高/紧</span>
                <strong className="font-mono text-xs text-amber-700 dark:text-amber-300 tabular-nums">
                  {selectedSeverityCounts.high}
                </strong>
              </div>
              <div className="rounded-lg bg-violet-50/70 dark:bg-violet-500/[0.08] px-1.5 py-1 border border-violet-200/70 dark:border-violet-500/20">
                <span className="text-violet-600 dark:text-violet-400 block">中危</span>
                <strong className="font-mono text-xs text-violet-700 dark:text-violet-300 tabular-nums">
                  {selectedSeverityCounts.medium}
                </strong>
              </div>
              <div className="rounded-lg bg-slate-50/80 dark:bg-white/[0.04] px-1.5 py-1 border border-slate-200/70 dark:border-white/[0.08]">
                <span className="text-slate-500 dark:text-slate-400 block">低危</span>
                <strong className="font-mono text-xs text-slate-700 dark:text-slate-200 tabular-nums">
                  {selectedSeverityCounts.low}
                </strong>
              </div>
            </div>

            {/* 被阻断隔绝的关联漏洞明细列表 */}
            <div className="max-h-[200px] overflow-y-auto workspace-scroll space-y-1.5 pr-0.5">
              {sortedSelectedVulns.length === 0 ? (
                <p className="text-[11px] text-slate-500 dark:text-slate-400 py-1">
                  该端口未关联额外 CVE 漏洞，已完成入向访问面封堵。
                </p>
              ) : (
                sortedSelectedVulns.map((v) => {
                  const sevMeta = VULN_SEVERITY_DISPLAY[v.severity];
                  return (
                    <div
                      key={v.id}
                      className="rounded-lg bg-slate-50/80 dark:bg-white/[0.03] border border-slate-200/80 dark:border-white/[0.07] px-2.5 py-1.5 space-y-0.5"
                    >
                      <div className="flex items-center justify-between gap-1.5 text-[10.5px]">
                        <div className="flex items-center gap-1.5 min-w-0">
                          <span className="font-mono font-semibold text-slate-900 dark:text-white truncate">
                            {v.cve}
                          </span>
                          <span
                            className={`inline-flex items-center gap-1 px-1.5 py-0.2 rounded border text-[9.5px] font-medium shrink-0 ${sevMeta.chipClass}`}
                          >
                            <span className={`w-1.5 h-1.5 rounded-full ${sevMeta.dotClass}`} />
                            <span>{sevMeta.label}</span>
                          </span>
                        </div>
                        <span className="font-mono text-[10px] text-slate-500 dark:text-slate-400 shrink-0 tabular-nums">
                          {v.cvss.toFixed(1)}
                        </span>
                      </div>
                      <p className="text-[10.5px] text-slate-700 dark:text-slate-200 leading-snug line-clamp-2">
                        {v.title}
                      </p>
                    </div>
                  );
                })
              )}
            </div>
          </motion.div>,
          document.body
        )}

      {/* 底部收敛动作条 */}
      <div className="px-4 py-3 border-t border-slate-200/75 dark:border-white/[0.08] bg-slate-50/60 dark:bg-white/[0.015] space-y-2 shrink-0">
        <div className="flex items-center justify-between text-[11px]">
          <span className="font-semibold text-slate-700 dark:text-slate-200">
            端口暴露与横向态势
          </span>
          <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
            已阻断 {convergedCount}/{totalCount}
          </span>
        </div>

        {exposedCount > 0 ? (
          !agentInstalled ? (
            <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-snug">
              当前主机未安装 Agent，暂不支持一键收敛；点击上方{' '}
              <span className="font-mono text-amber-600 dark:text-amber-400">:端口</span>{' '}
              可前往安装 Agent。
            </p>
          ) : onConvergeAllPorts && exposedCount > 1 ? (
            <button
              type="button"
              onClick={onConvergeAllPorts}
              className="w-full inline-flex items-center justify-center gap-1.5 py-1.5 px-3 rounded-lg bg-violet-600 hover:bg-violet-500 text-white text-[11px] font-semibold transition-colors"
            >
              <ShieldBan className="w-3.5 h-3.5" />
              <span>一键收敛全部 {exposedCount} 个待治端口</span>
            </button>
          ) : (
            <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-snug">
              点击上方{' '}
              <span
                className={`font-mono ${
                  hasPublicThreat
                    ? 'text-rose-600 dark:text-rose-400'
                    : 'text-amber-600 dark:text-amber-400'
                }`}
              >
                :端口
              </span>{' '}
              节点即可立即配置微隔离并切断该直连/横向路径。
            </p>
          )
        ) : (
          <p className="text-[11px] text-emerald-600 dark:text-emerald-400 font-medium">
            全部端口均已微隔离阻断，外部直连与跳板横向路径彻底截断。
          </p>
        )}
      </div>
    </div>
  );
}
