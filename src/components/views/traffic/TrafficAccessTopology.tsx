import React, { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { useReducedMotion } from 'motion/react';
import {
  AlertTriangle,
  ArrowRight,
  Crosshair,
  ExternalLink,
  Focus,
  Maximize2,
  Minus,
  Plus,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { AssetListRecord } from '../../../data/assetListData';
import type { NetworkFlowRecord } from '../../../types/navigation';
import { AegisButton } from '../../ui';

export type FlowVerdict = NetworkFlowRecord['verdict'];

interface TrafficAccessTopologyProps {
  flows: NetworkFlowRecord[];
  assetList: AssetListRecord[];
  onInspectRawFlows?: (ip: string) => void;
}

type TierKey = 'external-in' | 'app-edge' | 'internal-svc' | 'external-out';

interface TopologyNode {
  ip: string;
  tier: TierKey;
  asset?: AssetListRecord;
  inboundCount: number;
  outboundCount: number;
  worstVerdict: FlowVerdict;
  totalBytesLabel: string;
  x: number;
  y: number;
}

interface EdgeBundle {
  id: string;
  srcIp: string;
  dstIp: string;
  flows: NetworkFlowRecord[];
  verdict: FlowVerdict;
  label: string;
}

const NODE_W = 204;
const NODE_H = 74;
const ROW_GAP = 22;
const TOP_PAD = 62;
const BOTTOM_PAD = 42;

const TIER_META: Record<TierKey, { title: string; subtitle: string }> = {
  'external-in': { title: '外部源 / 终端接入', subtitle: '入向探测与办公端' },
  'app-edge': { title: '业务应用与网关', subtitle: '东西向与边界路由' },
  'internal-svc': { title: '内部服务与数据', subtitle: '数据库 / 基础底座' },
  'external-out': { title: '外部出向目的', subtitle: '公网外联目标' },
};

const TIER_ORDER: TierKey[] = ['external-in', 'app-edge', 'internal-svc', 'external-out'];

const VERDICT_RANK: Record<FlowVerdict, number> = {
  正常: 1,
  扫描探测: 2,
  异常外连: 3,
};

function worstVerdict(a: FlowVerdict, b: FlowVerdict): FlowVerdict {
  return VERDICT_RANK[b] > VERDICT_RANK[a] ? b : a;
}

function isPrivateOrCampusIp(ip: string): boolean {
  if (ip.startsWith('10.') || ip.startsWith('192.168.')) return true;
  if (ip.startsWith('172.')) {
    const second = Number(ip.split('.')[1]);
    if (second >= 16 && second <= 31) return true;
  }
  return false;
}

function parseBytesToKb(label: string): number {
  const num = parseFloat(label) || 0;
  const upper = label.toUpperCase();
  if (upper.includes('GB')) return num * 1024 * 1024;
  if (upper.includes('MB')) return num * 1024;
  if (upper.includes('KB')) return num;
  return num / 1024;
}

function formatKbSummary(kb: number): string {
  if (kb >= 1024 * 1024) return `${(kb / (1024 * 1024)).toFixed(1)} GB`;
  if (kb >= 1024) return `${(kb / 1024).toFixed(1)} MB`;
  if (kb >= 1) return `${Math.round(kb)} KB`;
  return `${Math.round(kb * 1024)} B`;
}

function useIsDarkTheme(): boolean {
  const [isDark, setIsDark] = useState<boolean>(() =>
    typeof document !== 'undefined'
      ? document.documentElement.classList.contains('dark')
      : false
  );

  useEffect(() => {
    if (typeof document === 'undefined') return;
    const target = document.documentElement;
    const sync = () => setIsDark(target.classList.contains('dark'));
    sync();
    const obs = new MutationObserver(sync);
    obs.observe(target, { attributes: true, attributeFilter: ['class'] });
    return () => obs.disconnect();
  }, []);

  return isDark;
}

function classifyIpTier(
  ip: string,
  inboundFlows: NetworkFlowRecord[],
  outboundFlows: NetworkFlowRecord[],
  asset?: AssetListRecord
): TierKey {
  const isPrivate = isPrivateOrCampusIp(ip);
  const hasInbound = inboundFlows.length > 0;
  const hasOutbound = outboundFlows.length > 0;

  if (!isPrivate) {
    // 资产台账中的公网边界网关（如跳板机）放在应用与网关层
    if (asset && (asset.category === '网关' || asset.category === '主机')) {
      return 'app-edge';
    }
    if (hasOutbound && !hasInbound) return 'external-in';
    if (hasInbound && !hasOutbound) return 'external-out';
    return 'external-in';
  }

  // 办公/终端网段（如 172.16.*）作为发起方归入接入侧，作为被扫目标归入内部服务
  if (ip.startsWith('172.16.')) {
    if (hasOutbound && !hasInbound) return 'external-in';
    if (hasInbound && !hasOutbound) return 'internal-svc';
  }

  // 数据库/中间件资产或纯入站服务端口（3306 / 5432 / 53 / 445 / 6379）归入内部服务层
  const servicePorts = new Set([53, 445, 3306, 5432, 6379, 9200]);
  const mostlyReceivesService =
    hasInbound &&
    inboundFlows.some((f) => servicePorts.has(f.dstPort)) &&
    outboundFlows.length <= inboundFlows.length;

  if (
    asset?.category === '数据库' ||
    asset?.category === '中间件' ||
    (hasInbound && !hasOutbound) ||
    mostlyReceivesService
  ) {
    return 'internal-svc';
  }

  return 'app-edge';
}

function verdictStyleTokens(verdict: FlowVerdict, isDark: boolean) {
  if (verdict === '异常外连') {
    return {
      stroke: isDark ? '#FB7185' : '#E11D48',
      strokeDim: isDark ? 'rgba(251,113,133,0.2)' : 'rgba(225,29,72,0.18)',
      textClass: 'text-rose-600 dark:text-rose-400',
      pillClass:
        'bg-rose-50 text-rose-700 border-rose-200/80 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-500/30',
      nodeRingClass:
        'border-rose-300/90 dark:border-rose-500/45',
      label: '异常外连',
    };
  }
  if (verdict === '扫描探测') {
    return {
      stroke: isDark ? '#FBBF24' : '#D97706',
      strokeDim: isDark ? 'rgba(251,191,36,0.2)' : 'rgba(217,119,6,0.18)',
      textClass: 'text-amber-600 dark:text-amber-400',
      pillClass:
        'bg-amber-50 text-amber-700 border-amber-200/80 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-500/30',
      nodeRingClass:
        'border-amber-300/90 dark:border-amber-500/45',
      label: '扫描探测',
    };
  }
  return {
    stroke: isDark ? '#34D399' : '#059669',
    strokeDim: isDark ? 'rgba(52,211,153,0.18)' : 'rgba(5,150,105,0.18)',
    textClass: 'text-emerald-600 dark:text-emerald-400',
    pillClass:
      'bg-emerald-50 text-emerald-700 border-emerald-200/80 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border-emerald-500/30',
    nodeRingClass:
      'border-slate-200/90 dark:border-white/[0.1]',
    label: '正常',
  };
}

function buildCurveGeometry(
  src: { x: number; y: number },
  dst: { x: number; y: number },
  pairOffsetIndex = 0
) {
  const sameRowBand = Math.abs(src.x - dst.x) < 30;
  const reverse = src.x > dst.x + 30;

  if (sameRowBand) {
    // 同列纵向弧线（右侧绕出）
    const sx = src.x + NODE_W;
    const sy = src.y + NODE_H / 2;
    const ex = dst.x + NODE_W;
    const ey = dst.y + NODE_H / 2;
    const bulge = 64 + pairOffsetIndex * 18;
    const path = `M ${sx} ${sy} C ${sx + bulge} ${sy}, ${ex + bulge} ${ey}, ${ex} ${ey}`;
    const lx = sx + bulge * 0.72;
    const ly = (sy + ey) / 2;
    return { path, lx, ly };
  }

  if (reverse) {
    // 反向回包/回连（从顶部或底部弧绕，避免穿过中间卡片）
    const sx = src.x + NODE_W / 2;
    const sy = src.y;
    const ex = dst.x + NODE_W / 2;
    const ey = dst.y;
    const arcLift = 58 + pairOffsetIndex * 18;
    const topY = Math.min(sy, ey) - arcLift;
    const path = `M ${sx} ${sy} C ${sx} ${topY}, ${ex} ${topY}, ${ex} ${ey}`;
    const lx = (sx + ex) / 2;
    const ly = topY + (Math.min(sy, ey) - topY) * 0.28;
    return { path, lx, ly };
  }

  // 标准从左向右有向流曲线
  const sx = src.x + NODE_W;
  const sy = src.y + NODE_H / 2;
  const ex = dst.x;
  const ey = dst.y + NODE_H / 2;
  const dx = Math.max(48, ex - sx);
  const c1x = sx + dx * 0.46;
  const c2x = ex - dx * 0.46;
  const path = `M ${sx} ${sy} C ${c1x} ${sy}, ${c2x} ${ey}, ${ex} ${ey}`;
  const lx = (sx + ex) / 2;
  const ly = (sy + ey) / 2 + pairOffsetIndex * 16;
  return { path, lx, ly };
}

export function TrafficAccessTopology({
  flows,
  assetList,
  onInspectRawFlows,
}: TrafficAccessTopologyProps) {
  const uid = useId().replace(/:/g, '');
  const isDark = useIsDarkTheme();
  const prefersReducedMotion = Boolean(useReducedMotion());

  const [focusIp, setFocusIp] = useState<string | null>(null);
  const [selectedNodeIp, setSelectedNodeIp] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [hoveredNodeIp, setHoveredNodeIp] = useState<string | null>(null);
  const [hoveredEdgeId, setHoveredEdgeId] = useState<string | null>(null);

  // 节点手动拖拽偏移 + 画布平移缩放
  const [nodeOffsets, setNodeOffsets] = useState<Record<string, { dx: number; dy: number }>>({});
  const [pan, setPan] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [zoom, setZoom] = useState<number>(1);
  const viewportRef = useRef<HTMLDivElement>(null);
  const [viewportSize, setViewportSize] = useState<{ w: number; h: number }>({ w: 860, h: 520 });

  const assetByIp = useMemo(() => {
    const map = new Map<string, AssetListRecord>();
    assetList.forEach((a) => map.set(a.ip, a));
    return map;
  }, [assetList]);

  // 若聚焦节点在当前过滤流中已不存在，自动退出聚焦
  const visibleFlows = useMemo(() => {
    if (!focusIp) return flows;
    const related = flows.filter((f) => f.srcIp === focusIp || f.dstIp === focusIp);
    return related.length > 0 ? related : flows;
  }, [flows, focusIp]);

  useEffect(() => {
    if (focusIp && !flows.some((f) => f.srcIp === focusIp || f.dstIp === focusIp)) {
      setFocusIp(null);
    }
  }, [flows, focusIp]);

  // 聚合边的分组 (srcIp -> dstIp)
  const edgeBundles = useMemo<EdgeBundle[]>(() => {
    const map = new Map<string, EdgeBundle>();
    for (const flow of visibleFlows) {
      const id = `${flow.srcIp}->${flow.dstIp}`;
      const existing = map.get(id);
      if (existing) {
        existing.flows.push(flow);
        existing.verdict = worstVerdict(existing.verdict, flow.verdict);
      } else {
        map.set(id, {
          id,
          srcIp: flow.srcIp,
          dstIp: flow.dstIp,
          flows: [flow],
          verdict: flow.verdict,
          label: '',
        });
      }
    }
    return Array.from(map.values()).map((b) => {
      const ports = Array.from(
        new Set(
          b.flows.map((f) =>
            f.dstPort > 0
              ? `:${f.dstPort}${f.appProtocol ? ` ${f.appProtocol}` : ''}`
              : f.protocol
          )
        )
      );
      const label =
        ports.length === 1
          ? ports[0]
          : `${ports[0]} 等 ${b.flows.length} 项`;
      return { ...b, label };
    });
  }, [visibleFlows]);

  // 构建节点与布局坐标
  const layout = useMemo(() => {
    const ips = Array.from(
      new Set(visibleFlows.flatMap((f) => [f.srcIp, f.dstIp]))
    );

    if (ips.length === 0) {
      return {
        nodes: [] as TopologyNode[],
        activeColumns: [] as Array<{ key: string; title: string; subtitle: string; x: number }>,
        worldW: 880,
        worldH: 480,
      };
    }

    const rawNodes: Omit<TopologyNode, 'x' | 'y'>[] = ips.map((ip) => {
      const inbound = visibleFlows.filter((f) => f.dstIp === ip);
      const outbound = visibleFlows.filter((f) => f.srcIp === ip);
      const allAttached = [...inbound, ...outbound];
      let worst: FlowVerdict = '正常';
      let kb = 0;
      for (const f of allAttached) {
        worst = worstVerdict(worst, f.verdict);
        kb += parseBytesToKb(f.bytes);
      }
      const asset = assetByIp.get(ip);

      let tier: TierKey;
      if (focusIp) {
        if (ip === focusIp) tier = 'app-edge';
        else if (inbound.some((f) => f.srcIp === focusIp)) tier = 'external-out';
        else tier = 'external-in';
      } else {
        tier = classifyIpTier(ip, inbound, outbound, asset);
      }

      return {
        ip,
        tier,
        asset,
        inboundCount: inbound.length,
        outboundCount: outbound.length,
        worstVerdict: worst,
        totalBytesLabel: formatKbSummary(kb),
      };
    });

    const groups = new Map<TierKey, Omit<TopologyNode, 'x' | 'y'>[]>();
    TIER_ORDER.forEach((t) => groups.set(t, []));
    rawNodes.forEach((n) => groups.get(n.tier)!.push(n));

    // 按风险优先级与流量活跃度排序，异常节点靠上展示
    TIER_ORDER.forEach((t) => {
      groups.get(t)!.sort((a, b) => {
        const vDiff = VERDICT_RANK[b.worstVerdict] - VERDICT_RANK[a.worstVerdict];
        if (vDiff !== 0) return vDiff;
        return b.inboundCount + b.outboundCount - (a.inboundCount + a.outboundCount);
      });
    });

    const presentTiers = TIER_ORDER.filter((t) => groups.get(t)!.length > 0);
    const colCount = presentTiers.length;
    const colGap = colCount <= 2 ? 210 : colCount === 3 ? 118 : 76;
    const sideMargin = 36;
    const worldW = Math.max(
      820,
      sideMargin * 2 + colCount * NODE_W + Math.max(0, colCount - 1) * colGap
    );

    const maxNodesInCol = Math.max(1, ...presentTiers.map((t) => groups.get(t)!.length));
    const worldH = Math.max(460, TOP_PAD + maxNodesInCol * (NODE_H + ROW_GAP) - ROW_GAP + BOTTOM_PAD);

    const startX = (worldW - (colCount * NODE_W + Math.max(0, colCount - 1) * colGap)) / 2;

    const activeColumns: Array<{ key: string; title: string; subtitle: string; x: number }> = [];
    const placedNodes: TopologyNode[] = [];

    presentTiers.forEach((tier, colIdx) => {
      const colNodes = groups.get(tier)!;
      const colX = startX + colIdx * (NODE_W + colGap);
      const colContentH = colNodes.length * NODE_H + (colNodes.length - 1) * ROW_GAP;
      const colStartY = Math.max(TOP_PAD, (worldH - colContentH) / 2 + 12);

      const headerMeta = focusIp
        ? tier === 'external-in'
          ? { title: '入向访问源', subtitle: `访问 ${focusIp}` }
          : tier === 'app-edge'
          ? { title: '当前聚焦节点', subtitle: '入站与出站中心' }
          : { title: '出向访问目的', subtitle: `由 ${focusIp} 发起` }
        : TIER_META[tier];

      activeColumns.push({
        key: tier,
        title: headerMeta.title,
        subtitle: headerMeta.subtitle,
        x: colX,
      });

      colNodes.forEach((node, rowIdx) => {
        const offset = nodeOffsets[node.ip] ?? { dx: 0, dy: 0 };
        placedNodes.push({
          ...node,
          x: colX + offset.dx,
          y: colStartY + rowIdx * (NODE_H + ROW_GAP) + offset.dy,
        });
      });
    });

    return {
      nodes: placedNodes,
      activeColumns,
      worldW,
      worldH,
    };
  }, [visibleFlows, assetByIp, focusIp, nodeOffsets]);

  const nodeMap = useMemo(() => {
    const m = new Map<string, TopologyNode>();
    layout.nodes.forEach((n) => m.set(n.ip, n));
    return m;
  }, [layout.nodes]);

  // 监测画布容器尺寸并在初始/切换聚焦模式时自适应居中
  const fitCanvas = useCallback(() => {
    const el = viewportRef.current;
    const vw = el?.clientWidth || viewportSize.w || 820;
    const vh = el?.clientHeight || viewportSize.h || 480;
    const pad = 20;
    const scaleX = (vw - pad * 2) / layout.worldW;
    const scaleY = (vh - pad * 2) / layout.worldH;
    const nextZoom = Math.min(1.08, Math.max(0.62, Math.min(scaleX, scaleY)));
    const nextPanX = (vw - layout.worldW * nextZoom) / 2;
    const nextPanY = (vh - layout.worldH * nextZoom) / 2;
    setZoom(Number(nextZoom.toFixed(2)));
    setPan({ x: Math.round(nextPanX), y: Math.round(nextPanY) });
  }, [layout.worldW, layout.worldH, viewportSize.w, viewportSize.h]);

  useEffect(() => {
    const el = viewportRef.current;
    if (!el) return;
    const updateSize = () => {
      if (el.clientWidth > 0 && el.clientHeight > 0) {
        setViewportSize({ w: el.clientWidth, h: el.clientHeight });
      }
    };
    updateSize();
    const ro = new ResizeObserver(updateSize);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    fitCanvas();
    // 仅当世界画布尺寸或聚焦目标改变时自动适应视图
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [layout.worldW, layout.worldH, focusIp, viewportSize.w]);

  // 画布平移与节点拖拽交互
  const dragStateRef = useRef<
    | { type: 'pan'; startX: number; startY: number; origPanX: number; origPanY: number; moved: boolean }
    | { type: 'node'; ip: string; startX: number; startY: number; origDx: number; origDy: number; moved: boolean }
    | null
  >(null);
  const suppressNextClickRef = useRef(false);

  const handleCanvasPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    suppressNextClickRef.current = false;
    dragStateRef.current = {
      type: 'pan',
      startX: e.clientX,
      startY: e.clientY,
      origPanX: pan.x,
      origPanY: pan.y,
      moved: false,
    };
  };

  const handleNodePointerDown = (e: React.PointerEvent<HTMLDivElement>, ip: string) => {
    e.stopPropagation();
    if (e.button !== 0) return;
    suppressNextClickRef.current = false;
    const cur = nodeOffsets[ip] ?? { dx: 0, dy: 0 };
    dragStateRef.current = {
      type: 'node',
      ip,
      startX: e.clientX,
      startY: e.clientY,
      origDx: cur.dx,
      origDy: cur.dy,
      moved: false,
    };
  };

  useEffect(() => {
    const onMove = (e: PointerEvent) => {
      const drag = dragStateRef.current;
      if (!drag) return;
      const dxScreen = e.clientX - drag.startX;
      const dyScreen = e.clientY - drag.startY;
      if (Math.abs(dxScreen) > 4 || Math.abs(dyScreen) > 4) {
        drag.moved = true;
      }
      if (drag.type === 'pan') {
        setPan({ x: drag.origPanX + dxScreen, y: drag.origPanY + dyScreen });
      } else {
        setNodeOffsets((prev) => ({
          ...prev,
          [drag.ip]: {
            dx: drag.origDx + dxScreen / zoom,
            dy: drag.origDy + dyScreen / zoom,
          },
        }));
      }
    };

    const onUp = () => {
      const drag = dragStateRef.current;
      dragStateRef.current = null;
      if (drag?.moved) {
        suppressNextClickRef.current = true;
        return;
      }
      if (drag && !drag.moved && drag.type === 'pan') {
        setSelectedNodeIp(null);
        setSelectedEdgeId(null);
      }
    };

    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
    return () => {
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
    };
  }, [zoom]);

  const handleWheel = (e: React.WheelEvent<HTMLDivElement>) => {
    if (!viewportRef.current) return;
    const rect = viewportRef.current.getBoundingClientRect();
    const mouseX = e.clientX - rect.left;
    const mouseY = e.clientY - rect.top;
    const delta = e.deltaY < 0 ? 1.08 : 0.92;
    const nextZoom = Math.min(1.65, Math.max(0.55, Number((zoom * delta).toFixed(2))));
    if (nextZoom === zoom) return;

    const ratio = nextZoom / zoom;
    setPan({
      x: mouseX - (mouseX - pan.x) * ratio,
      y: mouseY - (mouseY - pan.y) * ratio,
    });
    setZoom(nextZoom);
  };

  // 当前高亮上下文（悬浮优先，其次选中）
  const activeNodeIp = hoveredNodeIp ?? selectedNodeIp;
  const activeEdgeId = hoveredEdgeId ?? selectedEdgeId;

  const isEdgeHighlighted = useCallback(
    (bundle: EdgeBundle): boolean => {
      if (activeEdgeId) return bundle.id === activeEdgeId;
      if (activeNodeIp) {
        return bundle.srcIp === activeNodeIp || bundle.dstIp === activeNodeIp;
      }
      return true;
    },
    [activeEdgeId, activeNodeIp]
  );

  const isNodeHighlighted = useCallback(
    (ip: string): boolean => {
      if (activeEdgeId) {
        const edge = edgeBundles.find((e) => e.id === activeEdgeId);
        return edge ? edge.srcIp === ip || edge.dstIp === ip : true;
      }
      if (activeNodeIp) {
        if (ip === activeNodeIp) return true;
        return edgeBundles.some(
          (e) =>
            (e.srcIp === activeNodeIp && e.dstIp === ip) ||
            (e.dstIp === activeNodeIp && e.srcIp === ip)
        );
      }
      return true;
    },
    [activeEdgeId, activeNodeIp, edgeBundles]
  );

  // 右侧检查器选中数据
  const inspectedNode = selectedNodeIp ? nodeMap.get(selectedNodeIp) ?? null : null;
  const inspectedEdge = selectedEdgeId
    ? edgeBundles.find((b) => b.id === selectedEdgeId) ?? null
    : null;

  const nodeInboundFlows = useMemo(
    () => (inspectedNode ? visibleFlows.filter((f) => f.dstIp === inspectedNode.ip) : []),
    [inspectedNode, visibleFlows]
  );
  const nodeOutboundFlows = useMemo(
    () => (inspectedNode ? visibleFlows.filter((f) => f.srcIp === inspectedNode.ip) : []),
    [inspectedNode, visibleFlows]
  );

  // 概览统计（右侧默认展示）
  const overviewStats = useMemo(() => {
    let anomalous = 0;
    let scanning = 0;
    for (const f of visibleFlows) {
      if (f.verdict === '异常外连') anomalous += 1;
      else if (f.verdict === '扫描探测') scanning += 1;
    }
    const sortedBundles = [...edgeBundles].sort(
      (a, b) => VERDICT_RANK[b.verdict] - VERDICT_RANK[a.verdict]
    );
    return {
      nodeCount: layout.nodes.length,
      edgeCount: edgeBundles.length,
      anomalous,
      scanning,
      sortedBundles,
    };
  }, [visibleFlows, edgeBundles, layout.nodes.length]);

  const hasCustomLayout = Object.keys(nodeOffsets).length > 0;

  return (
    <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_328px] gap-3.5 items-stretch">
      {/* 左侧主拓扑画布：自适应浅色/深色主题 */}
      <div className="relative min-h-[500px] h-[calc(100vh-305px)] max-h-[680px] rounded-2xl border border-slate-200/90 dark:border-white/10 bg-[#F8FAFC] dark:bg-[#0B111E] overflow-hidden select-none flex flex-col">
        {/* 细粒度点阵背景（适配深浅色系） */}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0"
          style={{
            backgroundImage: isDark
              ? 'radial-gradient(rgba(148, 163, 184, 0.16) 1px, transparent 1px)'
              : 'radial-gradient(rgba(100, 116, 139, 0.22) 1px, transparent 1px)',
            backgroundSize: '20px 20px',
            backgroundPosition: `${pan.x % 20}px ${pan.y % 20}px`,
          }}
        />

        {/* 顶部轻量悬浮栏：图例与聚焦切换 */}
        <div className="relative z-20 flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 border-b border-slate-200/75 dark:border-white/[0.07] bg-white/80 dark:bg-[#0F172A]/80 backdrop-blur-md">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11.5px] text-slate-600 dark:text-slate-300">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-[2px] rounded-full bg-emerald-600 dark:bg-emerald-400" />
              正常流向
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-[2px] rounded-full bg-amber-600 dark:bg-amber-400" />
              扫描探测
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-[2px] rounded-full bg-rose-600 dark:bg-rose-400" />
              异常外连
            </span>
            <span className="hidden sm:inline text-slate-400 dark:text-slate-500">
              单击节点或连线查看详情 · 拖拽节点调整布局 · 滚轮缩放
            </span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {focusIp && (
              <button
                type="button"
                onClick={() => {
                  setFocusIp(null);
                  setNodeOffsets({});
                }}
                className="inline-flex items-center gap-1 h-7 px-2.5 rounded-lg bg-violet-500/12 dark:bg-violet-500/20 text-violet-700 dark:text-violet-200 text-xs font-medium hover:bg-violet-500/20 transition-colors whitespace-nowrap"
              >
                <RotateCcw className="w-3 h-3" />
                <span>返回全景 ({focusIp})</span>
              </button>
            )}
            {hasCustomLayout && (
              <button
                type="button"
                onClick={() => {
                  setNodeOffsets({});
                  setTimeout(fitCanvas, 0);
                }}
                className="inline-flex items-center gap-1 h-7 px-2 rounded-lg text-xs text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-white/[0.08] transition-colors whitespace-nowrap"
              >
                <span>重置排版</span>
              </button>
            )}
          </div>
        </div>

        {/* 交互舞台 */}
        <div
          ref={viewportRef}
          onPointerDown={handleCanvasPointerDown}
          onWheel={handleWheel}
          className="relative flex-1 min-h-0 overflow-hidden cursor-grab active:cursor-grabbing"
        >
          <div
            style={{
              width: layout.worldW,
              height: layout.worldH,
              transform: `translate3d(${pan.x}px, ${pan.y}px, 0) scale(${zoom})`,
              transformOrigin: '0 0',
            }}
            className="relative"
          >
            {/* 分层区域表头（随画布缩放对齐） */}
            {layout.activeColumns.map((col) => (
              <div
                key={col.key}
                style={{ left: col.x, top: 14, width: NODE_W }}
                className="absolute pointer-events-none select-none flex items-baseline justify-between gap-2 px-1"
              >
                <span className="text-[11.5px] font-semibold text-slate-700 dark:text-slate-200">
                  {col.title}
                </span>
                <span className="text-[10.5px] text-slate-400 dark:text-slate-500 truncate">
                  {col.subtitle}
                </span>
              </div>
            ))}

            {/* 区域分割虚线 */}
            {layout.activeColumns.slice(1).map((col, idx) => {
              const prevX = layout.activeColumns[idx].x + NODE_W;
              const dividerX = (prevX + col.x) / 2;
              return (
                <div
                  key={`div-${col.key}`}
                  style={{ left: dividerX, top: 14, height: layout.worldH - 28 }}
                  className="absolute w-px border-l border-dashed border-slate-200/80 dark:border-white/[0.07] pointer-events-none"
                />
              );
            })}

            {/* SVG 有向流连线层 */}
            <svg
              width={layout.worldW}
              height={layout.worldH}
              className="absolute inset-0 overflow-visible pointer-events-none"
              aria-hidden="true"
            >
              <defs>
                <marker
                  id={`arrow-normal-${uid}`}
                  viewBox="0 0 10 10"
                  refX="8.5"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill={isDark ? '#34D399' : '#059669'} />
                </marker>
                <marker
                  id={`arrow-scan-${uid}`}
                  viewBox="0 0 10 10"
                  refX="8.5"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill={isDark ? '#FBBF24' : '#D97706'} />
                </marker>
                <marker
                  id={`arrow-alert-${uid}`}
                  viewBox="0 0 10 10"
                  refX="8.5"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill={isDark ? '#FB7185' : '#E11D48'} />
                </marker>
              </defs>

              {edgeBundles.map((bundle, idx) => {
                const src = nodeMap.get(bundle.srcIp);
                const dst = nodeMap.get(bundle.dstIp);
                if (!src || !dst) return null;

                const highlighted = isEdgeHighlighted(bundle);
                const hasFocus = Boolean(activeNodeIp || activeEdgeId);
                const tokens = verdictStyleTokens(bundle.verdict, isDark);
                const markerId =
                  bundle.verdict === '异常外连'
                    ? `arrow-alert-${uid}`
                    : bundle.verdict === '扫描探测'
                    ? `arrow-scan-${uid}`
                    : `arrow-normal-${uid}`;

                const { path } = buildCurveGeometry(src, dst, 0);
                const strokeOpacity = highlighted ? (hasFocus ? 0.96 : 0.78) : 0.14;
                const strokeWidth = highlighted
                  ? bundle.verdict === '正常'
                    ? 1.75
                    : 2.2
                  : 1.25;

                return (
                  <g key={bundle.id} className="transition-opacity duration-150">
                    {/* 隐形宽点击热区 */}
                    <path
                      d={path}
                      fill="none"
                      stroke="transparent"
                      strokeWidth={14}
                      className="pointer-events-auto cursor-pointer"
                      onPointerDown={(e) => e.stopPropagation()}
                      onMouseEnter={() => setHoveredEdgeId(bundle.id)}
                      onMouseLeave={() =>
                        setHoveredEdgeId((cur) => (cur === bundle.id ? null : cur))
                      }
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedNodeIp(null);
                        setSelectedEdgeId((cur) =>
                          cur === bundle.id ? null : bundle.id
                        );
                      }}
                    />

                    {/* 外层柔和光晕（仅异常/扫描或高亮时） */}
                    {highlighted && bundle.verdict !== '正常' && (
                      <path
                        d={path}
                        fill="none"
                        stroke={tokens.stroke}
                        strokeWidth={strokeWidth + 4}
                        strokeOpacity={isDark ? 0.18 : 0.12}
                        strokeLinecap="round"
                      />
                    )}

                    {/* 主有向连线 */}
                    <path
                      d={path}
                      fill="none"
                      stroke={tokens.stroke}
                      strokeWidth={strokeWidth}
                      strokeOpacity={strokeOpacity}
                      strokeDasharray={
                        bundle.verdict === '扫描探测'
                          ? '5 4'
                          : bundle.verdict === '异常外连'
                          ? '7 4'
                          : undefined
                      }
                      markerEnd={`url(#${markerId})`}
                    />

                    {/* 流动方向微粒（高亮流向时呈现，遵守减弱动画偏好） */}
                    {!prefersReducedMotion && highlighted && (
                      <circle r="2.6" fill={tokens.stroke} opacity="0.95">
                        <animateMotion
                          dur={`${Math.max(1.8, 3.2 - idx * 0.12)}s`}
                          begin={`${(idx * 0.25) % 1.5}s`}
                          repeatCount="indefinite"
                          path={path}
                        />
                      </circle>
                    )}
                  </g>
                );
              })}
            </svg>

            {/* 边中点标签（清晰标注端口与协议） */}
            {edgeBundles.map((bundle) => {
              const src = nodeMap.get(bundle.srcIp);
              const dst = nodeMap.get(bundle.dstIp);
              if (!src || !dst) return null;
              const highlighted = isEdgeHighlighted(bundle);
              const tokens = verdictStyleTokens(bundle.verdict, isDark);
              const { lx, ly } = buildCurveGeometry(src, dst, 0);
              const isSelected = selectedEdgeId === bundle.id;

              return (
                <button
                  key={`label-${bundle.id}`}
                  type="button"
                  onPointerDown={(e) => e.stopPropagation()}
                  onMouseEnter={() => setHoveredEdgeId(bundle.id)}
                  onMouseLeave={() =>
                    setHoveredEdgeId((cur) => (cur === bundle.id ? null : cur))
                  }
                  onClick={(e) => {
                    e.stopPropagation();
                    setSelectedNodeIp(null);
                    setSelectedEdgeId((cur) => (cur === bundle.id ? null : bundle.id));
                  }}
                  style={{
                    left: lx,
                    top: ly,
                    transform: 'translate(-50%, -50%)',
                  }}
                  className={`absolute z-10 px-1.5 py-[2px] rounded-md border font-mono text-[10.5px] leading-tight whitespace-nowrap transition-all cursor-pointer ${
                    highlighted ? 'opacity-100' : 'opacity-20 pointer-events-none'
                  } ${
                    isSelected
                      ? 'bg-violet-600 text-white border-violet-500 shadow-sm'
                      : `bg-white/95 dark:bg-[#0F172A]/95 ${tokens.pillClass}`
                  }`}
                >
                  {bundle.label}
                </button>
              );
            })}

            {/* HTML 节点卡片层 */}
            {layout.nodes.map((node) => {
              const isSelected = selectedNodeIp === node.ip;
              const isFocused = focusIp === node.ip;
              const highlighted = isNodeHighlighted(node.ip);
              const tokens = verdictStyleTokens(node.worstVerdict, isDark);
              const isPublic = !isPrivateOrCampusIp(node.ip);

              const subtitle = node.asset
                ? `${node.asset.name} · ${node.asset.securityZone}`
                : isPublic
                ? '公网外部节点'
                : '内网主机节点';

              return (
                <div
                  key={node.ip}
                  onPointerDown={(e) => handleNodePointerDown(e, node.ip)}
                  onMouseEnter={() => setHoveredNodeIp(node.ip)}
                  onMouseLeave={() =>
                    setHoveredNodeIp((cur) => (cur === node.ip ? null : cur))
                  }
                  onClick={(e) => {
                    e.stopPropagation();
                    if (suppressNextClickRef.current) {
                      suppressNextClickRef.current = false;
                      return;
                    }
                    setSelectedEdgeId(null);
                    setSelectedNodeIp((cur) => (cur === node.ip ? null : node.ip));
                  }}
                  onDoubleClick={(e) => {
                    e.stopPropagation();
                    setFocusIp(node.ip);
                    setSelectedNodeIp(node.ip);
                    setSelectedEdgeId(null);
                    setNodeOffsets({});
                  }}
                  style={{
                    left: node.x,
                    top: node.y,
                    width: NODE_W,
                    height: NODE_H,
                  }}
                  className={`absolute z-20 rounded-xl border px-3 py-2 flex flex-col justify-between transition-all duration-150 cursor-pointer ${
                    highlighted ? 'opacity-100' : 'opacity-25'
                  } ${
                    isSelected || isFocused
                      ? 'border-violet-500 dark:border-violet-400 bg-white dark:bg-[#162036] ring-2 ring-violet-500/20 shadow-[0_8px_24px_-8px_rgba(124,58,237,0.3)]'
                      : `${tokens.nodeRingClass} bg-white/95 dark:bg-[#131C2E]/95 shadow-[0_4px_14px_-6px_rgba(15,23,42,0.1)] dark:shadow-[0_6px_18px_-6px_rgba(0,0,0,0.45)] hover:border-slate-300 dark:hover:border-white/25`
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 min-w-0">
                    <span className="font-mono text-[12.5px] font-semibold tabular-nums text-slate-900 dark:text-white truncate">
                      {node.ip}
                    </span>
                    {node.worstVerdict !== '正常' ? (
                      <span
                        className={`text-[10.5px] font-medium shrink-0 whitespace-nowrap ${tokens.textClass}`}
                      >
                        {tokens.label}
                      </span>
                    ) : isFocused ? (
                      <span className="text-[10.5px] font-medium text-violet-600 dark:text-violet-300 shrink-0 whitespace-nowrap">
                        聚焦中
                      </span>
                    ) : null}
                  </div>

                  <p
                    title={subtitle}
                    className="text-[11px] text-slate-500 dark:text-slate-400 truncate"
                  >
                    {subtitle}
                  </p>

                  <div className="flex items-center justify-between gap-2 text-[10.5px] font-mono tabular-nums text-slate-400 dark:text-slate-500">
                    <span>
                      入 {node.inboundCount} · 出 {node.outboundCount}
                    </span>
                    <span>{node.totalBytesLabel}</span>
                  </div>
                </div>
              );
            })}
          </div>

          {/* 右下角画布缩放控制浮条 */}
          <div
            onPointerDown={(e) => e.stopPropagation()}
            className="absolute bottom-3 right-3 z-30 inline-flex items-center gap-0.5 p-1 rounded-xl border border-slate-200/90 dark:border-white/12 bg-white/90 dark:bg-slate-900/90 backdrop-blur-md shadow-sm"
          >
            <button
              type="button"
              aria-label="缩小画布"
              onClick={() => setZoom((z) => Math.max(0.55, Number((z - 0.1).toFixed(2))))}
              className="w-7 h-7 rounded-lg inline-flex items-center justify-center text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/[0.08] transition-colors"
            >
              <Minus className="w-3.5 h-3.5" />
            </button>
            <span className="px-1.5 font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400 min-w-[42px] text-center">
              {Math.round(zoom * 100)}%
            </span>
            <button
              type="button"
              aria-label="放大画布"
              onClick={() => setZoom((z) => Math.min(1.65, Number((z + 0.1).toFixed(2))))}
              className="w-7 h-7 rounded-lg inline-flex items-center justify-center text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/[0.08] transition-colors"
            >
              <Plus className="w-3.5 h-3.5" />
            </button>
            <span className="h-4 w-px bg-slate-200 dark:bg-white/10 mx-0.5" aria-hidden="true" />
            <button
              type="button"
              aria-label="居中适应"
              title="居中适应画布"
              onClick={fitCanvas}
              className="w-7 h-7 rounded-lg inline-flex items-center justify-center text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/[0.08] transition-colors"
            >
              <Maximize2 className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* 右侧实时检查器面板：节点资产联动 / 连线详情 / 全局风险流向清单 */}
      <aside className="min-h-[500px] h-[calc(100vh-305px)] max-h-[680px] rounded-2xl border border-slate-200/90 dark:border-white/10 bg-white/90 dark:bg-[#0F172A]/85 backdrop-blur-xl flex flex-col overflow-hidden">
        {inspectedNode ? (
          <>
            <div className="shrink-0 px-4 py-3.5 border-b border-slate-200/80 dark:border-white/[0.08] space-y-2.5">
              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <p className="text-[11px] text-slate-400 dark:text-slate-500">
                    节点访问详情
                  </p>
                  <h3 className="font-mono text-[15px] font-semibold tabular-nums text-slate-900 dark:text-white truncate">
                    {inspectedNode.ip}
                  </h3>
                  <p className="text-xs text-slate-500 dark:text-slate-400 truncate mt-0.5">
                    {inspectedNode.asset
                      ? `${inspectedNode.asset.name} · ${inspectedNode.asset.securityZone}`
                      : isPrivateOrCampusIp(inspectedNode.ip)
                      ? '内网未纳管主机'
                      : '公网外部地址'}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedNodeIp(null)}
                  className="text-[11.5px] text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition-colors shrink-0"
                >
                  返回概览
                </button>
              </div>

              {inspectedNode.asset && (
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11.5px] text-slate-500 dark:text-slate-400">
                  <span>负责人：{inspectedNode.asset.owner}</span>
                  <span>·</span>
                  <span>等级：{inspectedNode.asset.importanceLevel}</span>
                  <span>·</span>
                  <span className="font-mono tabular-nums">
                    风险分 {inspectedNode.asset.riskScore}
                  </span>
                </div>
              )}

              <div className="flex items-center gap-2 pt-0.5">
                <AegisButton
                  size="table"
                  variant={focusIp === inspectedNode.ip ? 'default' : 'subtle'}
                  leftIcon={<Focus className="w-3 h-3" />}
                  onClick={() => {
                    if (focusIp === inspectedNode.ip) {
                      setFocusIp(null);
                    } else {
                      setFocusIp(inspectedNode.ip);
                    }
                    setNodeOffsets({});
                  }}
                >
                  {focusIp === inspectedNode.ip ? '退出聚焦' : '聚焦此节点'}
                </AegisButton>
                {onInspectRawFlows && (
                  <AegisButton
                    size="table"
                    variant="default"
                    leftIcon={<ExternalLink className="w-3 h-3" />}
                    onClick={() => onInspectRawFlows(inspectedNode.ip)}
                  >
                    原始流量
                  </AegisButton>
                )}
              </div>
            </div>

            <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll p-4 space-y-4">
              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-700 dark:text-slate-200">
                    入站访问（被访问）
                  </span>
                  <span className="font-mono text-[11px] tabular-nums text-slate-400">
                    {nodeInboundFlows.length} 条
                  </span>
                </div>
                {nodeInboundFlows.length === 0 ? (
                  <p className="text-xs text-slate-400 dark:text-slate-500 py-1">
                    暂无入站流量记录
                  </p>
                ) : (
                  <div className="divide-y divide-slate-200/70 dark:divide-white/[0.06] rounded-xl border border-slate-200/80 dark:border-white/[0.08] overflow-hidden">
                    {nodeInboundFlows.map((f) => {
                      const tokens = verdictStyleTokens(f.verdict, isDark);
                      return (
                        <button
                          key={f.id}
                          type="button"
                          onClick={() => {
                            setSelectedNodeIp(null);
                            setSelectedEdgeId(`${f.srcIp}->${f.dstIp}`);
                          }}
                          className="w-full text-left px-3 py-2 hover:bg-slate-50 dark:hover:bg-white/[0.04] transition-colors space-y-0.5"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-xs font-medium text-slate-900 dark:text-white tabular-nums truncate">
                              {f.srcIp}
                            </span>
                            <span className={`text-[11px] font-medium shrink-0 ${tokens.textClass}`}>
                              {f.verdict}
                            </span>
                          </div>
                          <div className="flex items-center justify-between gap-2 text-[11px] font-mono text-slate-400 dark:text-slate-500 tabular-nums">
                            <span>
                              → :{f.dstPort || f.protocol} ({f.appProtocol ?? f.protocol})
                            </span>
                            <span>{f.bytes}</span>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-slate-700 dark:text-slate-200">
                    出站访问（主动连出）
                  </span>
                  <span className="font-mono text-[11px] tabular-nums text-slate-400">
                    {nodeOutboundFlows.length} 条
                  </span>
                </div>
                {nodeOutboundFlows.length === 0 ? (
                  <p className="text-xs text-slate-400 dark:text-slate-500 py-1">
                    暂无出站流量记录
                  </p>
                ) : (
                  <div className="divide-y divide-slate-200/70 dark:divide-white/[0.06] rounded-xl border border-slate-200/80 dark:border-white/[0.08] overflow-hidden">
                    {nodeOutboundFlows.map((f) => {
                      const tokens = verdictStyleTokens(f.verdict, isDark);
                      return (
                        <button
                          key={f.id}
                          type="button"
                          onClick={() => {
                            setSelectedNodeIp(null);
                            setSelectedEdgeId(`${f.srcIp}->${f.dstIp}`);
                          }}
                          className="w-full text-left px-3 py-2 hover:bg-slate-50 dark:hover:bg-white/[0.04] transition-colors space-y-0.5"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-xs font-medium text-slate-900 dark:text-white tabular-nums truncate">
                              {f.dstIp}
                              {f.dstPort > 0 ? `:${f.dstPort}` : ''}
                            </span>
                            <span className={`text-[11px] font-medium shrink-0 ${tokens.textClass}`}>
                              {f.verdict}
                            </span>
                          </div>
                          <div className="flex items-center justify-between gap-2 text-[11px] font-mono text-slate-400 dark:text-slate-500 tabular-nums">
                            <span>
                              {f.protocol} · {f.appProtocol ?? '-'} · {f.direction}
                            </span>
                            <span>{f.bytes}</span>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          </>
        ) : inspectedEdge ? (
          <>
            <div className="shrink-0 px-4 py-3.5 border-b border-slate-200/80 dark:border-white/[0.08] space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-slate-400 dark:text-slate-500">
                  连接流向详情
                </span>
                <button
                  type="button"
                  onClick={() => setSelectedEdgeId(null)}
                  className="text-[11.5px] text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition-colors"
                >
                  返回概览
                </button>
              </div>
              <div className="flex items-center gap-1.5 font-mono text-[13px] font-semibold text-slate-900 dark:text-white tabular-nums flex-wrap">
                <button
                  type="button"
                  onClick={() => {
                    setSelectedEdgeId(null);
                    setSelectedNodeIp(inspectedEdge.srcIp);
                  }}
                  className="hover:text-violet-600 dark:hover:text-violet-300 transition-colors"
                >
                  {inspectedEdge.srcIp}
                </button>
                <ArrowRight className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                <button
                  type="button"
                  onClick={() => {
                    setSelectedEdgeId(null);
                    setSelectedNodeIp(inspectedEdge.dstIp);
                  }}
                  className="hover:text-violet-600 dark:hover:text-violet-300 transition-colors"
                >
                  {inspectedEdge.dstIp}
                </button>
              </div>
              {onInspectRawFlows && (
                <div className="pt-0.5">
                  <AegisButton
                    size="table"
                    variant="default"
                    leftIcon={<ExternalLink className="w-3 h-3" />}
                    onClick={() => onInspectRawFlows(inspectedEdge.srcIp)}
                  >
                    定位原始五元组
                  </AegisButton>
                </div>
              )}
            </div>

            <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll p-4 space-y-2.5">
              {inspectedEdge.flows.map((f) => {
                const tokens = verdictStyleTokens(f.verdict, isDark);
                return (
                  <div
                    key={f.id}
                    className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/55 dark:bg-white/[0.02] p-3 space-y-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-semibold text-slate-900 dark:text-white tabular-nums">
                        :{f.srcPort} → :{f.dstPort}
                      </span>
                      <span className={`text-[11px] font-semibold ${tokens.textClass}`}>
                        {f.verdict}
                      </span>
                    </div>
                    <div className="grid grid-cols-2 gap-y-1 text-[11.5px] text-slate-500 dark:text-slate-400">
                      <span>协议：{f.protocol} / {f.appProtocol ?? '-'}</span>
                      <span className="text-right font-mono tabular-nums">{f.bytes}</span>
                      <span>方向：{f.direction}</span>
                      <span className="text-right font-mono tabular-nums text-[11px]">
                        {f.timestamp.slice(5)}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </>
        ) : (
          <>
            <div className="shrink-0 px-4 py-3.5 border-b border-slate-200/80 dark:border-white/[0.08] space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-[13.5px] font-semibold text-slate-900 dark:text-white font-display">
                  拓扑概览与重点流向
                </h3>
                <span className="text-[11px] font-mono tabular-nums text-slate-400 dark:text-slate-500">
                  {overviewStats.nodeCount} 节点 · {overviewStats.edgeCount} 边
                </span>
              </div>

              <div className="grid grid-cols-3 gap-2 text-left">
                <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/70 dark:bg-white/[0.025] px-2.5 py-2">
                  <p className="text-[10.5px] text-slate-400 dark:text-slate-500">异常外连</p>
                  <p className="font-mono text-base font-semibold tabular-nums text-rose-600 dark:text-rose-400 mt-0.5">
                    {overviewStats.anomalous}
                  </p>
                </div>
                <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/70 dark:bg-white/[0.025] px-2.5 py-2">
                  <p className="text-[10.5px] text-slate-400 dark:text-slate-500">扫描探测</p>
                  <p className="font-mono text-base font-semibold tabular-nums text-amber-600 dark:text-amber-400 mt-0.5">
                    {overviewStats.scanning}
                  </p>
                </div>
                <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/70 dark:bg-white/[0.025] px-2.5 py-2">
                  <p className="text-[10.5px] text-slate-400 dark:text-slate-500">正常访问</p>
                  <p className="font-mono text-base font-semibold tabular-nums text-emerald-600 dark:text-emerald-400 mt-0.5">
                    {visibleFlows.length - overviewStats.anomalous - overviewStats.scanning}
                  </p>
                </div>
              </div>
            </div>

            <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll divide-y divide-slate-200/70 dark:divide-white/[0.06]">
              {overviewStats.sortedBundles.map((bundle) => {
                const tokens = verdictStyleTokens(bundle.verdict, isDark);
                const isHovered = hoveredEdgeId === bundle.id;
                return (
                  <button
                    key={bundle.id}
                    type="button"
                    onMouseEnter={() => setHoveredEdgeId(bundle.id)}
                    onMouseLeave={() =>
                      setHoveredEdgeId((cur) => (cur === bundle.id ? null : cur))
                    }
                    onClick={() => {
                      setSelectedNodeIp(null);
                      setSelectedEdgeId(bundle.id);
                    }}
                    className={`w-full text-left px-4 py-2.5 transition-colors flex items-start justify-between gap-2.5 ${
                      isHovered
                        ? 'bg-violet-500/[0.06] dark:bg-violet-500/[0.1]'
                        : 'hover:bg-slate-50/80 dark:hover:bg-white/[0.03]'
                    }`}
                  >
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex items-center gap-1.5 font-mono text-xs font-medium text-slate-900 dark:text-white tabular-nums truncate">
                        <span className="truncate">{bundle.srcIp}</span>
                        <ArrowRight className="w-3 h-3 text-slate-400 shrink-0" />
                        <span className="truncate">{bundle.dstIp}</span>
                      </div>
                      <p className="text-[11px] font-mono text-slate-400 dark:text-slate-500 truncate">
                        {bundle.label}
                      </p>
                    </div>
                    <span
                      className={`inline-flex items-center gap-1 text-[11px] font-medium shrink-0 whitespace-nowrap mt-0.5 ${tokens.textClass}`}
                    >
                      {bundle.verdict === '异常外连' ? (
                        <ShieldAlert className="w-3 h-3" />
                      ) : bundle.verdict === '扫描探测' ? (
                        <AlertTriangle className="w-3 h-3" />
                      ) : (
                        <ShieldCheck className="w-3 h-3" />
                      )}
                      <span>{bundle.verdict}</span>
                    </span>
                  </button>
                );
              })}
            </div>

            <div className="shrink-0 px-4 py-2.5 border-t border-slate-200/80 dark:border-white/[0.08] bg-slate-50/60 dark:bg-white/[0.02] flex items-center gap-1.5 text-[11px] text-slate-400 dark:text-slate-500">
              <Crosshair className="w-3.5 h-3.5 shrink-0" />
              <span>双击任意节点可切换单点聚焦视图</span>
            </div>
          </>
        )}
      </aside>
    </div>
  );
}
