import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BellRing,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Clock,
  Cpu,
  Database,
  FileWarning,
  Fingerprint,
  FlaskConical,
  Globe,
  KeyRound,
  Layers,
  Link2,
  Monitor,
  Play,
  Radar,
  ScanSearch,
  Search,
  Server,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  Square,
  UserCheck,
} from 'lucide-react';
import type { BaselineAccessRelation } from '../../data/baselineLearning';
import {
  getAccessGraph,
  getPortConvergeTarget,
  resolvePortConvergeId,
  type AccessAnalyzeGraph,
} from '../../data/assetAccessGraph';
import {
  ATTACK_SURFACE_ROWS,
  AttackSurfaceRow,
  getVulnLinkedRule,
  HIGH_RISK_PORTS,
  HIGH_RISK_VULNS,
  HighRiskPortRow,
  HighRiskVulnRow,
  INITIAL_LIVE_BLOCKS,
  LIVE_BLOCK_POOL,
  LiveBlockRecord,
  NEW_ASSETS,
  NEW_SERVICES,
  NewAssetItem,
  NewServiceItem,
  OVERVIEW_STATS,
  PENDING_VERIFY_VULNS,
  PendingVerifyVuln,
  POLICY_BLOCK_LOGS,
  PolicyBlockLog,
  WEAK_PASSWORDS,
  WeakPasswordRow,
  WORKBENCH_TAB_SERIES,
  type WorkbenchTrafficRange,
} from '../../data/workbenchData';
import type { VulnIntelRecord } from '../../data/vulnIntel';
import { useRiskDiscovery } from '../../context/RiskDiscoveryContext';
import { ScanScheduleMode, ScanTabType, ScanTaskRecord } from '../../types/aegis';
import { VulnLevelText } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisDrawer,
  AegisPagination,
  AegisSelect,
  AegisSplitButton,
  AegisSwitch,
  AegisTable,
  AegisToastItem,
  AegisToastTone,
  AegisToastViewport,
  type AegisTableColumn,
  type AegisTableRowAction,
} from '../ui';
import type { IngestTarget } from '../../data/assetIngestData';
import { AccessAnalyzeModal } from './workbench/AccessAnalyzeModal';
import { AssetIngestModal } from './workbench/AssetIngestModal';
import { LearningScopeModal } from './workbench/LearningScopeModal';
import { PortConvergeModal } from './workbench/PortConvergeModal';
import { SourceEgressAnalyzeModal } from './workbench/SourceEgressAnalyzeModal';
import { VulnRuleDeployModal } from './workbench/VulnRuleDeployModal';
import {
  WorkbenchAnalyticsRail,
  type RailBottomSpec,
  type RailBreakdownItem,
  type RailChartSpec,
  type RailDistributionSegment,
  type WorkbenchAnalyticsRailProps,
} from './workbench/WorkbenchAnalyticsRail';
import {
  computeVisualBarWidths,
  KpiProgressBar,
  type KpiProgressSegment,
} from './workbench/KpiProgressBar';
import {
  AgentStatusCell,
  AssetEndpointCell,
  CveCodeCell,
  DiscoveryKindCell,
  ExposureBoundaryCell,
  IntelSeverityTag,
  NotifyStatusCell,
  PasswordStrengthMeter,
  PocCapabilityCell,
  PolicyActionSensorCell,
  RuleActionCell,
  VerifyStatusCell,
  VulnLevelTag,
} from './workbench/WorkbenchTableCells';
import { useThreatEngine } from '../../context/ThreatEngineContext';
import { ScanTaskModals } from './scan-task/ScanTaskModals';
import { DEFAULT_PORT_LIST, formatDateTime, SCAN_CATEGORIES } from './scan-task/scanTaskMeta';

type QueueId =
  | 'pending-verify'
  | 'vuln-intel'
  | 'policy-blocks'
  | 'new-discovery'
  | 'high-risk-vulns'
  | 'high-risk-ports'
  | 'weak-passwords'
  | 'attack-surface';

type DiscoveryEntry =
  | { kind: 'asset'; id: string; raw: NewAssetItem; searchText: string }
  | { kind: 'service'; id: string; raw: NewServiceItem; searchText: string }
  | { kind: 'relation'; id: string; raw: BaselineAccessRelation; searchText: string };

type RiskTierFilter = 'all' | 'high-tier' | 'mid-tier' | 'low-tier';

interface SpotlightSpecRow {
  label: string;
  value: string;
  subValue?: string;
  mono?: boolean;
  toneClass?: string;
  icon?: React.ReactNode;
}

interface SpotlightModel {
  id: string;
  kicker: string;
  title: string;
  titleMuted?: boolean;
  summary: string;
  severityNode: React.ReactNode;
  specs: SpotlightSpecRow[];
  adviceSteps: [string, string, string];
  primaryAction?: {
    label: string;
    icon?: React.ReactNode;
    disabled?: boolean;
    onClick: () => void;
  };
  secondaryAction?: {
    label: string;
    icon?: React.ReactNode;
    disabled?: boolean;
    onClick: () => void;
  };
}

function getInitialTablePageSize(): number {
  if (typeof window === 'undefined') return 6;
  const h = window.innerHeight;
  if (h >= 980) return 6;
  if (h >= 840) return 5;
  if (h >= 730) return 4;
  return 3;
}

function parseDateTimeSafe(dateStr: string): number {
  const normalized = dateStr.replace(' ', 'T');
  const ts = Date.parse(normalized);
  return Number.isNaN(ts) ? Date.now() : ts;
}

function calcDaysSince(dateStr: string): number {
  const diffMs = Math.max(0, Date.now() - parseDateTimeSafe(dateStr));
  return Math.floor(diffMs / 86_400_000);
}

const HERO_GLASS_SHELL =
  'relative overflow-hidden rounded-[22px] bg-white/66 dark:bg-slate-900/70 backdrop-blur-2xl backdrop-saturate-150 border border-white/95 dark:border-white/[0.12] ring-1 ring-slate-900/[0.04] dark:ring-white/[0.06] shadow-[inset_0_1.5px_1px_rgba(255,255,255,0.95),inset_0_-1px_1px_rgba(148,163,184,0.14),0_18px_38px_-16px_rgba(15,23,42,0.13),0_6px_14px_-6px_rgba(124,58,237,0.08)] dark:shadow-[inset_0_1px_1px_rgba(255,255,255,0.12),inset_0_-1px_1px_rgba(0,0,0,0.45),0_20px_42px_-16px_rgba(0,0,0,0.72),0_6px_18px_-6px_rgba(124,58,237,0.18)]';

const PANEL_GLASS_SHELL =
  'relative overflow-hidden rounded-[22px] bg-white/75 dark:bg-[#172136]/80 backdrop-blur-2xl backdrop-saturate-150 border border-white/95 dark:border-white/[0.10] ring-1 ring-slate-900/[0.04] dark:ring-white/[0.05] shadow-[inset_0_1.5px_1px_rgba(255,255,255,0.95),inset_0_-1px_1px_rgba(148,163,184,0.12),0_14px_30px_-16px_rgba(15,23,42,0.12),0_4px_12px_-4px_rgba(124,58,237,0.06)] dark:shadow-[inset_0_1px_1px_rgba(255,255,255,0.10),inset_0_-1px_1px_rgba(0,0,0,0.45),0_16px_34px_-14px_rgba(0,0,0,0.68)]';

const KPI_GLASS_TILE =
  'min-w-0 overflow-hidden rounded-2xl bg-white/82 hover:bg-white/95 dark:bg-slate-950/50 dark:hover:bg-slate-900/78 backdrop-blur-xl border border-white/95 dark:border-white/[0.09] dark:hover:border-white/[0.16] ring-1 ring-slate-900/[0.04] dark:ring-white/[0.04] shadow-[inset_0_1.5px_0_rgba(255,255,255,0.98),inset_0_-1px_0_rgba(148,163,184,0.10),0_8px_20px_-8px_rgba(15,23,42,0.09),0_2px_6px_-2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.09),inset_0_-1px_0_rgba(0,0,0,0.40),0_8px_20px_-8px_rgba(0,0,0,0.55)] hover:-translate-y-[1px] transition-all px-3 xl:px-3.5 py-2 xl:py-2.5';

const RISK_FILTER_OPTIONS = [
  { value: 'all', label: '全部优先级' },
  { value: 'high-tier', label: '关键 / 极高' },
  { value: 'mid-tier', label: '高危 / 重要' },
  { value: 'low-tier', label: '常规 / 其他' },
];

export function WorkbenchView() {
  const {
    pendingVerifyVulns,
    setPendingVerifyVulns,
    intelList,
    setScanTasks,
    learningPhase,
    assetSubnets,
    publicAccessSources,
    maxPublicAccessSources,
    baselineRelations,
    startLearning,
    confirmBaselineRelation,
  } = useRiskDiscovery();
  const { addWhitelistIp, whitelist } = useThreatEngine();
  const whitelistSet = useMemo(() => new Set(whitelist.map((w) => w.ip)), [whitelist]);

  const [activeQueue, setActiveQueue] = useState<QueueId>('pending-verify');
  const [queueSearch, setQueueSearch] = useState('');
  const [riskFilter, setRiskFilter] = useState<RiskTierFilter>('all');
  const [quickFilterOnly, setQuickFilterOnly] = useState(false);
  const [currentPage, setCurrentPage] = useState(1);
  const [tablePageSize, setTablePageSize] = useState<number>(getInitialTablePageSize);
  const tableSlotRef = useRef<HTMLDivElement>(null);
  const [focusId, setFocusId] = useState<string | null>(null);
  const [selectedRowKeys, setSelectedRowKeys] = useState<string[]>([]);
  const [analyticsRange, setAnalyticsRange] = useState<WorkbenchTrafficRange>('7d');

  useEffect(() => {
    const el = tableSlotRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;

    const updateFitRows = (availableHeight: number) => {
      if (window.innerWidth < 1024) {
        setTablePageSize((prev) => (prev === 5 ? prev : 5));
        return;
      }
      // 表头 36px + 外框上下边框 2px，单行行高 39px
      const fit = Math.max(2, Math.min(8, Math.floor((availableHeight - 38) / 39)));
      setTablePageSize((prev) => (prev === fit ? prev : fit));
    };

    updateFitRows(el.clientHeight);
    const observer = new ResizeObserver((entries) => {
      for (const entry of entries) {
        updateFitRows(entry.contentRect.height);
      }
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const [handledWeak, setHandledWeak] = useState<string[]>([]);
  const [deployedVulnRules, setDeployedVulnRules] = useState<Record<string, 'alert' | 'reject'>>({});
  const [toasts, setToasts] = useState<AegisToastItem[]>([]);

  // 实时阻断状态 & 详情抽屉
  const [blockEnabled, setBlockEnabled] = useState(true);
  const [liveBlocks, setLiveBlocks] = useState<LiveBlockRecord[]>(INITIAL_LIVE_BLOCKS);
  const [liveBlockDrawerOpen, setLiveBlockDrawerOpen] = useState(false);
  const [liveBlockSearch, setLiveBlockSearch] = useState('');

  // 最近扫描时间
  const [lastScanAt, setLastScanAt] = useState<string>(() =>
    formatDateTime(new Date(Date.now() - 12 * 86_400_000)).slice(0, 16),
  );
  const daysSinceLastScan = useMemo(() => calcDaysSince(lastScanAt), [lastScanAt]);
  const isScanOverdue = daysSinceLastScan > 10;

  // 业务弹窗状态
  const [analyzeGraph, setAnalyzeGraph] = useState<AccessAnalyzeGraph | null>(null);
  const [analyzeOpen, setAnalyzeOpen] = useState(false);
  const [convergeTargetId, setConvergeTargetId] = useState<string | null>(null);
  const [convergeOpen, setConvergeOpen] = useState(false);
  const [sourceEgressRow, setSourceEgressRow] = useState<PolicyBlockLog | null>(null);
  const [ingestTarget, setIngestTarget] = useState<IngestTarget | null>(null);
  const [ingestOpen, setIngestOpen] = useState(false);
  const [ruleDeployVuln, setRuleDeployVuln] = useState<HighRiskVulnRow | null>(null);
  const [ruleDeployOpen, setRuleDeployOpen] = useState(false);
  const [learningModalOpen, setLearningModalOpen] = useState(false);
  const [learningConfirmEnd, setLearningConfirmEnd] = useState(false);

  const openLearningModal = (confirmEnd = false) => {
    setLearningConfirmEnd(confirmEnd);
    setLearningModalOpen(true);
  };

  useEffect(() => {
    if (learningPhase !== 'ended' && activeQueue === 'new-discovery') {
      setActiveQueue('pending-verify');
      setFocusId(null);
      setCurrentPage(1);
    }
  }, [learningPhase, activeQueue]);

  const [scanCreateOpen, setScanCreateOpen] = useState(false);
  const [createTaskType, setCreateTaskType] = useState<ScanTabType>('vuln');
  const [newTaskName, setNewTaskName] = useState('');
  const [newTaskTarget, setNewTaskTarget] = useState('10.60.66.0/24');
  const [newTaskPorts, setNewTaskPorts] = useState('1002');
  const [newTaskMode, setNewTaskMode] = useState<ScanScheduleMode>('manual');

  const createCategory = useMemo(
    () => SCAN_CATEGORIES.find((c) => c.id === createTaskType) ?? SCAN_CATEGORIES[1],
    [createTaskType],
  );

  const applyCreateTypeDefaults = (tab: ScanTabType) => {
    const cat = SCAN_CATEGORIES.find((c) => c.id === tab) ?? SCAN_CATEGORIES[0];
    const nowStr = formatDateTime();
    setNewTaskName(
      tab === 'asset'
        ? `资产扫描 - ${nowStr}`
        : tab === 'vuln'
          ? `漏洞扫描-${nowStr.replace(' ', '-')}`
          : `${cat.label}-${nowStr.replace(' ', '-')}`,
    );
    setNewTaskPorts(tab === 'vuln' ? '1002' : '1010');
  };

  const pushToast = (tone: AegisToastTone, title: string, description?: string) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [
      ...prev.slice(-3),
      { id, variant: description ? 'aurora-pill-detail' : 'aurora-pill', tone, title, description },
    ]);
    window.setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), 3200);
  };

  const openAnalyze = (kind: 'asset' | 'service', id: string, fallbackName: string) => {
    const graph = getAccessGraph(kind, id);
    if (!graph) {
      pushToast('warning', '暂无分析数据', fallbackName);
      return;
    }
    setAnalyzeGraph(graph);
    setAnalyzeOpen(true);
  };

  const openConverge = (
    input: string | { id: string; ip: string; port: number },
    fallbackName: string,
  ) => {
    const convergeId = typeof input === 'string' ? input : resolvePortConvergeId(input);
    const target = getPortConvergeTarget(convergeId);
    if (!target) {
      pushToast('warning', '暂无收敛分析数据', fallbackName);
      return;
    }
    setConvergeTargetId(convergeId);
    setConvergeOpen(true);
  };

  const openIngestAsset = (row: NewAssetItem) => {
    setIngestTarget({
      kind: 'asset',
      id: row.id,
      title: row.name,
      ip: row.ip,
      hostname: row.name,
      os: row.os,
      source: row.source,
    });
    setIngestOpen(true);
  };

  const openIngestService = (row: NewServiceItem) => {
    setIngestTarget({
      kind: 'service',
      id: row.id,
      title: `${row.service} :${row.port}`,
      ip: row.ip,
      hostname: row.hostname,
      port: row.port,
      protocol: row.protocol,
      service: row.service,
    });
    setIngestOpen(true);
  };

  useEffect(() => {
    if (!blockEnabled) return;
    const timer = window.setInterval(() => {
      const sample = LIVE_BLOCK_POOL[Math.floor(Math.random() * LIVE_BLOCK_POOL.length)];
      const now = new Date();
      const blockedAt = [now.getHours(), now.getMinutes(), now.getSeconds()]
        .map((n) => String(n).padStart(2, '0'))
        .join(':');
      const next: LiveBlockRecord = {
        ...sample,
        id: `lb-${Date.now()}`,
        blockedAt,
      };
      setLiveBlocks((prev) => [next, ...prev].slice(0, 30));
    }, 3200);
    return () => window.clearInterval(timer);
  }, [blockEnabled]);

  const activePendingPool = pendingVerifyVulns.length > 0 ? pendingVerifyVulns : PENDING_VERIFY_VULNS;

  const pendingActive = useMemo(() => {
    const levelRank: Record<string, number> = { 'key-vuln': 0, urgent: 1, high: 2, medium: 3, low: 4 };
    return activePendingPool
      .filter((v) => v.status === '待验证' || v.status === '验证中')
      .sort((a, b) => {
        const aMissing = !a.title?.trim() || !a.cve?.trim() ? 1 : 0;
        const bMissing = !b.title?.trim() || !b.cve?.trim() ? 1 : 0;
        if (aMissing !== bMissing) return aMissing - bMissing;
        return (levelRank[a.level] ?? 9) - (levelRank[b.level] ?? 9);
      });
  }, [activePendingPool]);

  const weakAll = useMemo(
    () => WEAK_PASSWORDS.filter((w) => w.status !== '已整改' && !handledWeak.includes(w.id)),
    [handledWeak],
  );
  const openVulnAll = useMemo(
    () =>
      HIGH_RISK_VULNS.filter((v) => v.status === '未处置' || v.status === '修复中')
        .map((v) => {
          const deployed = deployedVulnRules[v.id];
          if (!deployed) return v;
          return {
            ...v,
            ruleAction: (deployed === 'reject' ? '阻断' : '告警') as HighRiskVulnRow['ruleAction'],
            lifecycleState: '已下发规则' as const,
          };
        })
        .sort((a, b) => {
          const rank = (v: HighRiskVulnRow) => (!v.cve?.trim() || !v.title?.trim() ? 1 : 0);
          return rank(a) - rank(b);
        }),
    [deployedVulnRules],
  );
  const openPortAll = useMemo(() => HIGH_RISK_PORTS.filter((p) => p.status === '暴露中'), []);
  const surfaceAll = useMemo(
    () => ATTACK_SURFACE_ROWS.filter((r) => r.exposed || r.highRiskPort || r.keyVulnCount > 0),
    [],
  );

  const confirmedBaselineCount = useMemo(
    () => baselineRelations.filter((r) => r.confirmStatus === 'confirmed').length,
    [baselineRelations],
  );
  const unconfirmedRelations = useMemo(
    () => baselineRelations.filter((r) => r.confirmStatus === 'unconfirmed'),
    [baselineRelations],
  );

  const discoveryItems: DiscoveryEntry[] = useMemo(() => {
    if (learningPhase !== 'ended') return [];
    const relations: DiscoveryEntry[] = unconfirmedRelations.map((r) => ({
      kind: 'relation',
      id: r.id,
      raw: r,
      searchText: `${r.srcIp} ${r.dstIp} ${r.dstPort} ${r.protocol} ${r.scopeHint} 基线异常 未确认`.toLowerCase(),
    }));
    const assets: DiscoveryEntry[] = NEW_ASSETS.map((a) => ({
      kind: 'asset',
      id: a.id,
      raw: a,
      searchText: `${a.name} ${a.ip} ${a.source} ${a.os} ${a.osHost} ${a.subnet} ${a.owner} ${a.agentStatus}`.toLowerCase(),
    }));
    const services: DiscoveryEntry[] = NEW_SERVICES.filter(
      (s) => s.highRiskPort || s.exposure === '公网暴露',
    ).map((s) => ({
      kind: 'service',
      id: s.id,
      raw: s,
      searchText: `${s.ip} ${s.port} ${s.service} ${s.hostname} ${s.exposure} ${s.subnet} ${s.agentStatus}`.toLowerCase(),
    }));
    return [...relations, ...assets, ...services];
  }, [learningPhase, unconfirmedRelations]);

  const verifyPending = (id: string) => {
    const row = activePendingPool.find((item) => item.id === id);
    if (!row) return;
    if (!row.hasPoc) {
      pushToast('warning', '暂不支持验证', '当前条目无可用 POC，请直接入库或人工核实');
      return;
    }
    setPendingVerifyVulns((prev) =>
      prev.map((item) => (item.id === id ? { ...item, status: '验证中' } : item)),
    );
    pushToast('info', '已启动 POC 验证', `${row.assetIp}:${row.assetPort}`);
    window.setTimeout(() => {
      setPendingVerifyVulns((prev) =>
        prev.map((item) => (item.id === id ? { ...item, status: '已确认' } : item)),
      );
      pushToast('success', 'POC 验证完成', '已确认存在漏洞，可继续入库');
    }, 1600);
  };

  const ingestPending = (id: string) => {
    const row = activePendingPool.find((item) => item.id === id);
    setPendingVerifyVulns((prev) =>
      prev.map((item) => (item.id === id ? { ...item, status: '已入库' } : item)),
    );
    pushToast('success', '已入库', row ? `${row.assetIp}:${row.assetPort}` : undefined);
  };

  const startScan = (tab: ScanTabType = 'vuln') => {
    setCreateTaskType(tab);
    applyCreateTypeDefaults(tab);
    setNewTaskTarget('10.60.66.0/24');
    setNewTaskMode('manual');
    setScanCreateOpen(true);
  };

  const handleCreateScanTask = () => {
    const parsedPorts = Math.max(1, Number(newTaskPorts) || 1010);
    const parsedAssets = newTaskTarget
      .split(/[,，\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const targetAssets = parsedAssets.length > 0 ? parsedAssets : ['10.60.66.0/24'];
    const nowText = formatDateTime();
    const created: ScanTaskRecord = {
      id: `scan-${Date.now()}`,
      tab: createTaskType,
      name: newTaskName.trim(),
      target: targetAssets.join(', '),
      targetAssets,
      portCount: parsedPorts,
      targetPorts: DEFAULT_PORT_LIST.slice(0, Math.min(parsedPorts, DEFAULT_PORT_LIST.length)),
      scheduleMode: newTaskMode,
      status: 'idle',
      createdAt: nowText,
      subTasks: [],
    };
    setScanTasks((prev) => [created, ...prev]);
    setLastScanAt(nowText.slice(0, 16));
    setScanCreateOpen(false);
    pushToast('success', `已创建${createCategory.label}`, `${created.name} · 最近扫描时间已更新`);
  };

  const moduleTiles: {
    id: QueueId;
    label: string;
    hint: string;
    searchPlaceholder: string;
    count: number;
    icon: React.ComponentType<{ className?: string }>;
    quickFilterLabel: string;
  }[] = useMemo(() => {
    const tiles: {
      id: QueueId;
      label: string;
      hint: string;
      searchPlaceholder: string;
      count: number;
      icon: React.ComponentType<{ className?: string }>;
      quickFilterLabel: string;
    }[] = [
      {
        id: 'pending-verify',
        label: '待验证漏洞',
        hint: '核对指纹版本影响范围，有 POC 优先验证后入库进入修复闭环',
        searchPlaceholder: '搜索名称 / CVE / IP / 指纹...',
        count: pendingActive.length,
        icon: Radar,
        quickFilterLabel: '仅看有 POC',
      },
      {
        id: 'vuln-intel',
        label: '最新漏洞情报',
        hint: '同步自漏洞情报库，涵盖影响组件、影响范围、POC 能力与生命周期',
        searchPlaceholder: '搜索 CVE / 名称 / 组件 / 指纹...',
        count: intelList.filter((i) => i.lifecycleStatus === 'active').length,
        icon: FileWarning,
        quickFilterLabel: '仅看有 POC',
      },
      {
        id: 'policy-blocks',
        label: '策略阻断日志',
        hint: '同步策略阻断审计，展示动作、源目的五元组与命中原因',
        searchPlaceholder: '搜索策略 / IP / 原因 / 探针...',
        count: POLICY_BLOCK_LOGS.length,
        icon: BellRing,
        quickFilterLabel: '仅看未加白',
      },
      ...(learningPhase === 'ended'
        ? [
            {
              id: 'new-discovery' as const,
              label: '新资产 / 新服务',
              hint: '学习期已结束：核对新发现主机/服务与未确认基线访问关系并确认入库',
              searchPlaceholder: '搜索名称 / IP / 安全域 / 源目的...',
              count: discoveryItems.length,
              icon: Server,
              quickFilterLabel: '仅看公网/核心',
            },
          ]
        : []),
      {
        id: 'high-risk-vulns',
        label: '关键漏洞',
        hint: '对齐关键漏洞字段，展示规则状态与修复生命周期',
        searchPlaceholder: '搜索 CVE / 漏洞 / 组件 / IP...',
        count: openVulnAll.length,
        icon: ShieldAlert,
        quickFilterLabel: '仅看未处置',
      },
      {
        id: 'high-risk-ports',
        label: '高危端口',
        hint: '对齐高危端口台账，展示端口类型、Agent 状态与关联漏洞收敛',
        searchPlaceholder: '搜索 IP:端口 / 服务 / 负责人...',
        count: openPortAll.length,
        icon: ShieldBan,
        quickFilterLabel: '仅看公网暴露',
      },
      {
        id: 'weak-passwords',
        label: '弱口令',
        hint: '对齐弱口令台账，核对协议、账号口令摘要与改密通知状态',
        searchPlaceholder: '搜索主机 / IP / 账号 / 协议...',
        count: weakAll.length,
        icon: KeyRound,
        quickFilterLabel: '仅看未通知',
      },
      {
        id: 'attack-surface',
        label: '攻击面治理',
        hint: '按 IP:端口聚合暴露边界、Agent 状态、关联漏洞与弱口令数',
        searchPlaceholder: '搜索 IP:端口 / 服务 / 负责人...',
        count: surfaceAll.length,
        icon: Globe,
        quickFilterLabel: '仅看公网暴露',
      },
    ];
    return tiles;
  }, [
    learningPhase,
    pendingActive.length,
    intelList,
    discoveryItems.length,
    openVulnAll.length,
    openPortAll.length,
    weakAll.length,
    surfaceAll.length,
  ]);

  const activeMeta = useMemo(
    () => moduleTiles.find((m) => m.id === activeQueue) ?? moduleTiles[0],
    [moduleTiles, activeQueue],
  );

  const handleSelectTile = (id: QueueId) => {
    setActiveQueue(id);
    setQueueSearch('');
    setRiskFilter('all');
    setQuickFilterOnly(false);
    setCurrentPage(1);
    setFocusId(null);
    setSelectedRowKeys([]);
  };

  const searchLower = queueSearch.trim().toLowerCase();

  const matchesRiskTier = (tier: 'high-tier' | 'mid-tier' | 'low-tier') =>
    riskFilter === 'all' || riskFilter === tier;

  const filteredPending = useMemo(
    () =>
      pendingActive.filter((r) => {
        if (quickFilterOnly && !r.hasPoc) return false;
        const tier: 'high-tier' | 'mid-tier' | 'low-tier' =
          r.level === 'key-vuln' || r.level === 'urgent'
            ? 'high-tier'
            : r.level === 'high'
              ? 'mid-tier'
              : 'low-tier';
        if (!matchesRiskTier(tier)) return false;
        if (!searchLower) return true;
        return `${r.cve} ${r.title} ${r.assetIp} ${r.assetName} ${r.fingerprint} ${r.version}`
          .toLowerCase()
          .includes(searchLower);
      }),
    [pendingActive, quickFilterOnly, riskFilter, searchLower],
  );

  const filteredIntel = useMemo(() => {
    const rank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
    return [...intelList]
      .sort((a, b) => {
        if (a.lifecycleStatus !== b.lifecycleStatus) {
          return a.lifecycleStatus === 'active' ? -1 : 1;
        }
        return (rank[a.severity] ?? 9) - (rank[b.severity] ?? 9);
      })
      .filter((r) => {
        if (quickFilterOnly && (!r.hasPoc || r.lifecycleStatus === 'offline')) return false;
        const tier: 'high-tier' | 'mid-tier' | 'low-tier' =
          r.severity === 'critical'
            ? 'high-tier'
            : r.severity === 'high'
              ? 'mid-tier'
              : 'low-tier';
        if (!matchesRiskTier(tier)) return false;
        if (!searchLower) return true;
        return `${r.cveId} ${r.title} ${r.component} ${r.fingerprint} ${r.impact}`
          .toLowerCase()
          .includes(searchLower);
      });
  }, [intelList, quickFilterOnly, riskFilter, searchLower]);

  const filteredPolicyBlocks = useMemo(
    () =>
      POLICY_BLOCK_LOGS.filter((r) => {
        if (quickFilterOnly && whitelistSet.has(r.srcIp)) return false;
        const tier: 'high-tier' | 'mid-tier' | 'low-tier' =
          r.action === '隔离'
            ? 'high-tier'
            : r.action === '告警并阻断'
              ? 'mid-tier'
              : 'low-tier';
        if (!matchesRiskTier(tier)) return false;
        if (!searchLower) return true;
        return `${r.policyName} ${r.srcIp} ${r.dstIp} ${r.dstPort} ${r.reason} ${r.sensor}`
          .toLowerCase()
          .includes(searchLower);
      }),
    [quickFilterOnly, riskFilter, searchLower, whitelistSet],
  );

  const filteredDiscovery = useMemo(
    () =>
      discoveryItems.filter((item) => {
        if (quickFilterOnly) {
          if (item.kind === 'asset' && item.raw.criticality !== '核心') return false;
          if (item.kind === 'service' && !item.raw.highRiskPort && item.raw.exposure !== '公网暴露')
            return false;
        }
        const tier: 'high-tier' | 'mid-tier' | 'low-tier' =
          item.kind === 'relation'
            ? 'high-tier'
            : item.kind === 'service'
              ? item.raw.exposure === '公网暴露' || item.raw.highRiskPort
                ? 'high-tier'
                : 'mid-tier'
              : item.raw.criticality === '核心'
                ? 'high-tier'
                : item.raw.criticality === '重要'
                  ? 'mid-tier'
                  : 'low-tier';
        if (!matchesRiskTier(tier)) return false;
        if (!searchLower) return true;
        return item.searchText.includes(searchLower);
      }),
    [discoveryItems, quickFilterOnly, riskFilter, searchLower],
  );

  const filteredHighVulns = useMemo(
    () =>
      openVulnAll.filter((r) => {
        if (quickFilterOnly && r.status !== '未处置') return false;
        const tier: 'high-tier' | 'mid-tier' | 'low-tier' =
          r.level === 'key-vuln' || r.level === 'urgent'
            ? 'high-tier'
            : r.level === 'high'
              ? 'mid-tier'
              : 'low-tier';
        if (!matchesRiskTier(tier)) return false;
        if (!searchLower) return true;
        return `${r.cve} ${r.title} ${r.assetIp} ${r.component} ${r.owner} ${r.businessUnit}`
          .toLowerCase()
          .includes(searchLower);
      }),
    [openVulnAll, quickFilterOnly, riskFilter, searchLower],
  );

  const filteredHighPorts = useMemo(
    () =>
      openPortAll.filter((r) => {
        if (quickFilterOnly && r.exposure !== '公网暴露') return false;
        const tier: 'high-tier' | 'mid-tier' | 'low-tier' =
          r.exposure === '公网暴露'
            ? 'high-tier'
            : r.linkedVulns >= 2
              ? 'mid-tier'
              : 'low-tier';
        if (!matchesRiskTier(tier)) return false;
        if (!searchLower) return true;
        return `${r.ip} ${r.port} ${r.service} ${r.portType} ${r.hostname} ${r.owner}`
          .toLowerCase()
          .includes(searchLower);
      }),
    [openPortAll, quickFilterOnly, riskFilter, searchLower],
  );

  const filteredWeak = useMemo(
    () =>
      weakAll.filter((r) => {
        if (quickFilterOnly && r.notified) return false;
        const tier: 'high-tier' | 'mid-tier' | 'low-tier' =
          r.strength === '极弱' ? 'high-tier' : r.strength === '弱' ? 'mid-tier' : 'low-tier';
        if (!matchesRiskTier(tier)) return false;
        if (!searchLower) return true;
        return `${r.title} ${r.hostname} ${r.assetIp} ${r.protocol} ${r.service} ${r.account} ${r.owner}`
          .toLowerCase()
          .includes(searchLower);
      }),
    [weakAll, quickFilterOnly, riskFilter, searchLower],
  );

  const filteredSurface = useMemo(
    () =>
      surfaceAll.filter((r) => {
        if (quickFilterOnly && !r.exposed) return false;
        const tier: 'high-tier' | 'mid-tier' | 'low-tier' =
          r.exposed && r.keyVulnCount > 0
            ? 'high-tier'
            : r.exposed || r.highRiskPort
              ? 'mid-tier'
              : 'low-tier';
        if (!matchesRiskTier(tier)) return false;
        if (!searchLower) return true;
        return `${r.ip} ${r.port} ${r.hostname} ${r.service} ${r.owner} ${r.exposureLabel}`
          .toLowerCase()
          .includes(searchLower);
      }),
    [surfaceAll, quickFilterOnly, riskFilter, searchLower],
  );

  const activeItemsList = useMemo(() => {
    switch (activeQueue) {
      case 'pending-verify':
        return filteredPending;
      case 'vuln-intel':
        return filteredIntel;
      case 'policy-blocks':
        return filteredPolicyBlocks;
      case 'new-discovery':
        return filteredDiscovery;
      case 'high-risk-vulns':
        return filteredHighVulns;
      case 'high-risk-ports':
        return filteredHighPorts;
      case 'weak-passwords':
        return filteredWeak;
      case 'attack-surface':
        return filteredSurface;
    }
  }, [
    activeQueue,
    filteredPending,
    filteredIntel,
    filteredPolicyBlocks,
    filteredDiscovery,
    filteredHighVulns,
    filteredHighPorts,
    filteredWeak,
    filteredSurface,
  ]);

  const totalFilteredCount = activeItemsList.length;
  const totalPages = Math.max(1, Math.ceil(totalFilteredCount / tablePageSize));
  const safePage = Math.min(currentPage, totalPages);
  const pageStart = (safePage - 1) * tablePageSize;

  const focusedIndex = useMemo(() => {
    if (activeItemsList.length === 0) return -1;
    if (!focusId) return 0;
    const idx = activeItemsList.findIndex((item) => item.id === focusId);
    return idx >= 0 ? idx : 0;
  }, [activeItemsList, focusId]);

  const stepFocus = (delta: -1 | 1) => {
    if (activeItemsList.length <= 1) return;
    const nextIdx = (focusedIndex + delta + activeItemsList.length) % activeItemsList.length;
    setFocusId(activeItemsList[nextIdx].id);
  };

  // 构建当前焦点待办卡片的数据模型（字段严格对齐各所属页面）
  const spotlightModel: SpotlightModel | null = useMemo(() => {
    if (focusedIndex < 0 || !activeItemsList[focusedIndex]) return null;
    switch (activeQueue) {
      case 'pending-verify': {
        const row = filteredPending[focusedIndex];
        if (!row) return null;
        return {
          id: row.id,
          kicker: row.cve?.trim() ? row.cve : '编号缺失',
          title: row.title?.trim() || '未命名漏洞',
          titleMuted: !row.title?.trim(),
          summary: row.hasPoc
            ? '命中自动化 POC，建议先发起 POC 验证确认真实利用路径后再入库。'
            : '无可用 POC，请核对指纹与版本影响范围后直接入库人工核实。',
          severityNode: <VulnLevelText level={row.level} showIcon={false} />,
          specs: [
            {
              label: '目标资产',
              value: `${row.assetIp}:${row.assetPort}`,
              subValue: row.assetName,
              mono: true,
              icon: <Monitor className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '影响范围',
              value: row.fingerprint || '—',
              subValue: `版本 ${row.version || '未知'}`,
              icon: <Fingerprint className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: 'POC 状态',
              value: row.hasPoc ? '有 POC（可验证）' : '无 POC（仅入库）',
              subValue: `当前 ${row.status}`,
              toneClass: row.hasPoc
                ? 'text-emerald-600 dark:text-emerald-400'
                : 'text-slate-600 dark:text-slate-300',
              icon: <FlaskConical className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '发现来源',
              value: row.scanner,
              subValue: row.discoveredAt.slice(5),
              icon: <Link2 className="w-3.5 h-3.5 text-slate-400" />,
            },
          ],
          adviceSteps: [
            '核对目标指纹与版本影响范围',
            '有 POC 发起验证，无 POC 直接入库',
            '入库后指派责任人并跟踪复测',
          ],
          primaryAction: {
            label: row.status === '验证中' ? '验证中...' : '发起验证',
            icon: <FlaskConical className="w-3.5 h-3.5" />,
            disabled: !row.hasPoc || row.status === '验证中',
            onClick: () => verifyPending(row.id),
          },
          secondaryAction: {
            label: '入库处置',
            icon: <Database className="w-3.5 h-3.5" />,
            onClick: () => ingestPending(row.id),
          },
        };
      }
      case 'vuln-intel': {
        const row = filteredIntel[focusedIndex];
        if (!row) return null;
        const isOffline = row.lifecycleStatus === 'offline';
        const severityMeta =
          row.severity === 'critical'
            ? { label: '紧急', cls: 'text-rose-600 dark:text-rose-400' }
            : row.severity === 'high'
              ? { label: '高危', cls: 'text-amber-600 dark:text-amber-400' }
              : row.severity === 'medium'
                ? { label: '中危', cls: 'text-violet-600 dark:text-violet-300' }
                : { label: '低危', cls: 'text-slate-500 dark:text-slate-400' };
        return {
          id: row.id,
          kicker: row.cveId?.trim() || '编号待补',
          title: row.title,
          summary: row.description,
          severityNode: (
            <span className={`text-xs font-semibold ${severityMeta.cls}`}>
              {severityMeta.label}
            </span>
          ),
          specs: [
            {
              label: '影响组件',
              value: row.component,
              subValue: `指纹 ${row.fingerprint}`,
              icon: <Layers className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '影响范围',
              value: row.impact,
              icon: <ShieldAlert className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '情报与 POC',
              value: isOffline ? '云端已下线（历史保留）' : '有效情报 · 可排查',
              subValue: row.hasPoc ? '有 POC · 已匹配检测规则' : '暂无可用 POC',
              toneClass: isOffline
                ? 'text-slate-400'
                : row.hasPoc
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : undefined,
              icon: <FlaskConical className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '最后更新',
              value: row.updatedAt.slice(5),
              mono: true,
              icon: <Clock className="w-3.5 h-3.5 text-slate-400" />,
            },
          ],
          adviceSteps: [
            '按组件指纹检索现网存量资产',
            '发起一键排查识别受影响主机',
            '按修复建议升级或启用检测规则',
          ],
          primaryAction: {
            label: isOffline ? '情报已下线' : '一键排查',
            icon: <ScanSearch className="w-3.5 h-3.5" />,
            disabled: isOffline,
            onClick: () => startScan('vuln'),
          },
          secondaryAction: {
            label: '记录排查',
            icon: <CheckCircle2 className="w-3.5 h-3.5" />,
            onClick: () =>
              pushToast('success', '已加入情报排查队列', `${row.cveId} · ${row.component}`),
          },
        };
      }
      case 'policy-blocks': {
        const row = filteredPolicyBlocks[focusedIndex];
        if (!row) return null;
        const whitelisted = whitelistSet.has(row.srcIp);
        return {
          id: row.id,
          kicker: `探针 ${row.sensor}`,
          title: row.policyName,
          summary: '点击外联分析核查源主机进程与连接目的，确认正常业务误报可一键加白放行。',
          severityNode: (
            <span className="text-xs font-semibold text-rose-600 dark:text-rose-400">
              {row.action}
            </span>
          ),
          specs: [
            {
              label: '源 IP',
              value: row.srcIp,
              subValue: whitelisted ? '已加入可信白名单' : '待核查源地址',
              mono: true,
              icon: <Monitor className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '目的地址',
              value: `${row.dstIp}:${row.dstPort}`,
              mono: true,
              icon: <Globe className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '命中原因',
              value: row.reason,
              icon: <ShieldAlert className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '探针与时间',
              value: `${row.sensor} · ${row.time.slice(5)}`,
              mono: true,
              icon: <Radar className="w-3.5 h-3.5 text-slate-400" />,
            },
          ],
          adviceSteps: [
            '外联分析核查进程与命令行参数',
            '恶意回连保持阻断并排查失陷主机',
            '业务误报可将源 IP 加白放行',
          ],
          primaryAction: {
            label: '外联分析',
            icon: <Radar className="w-3.5 h-3.5" />,
            onClick: () => setSourceEgressRow(row),
          },
          secondaryAction: {
            label: whitelisted ? '已加白' : '加白放行',
            disabled: whitelisted,
            onClick: () =>
              addWhitelistIp(row.srcIp, `策略阻断加白 · ${row.policyName}`, '监控加白'),
          },
        };
      }
      case 'new-discovery': {
        const entry = filteredDiscovery[focusedIndex];
        if (!entry) return null;
        if (entry.kind === 'relation') {
          const rel = entry.raw;
          return {
            id: entry.id,
            kicker: `基线异常 · ${rel.scopeHint}`,
            title: `${rel.srcIp} → ${rel.dstIp}:${rel.dstPort}`,
            summary: '学习期结束后在学习范围内新出现的访问关系，当前标为未确认，需人工确认是否纳入正常基线。',
            severityNode: (
              <span className="text-xs font-semibold text-amber-700 dark:text-amber-300">
                未确认访问
              </span>
            ),
            specs: [
              {
                label: '源 IP',
                value: rel.srcIp,
                mono: true,
                icon: <Monitor className="w-3.5 h-3.5 text-slate-400" />,
              },
              {
                label: '目的地址',
                value: `${rel.dstIp}:${rel.dstPort}`,
                subValue: `${rel.protocol}${rel.appProtocol ? ` · ${rel.appProtocol}` : ''}`,
                mono: true,
                icon: <Globe className="w-3.5 h-3.5 text-slate-400" />,
              },
              {
                label: '范围命中',
                value: rel.scopeHint,
                icon: <Layers className="w-3.5 h-3.5 text-slate-400" />,
              },
              {
                label: '首次发现',
                value: rel.firstSeenAt.slice(5),
                subValue: `累计 ${rel.hitCount} 次`,
                mono: true,
                icon: <Clock className="w-3.5 h-3.5 text-slate-400" />,
              },
            ],
            adviceSteps: [
              '核对源 IP 与目的端口业务合理性',
              '确认正常则点「确认基线」不再告警',
              '若属异常外联请前往策略或流量页阻断',
            ],
            primaryAction: {
              label: '确认基线',
              icon: <CheckCircle2 className="w-3.5 h-3.5" />,
              onClick: () => {
                confirmBaselineRelation(rel.id);
                pushToast('success', '已确认为正常基线', `${rel.srcIp} → ${rel.dstIp}:${rel.dstPort}`);
              },
            },
            secondaryAction: {
              label: '管理学习范围',
              icon: <SlidersHorizontal className="w-3.5 h-3.5" />,
              onClick: () => openLearningModal(false),
            },
          };
        }
        if (entry.kind === 'asset') {
          const row = entry.raw;
          return {
            id: entry.id,
            kicker: `新主机 · ${row.source}`,
            title: row.name,
            summary: '自动测绘发现新主机，建议分析访问关系后确认入库纳管并补齐 Agent 覆盖。',
            severityNode: (
              <span className="text-xs font-semibold text-violet-700 dark:text-violet-300">
                {row.criticality}资产
              </span>
            ),
            specs: [
              {
                label: '资产 IP',
                value: row.ip,
                subValue: `开放 ${row.openPorts} 端口 · ${row.owner}`,
                mono: true,
                icon: <Monitor className="w-3.5 h-3.5 text-slate-400" />,
              },
              {
                label: '安全域（子网）',
                value: row.subnet,
                mono: true,
                icon: <Globe className="w-3.5 h-3.5 text-slate-400" />,
              },
              {
                label: '系统 / os_host',
                value: row.os,
                subValue: row.osHost,
                icon: <Layers className="w-3.5 h-3.5 text-slate-400" />,
              },
              {
                label: 'Agent 与时间',
                value: row.agentStatus === '在线' ? '已装 · 在线' : row.agentStatus === '离线' ? '已装 · 离线' : '未安装 Agent',
                subValue: row.discoveredAt.slice(5),
                toneClass:
                  row.agentStatus === '在线'
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : 'text-amber-600 dark:text-amber-400',
                icon: <Cpu className="w-3.5 h-3.5 text-slate-400" />,
              },
            ],
            adviceSteps: [
              '分析上下游访问关系与开放端口',
              '核对安全域归属与资产责任人',
              '入库纳管并部署 Agent 基线监控',
            ],
            primaryAction: {
              label: '访问关系分析',
              icon: <Globe className="w-3.5 h-3.5" />,
              onClick: () => openAnalyze('asset', row.id, row.name),
            },
            secondaryAction: {
              label: '确认入库',
              icon: <Database className="w-3.5 h-3.5" />,
              onClick: () => openIngestAsset(row),
            },
          };
        }
        const svc = entry.raw;
        return {
          id: entry.id,
          kicker: `新服务 · ${svc.ip}:${svc.port}`,
          title: `${svc.service} (${svc.protocol})`,
          summary:
            svc.exposure === '公网暴露'
              ? '新增公网暴露服务端口，请立即评估访问边界与组件版本风险并收敛。'
              : '新增内网高危端口服务，建议核查授权访问源并纳入资产服务台账。',
          severityNode: (
            <span
              className={`text-xs font-semibold ${
                svc.exposure === '公网暴露'
                  ? 'text-rose-600 dark:text-rose-400'
                  : 'text-amber-600 dark:text-amber-400'
              }`}
            >
              {svc.exposure}
            </span>
          ),
          specs: [
            {
              label: '主机与子网',
              value: svc.hostname,
              subValue: svc.subnet,
              icon: <Monitor className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '端口与协议',
              value: `${svc.port} / ${svc.protocol}`,
              mono: true,
              icon: <Globe className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '识别版本',
              value: svc.version,
              icon: <Layers className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: 'Agent 与时间',
              value: svc.agentStatus === '在线' ? '已装 · 在线' : svc.agentStatus === '离线' ? '已装 · 离线' : '未安装 Agent',
              subValue: svc.discoveredAt.slice(5),
              icon: <Cpu className="w-3.5 h-3.5 text-slate-400" />,
            },
          ],
          adviceSteps: [
            '分析服务入向来源与横向调用链',
            '非必需公网端口及时收紧安全组',
            '完成服务入库登记与指纹关联',
          ],
          primaryAction: {
            label: '访问关系分析',
            icon: <Globe className="w-3.5 h-3.5" />,
            onClick: () => openAnalyze('service', svc.id, `${svc.service} :${svc.port}`),
          },
          secondaryAction: {
            label: '服务入库',
            icon: <Database className="w-3.5 h-3.5" />,
            onClick: () => openIngestService(svc),
          },
        };
      }
      case 'high-risk-vulns': {
        const row = filteredHighVulns[focusedIndex];
        if (!row) return null;
        const linkedRule = getVulnLinkedRule(row.linkedRuleId);
        return {
          id: row.id,
          kicker: row.cve?.trim() ? row.cve : '编号缺失',
          title: row.title?.trim() || '未命名漏洞',
          titleMuted: !row.title?.trim(),
          summary: linkedRule
            ? `已关联防护规则（${linkedRule.id}），支持在版本补丁升级前先下发虚拟补丁拦截。`
            : '当前漏洞暂无自动拦截规则，请协同责任人安排版本升级或缓解配置。',
          severityNode: <VulnLevelText level={row.level} showIcon={false} />,
          specs: [
            {
              label: '所属资产',
              value: `${row.assetIp}:${row.assetPort}`,
              subValue: `${row.assetName} · ${row.businessUnit}`,
              mono: true,
              icon: <Monitor className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '修复状态',
              value: row.status,
              subValue: `生命周期：${row.lifecycleState}`,
              toneClass:
                row.status === '未处置'
                  ? 'text-rose-600 dark:text-rose-400'
                  : row.status === '修复中'
                    ? 'text-amber-600 dark:text-amber-400'
                    : row.status === '已修复'
                      ? 'text-emerald-600 dark:text-emerald-400'
                      : undefined,
              icon: <Activity className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '影响组件',
              value: row.component,
              subValue: `${row.exposure} · 责任人 ${row.owner}`,
              icon: <Layers className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '规则与周期',
              value: `规则：${row.ruleAction}`,
              subValue: `状态：${row.lifecycleState}`,
              toneClass:
                row.ruleAction === '阻断'
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : row.ruleAction === '告警'
                    ? 'text-amber-600 dark:text-amber-400'
                    : undefined,
              icon: <ShieldCheck className="w-3.5 h-3.5" />,
            },
          ],
          adviceSteps: [
            '评估漏洞关联公网或核心域影响',
            '支持规则条目优先下发告警/阻断',
            '推动版本升级并复测关闭生命周期',
          ],
          primaryAction: {
            label: linkedRule
              ? row.ruleAction === '暂无规则'
                ? '下发规则'
                : `更新规则（${row.ruleAction}）`
              : '暂无关联规则',
            icon: <ShieldCheck className="w-3.5 h-3.5" />,
            disabled: !linkedRule,
            onClick: () => {
              setRuleDeployVuln(row);
              setRuleDeployOpen(true);
            },
          },
        };
      }
      case 'high-risk-ports': {
        const row = filteredHighPorts[focusedIndex];
        if (!row) return null;
        return {
          id: row.id,
          kicker: `${row.ip}:${row.port} · ${row.protocol}`,
          title: `${row.service} (${row.portType})`,
          summary: row.reason,
          severityNode: (
            <span
              className={`text-xs font-semibold ${
                row.exposure === '公网暴露'
                  ? 'text-rose-600 dark:text-rose-400'
                  : 'text-amber-600 dark:text-amber-400'
              }`}
            >
              {row.exposure === '公网暴露' ? '互联网暴露' : '内网 · 横向风险'}
            </span>
          ),
          specs: [
            {
              label: '主机与业务域',
              value: row.hostname,
              subValue: `${row.businessUnit} · 责任人 ${row.owner}`,
              icon: <Monitor className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '服务与版本',
              value: `${row.service} · ${row.version}`,
              subValue: row.portType,
              icon: <Layers className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: 'Agent 状态',
              value: row.agentInstalled ? 'Agent 已在线' : '未安装 Agent',
              subValue: row.agentInstalled ? '支持主机微隔离' : '支持旁路策略收敛',
              toneClass: row.agentInstalled
                ? 'text-emerald-600 dark:text-emerald-400'
                : 'text-slate-500 dark:text-slate-400',
              icon: <Cpu className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '关联漏洞',
              value: `${row.linkedVulns} 个漏洞`,
              mono: true,
              toneClass: row.linkedVulns > 0 ? 'text-rose-600 dark:text-rose-400' : undefined,
              icon: <ShieldAlert className="w-3.5 h-3.5 text-slate-400" />,
            },
          ],
          adviceSteps: [
            '核查端口近期真实入向访问源',
            '下发微隔离最小权限白名单收敛',
            '同步修复端口关联高危组件漏洞',
          ],
          primaryAction: {
            label: '微隔离收敛',
            icon: <ShieldBan className="w-3.5 h-3.5" />,
            onClick: () => openConverge(row.id, `${row.ip}:${row.port}`),
          },
        };
      }
      case 'weak-passwords': {
        const row = filteredWeak[focusedIndex];
        if (!row) return null;
        return {
          id: row.id,
          kicker: `${row.protocol} · 账号 ${row.account}`,
          title: row.title,
          summary: '极弱及可猜测凭证极易触发自动化爆破，请立即通知责任人改密并核验闭环。',
          severityNode: (
            <span
              className={`text-xs font-semibold ${
                row.strength === '极弱'
                  ? 'text-rose-600 dark:text-rose-400'
                  : 'text-amber-600 dark:text-amber-400'
              }`}
            >
              {row.strength}口令
            </span>
          ),
          specs: [
            {
              label: '资产与主机',
              value: row.assetIp,
              subValue: `${row.hostname} · ${row.businessUnit}`,
              mono: true,
              icon: <Monitor className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '账号与凭证',
              value: `账号 ${row.account}`,
              subValue: `口令摘要 ${row.maskedSecret}`,
              mono: true,
              icon: <KeyRound className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '通知状态',
              value: row.notified ? '已通知改密' : '待通知改密',
              subValue: `当前 ${row.status}`,
              toneClass: row.notified
                ? 'text-amber-600 dark:text-amber-400'
                : 'text-rose-600 dark:text-rose-400',
              icon: <BellRing className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '责任与探测',
              value: row.owner,
              subValue: row.lastProbe.slice(5),
              icon: <UserCheck className="w-3.5 h-3.5 text-slate-400" />,
            },
          ],
          adviceSteps: [
            '核实账号必要性，僵尸账户立即禁用',
            '通知责任人更换 16 位高强度口令',
            '改密完成后复测验证并闭环关闭',
          ],
          primaryAction: {
            label: row.notified ? '再次提醒改密' : '通知改密',
            icon: <BellRing className="w-3.5 h-3.5" />,
            onClick: () => {
              setHandledWeak((prev) => [...prev, row.id]);
              pushToast('success', '已发送改密整改通知', `${row.hostname} (${row.account})`);
            },
          },
        };
      }
      case 'attack-surface': {
        const row = filteredSurface[focusedIndex];
        if (!row) return null;
        return {
          id: row.id,
          kicker: `${row.ip}:${row.port} · ${row.protocol}`,
          title: `${row.service} (${row.hostname})`,
          summary: '按 IP:端口聚合暴露边界、漏洞与弱口令风险，建议一键执行微隔离收敛。',
          severityNode: (
            <span
              className={`text-xs font-semibold ${
                row.exposed
                  ? 'text-rose-600 dark:text-rose-400'
                  : 'text-amber-600 dark:text-amber-400'
              }`}
            >
              {row.exposureLabel}
            </span>
          ),
          specs: [
            {
              label: '漏洞 / 关键',
              value: `漏洞 ${row.vulnCount} · 关键 ${row.keyVulnCount}`,
              mono: true,
              toneClass: row.keyVulnCount > 0 ? 'text-rose-600 dark:text-rose-400' : undefined,
              icon: <ShieldAlert className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '弱口令 / 高危口',
              value: `弱口令 ${row.weakPasswordCount} 项`,
              subValue: row.highRiskPort ? '命中高危端口' : '常规业务端口',
              mono: true,
              icon: <KeyRound className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: 'Agent 状态',
              value:
                row.agentStatus === '在线'
                  ? 'Agent 在线'
                  : row.agentStatus === '离线'
                    ? 'Agent 离线'
                    : '未装 Agent',
              toneClass:
                row.agentStatus === '在线'
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : undefined,
              icon: <Cpu className="w-3.5 h-3.5 text-slate-400" />,
            },
            {
              label: '责任与发现',
              value: row.owner,
              subValue: row.lastSeen.slice(5),
              icon: <UserCheck className="w-3.5 h-3.5 text-slate-400" />,
            },
          ],
          adviceSteps: [
            '核查公网暴露必要性，非必需即下线',
            '下发微隔离收敛规则收紧访问源',
            '协同清理同一端口上的漏洞与弱凭证',
          ],
          primaryAction: {
            label: '微隔离收敛',
            icon: <Globe className="w-3.5 h-3.5" />,
            onClick: () =>
              openConverge({ id: row.id, ip: row.ip, port: row.port }, `${row.ip}:${row.port}`),
          },
        };
      }
    }
  }, [
    focusedIndex,
    activeItemsList,
    activeQueue,
    filteredPending,
    filteredIntel,
    filteredPolicyBlocks,
    filteredDiscovery,
    filteredHighVulns,
    filteredHighPorts,
    filteredWeak,
    filteredSurface,
    whitelistSet,
  ]);

  // 动态计算右侧 3 张分析卡片的专属内容与可视化（随 Tab 语义全面重构）
  const analyticsRailProps: WorkbenchAnalyticsRailProps = useMemo(() => {
    const QueueIcon = activeMeta.icon;
    let overviewTitle = `${activeMeta.label}概览`;
    let donutPct = 0;
    let donutLabel = '处置占比';
    let gaugeTone: WorkbenchAnalyticsRailProps['gaugeTone'] = 'violet';
    let breakdown: RailBreakdownItem[] = [];
    let throughputLabel = '当前队列待办';
    let throughputValue = `${activeMeta.count} 项`;
    let throughputDelta = '+12%';
    let throughputPositive = true;

    const makeDist = (
      aLabel: string,
      aCount: number,
      bLabel: string,
      bCount: number,
      cLabel: string,
      cCount: number,
    ): RailDistributionSegment[] => {
      const total = Math.max(1, aCount + bCount + cCount);
      return [
        {
          label: aLabel,
          count: aCount,
          pct: Math.round((aCount / total) * 100),
          barClass: 'bg-rose-500 dark:bg-rose-400',
        },
        {
          label: bLabel,
          count: bCount,
          pct: Math.round((bCount / total) * 100),
          barClass: 'bg-amber-400 dark:bg-amber-300',
        },
        {
          label: cLabel,
          count: cCount,
          pct: Math.max(
            0,
            100 - Math.round((aCount / total) * 100) - Math.round((bCount / total) * 100),
          ),
          barClass: 'bg-violet-500 dark:bg-violet-400',
        },
      ];
    };

    const rangeSubtext =
      analyticsRange === '1d'
        ? '近 24 小时 · 小时级采样'
        : analyticsRange === '7d'
          ? '近 7 天 · 每日趋势聚合'
          : '近 30 天 · 按周滚动汇总';

    let chart: RailChartSpec = {
      mode: 'dual-trend',
      title: '处置闭环趋势',
      subtitle: rangeSubtext,
      badge: '7 日聚合',
      primaryName: '已完成',
      secondaryName: '新增',
      unit: '项',
      tone: 'violet',
      points: WORKBENCH_TAB_SERIES['pending-verify'][analyticsRange].points,
    };

    let bottom: RailBottomSpec = {
      title: '分布统计',
      total: 0,
      unit: '项',
      segments: [],
    };

    switch (activeQueue) {
      case 'pending-verify': {
        const verified = activePendingPool.filter(
          (r) => r.status === '已确认' || r.status === '已入库',
        ).length;
        const verifying = activePendingPool.filter((r) => r.status === '验证中').length;
        const pending = activePendingPool.filter((r) => r.status === '待验证').length;
        const falsePos = activePendingPool.filter((r) => r.status === '误报').length;
        const pocReady = pendingActive.filter((r) => r.hasPoc).length;

        donutPct = Math.round((pocReady / Math.max(1, pendingActive.length)) * 100);
        donutLabel = 'POC 可验';
        gaugeTone = 'violet';
        overviewTitle = '漏洞验证与处置概览';
        breakdown = [
          {
            label: '已验证入库',
            count: verified,
            barClass: 'bg-emerald-500 dark:bg-emerald-400',
            accentTextClass: 'text-emerald-600 dark:text-emerald-400',
          },
          {
            label: 'POC 验证中',
            count: verifying,
            barClass: 'bg-sky-500 dark:bg-sky-400',
            accentTextClass: 'text-sky-600 dark:text-sky-400',
          },
          {
            label: '待验证排队',
            count: pending,
            barClass: 'bg-amber-500 dark:bg-amber-400',
          },
          {
            label: '误报已过滤',
            count: falsePos,
            barClass: 'bg-slate-400 dark:bg-slate-500',
          },
        ];
        throughputLabel = '待验池总计';
        throughputValue = `${pendingActive.length} 项`;
        throughputDelta = `${pocReady} 有 POC`;

        const series = WORKBENCH_TAB_SERIES['pending-verify'][analyticsRange];
        chart = {
          mode: 'dual-trend',
          title: '验证输入与手动处置趋势',
          subtitle: `${rangeSubtext} · 对比新增待验与手动验证完成`,
          badge: series.badge,
          primaryName: series.primaryName,
          secondaryName: series.secondaryName,
          unit: series.unit,
          tone: 'violet',
          points: series.points,
        };

        const pocPendingCnt = pendingActive.filter(
          (r) => r.status === '待验证' && r.hasPoc,
        ).length;
        const verifyingCnt = pendingActive.filter((r) => r.status === '验证中').length;
        const noPocCnt = pendingActive.filter(
          (r) => !r.hasPoc && r.status === '待验证',
        ).length;
        bottom = {
          title: '待办分布（关键漏洞验证）',
          total: pendingActive.length,
          unit: '项',
          segments: makeDist(
            '有 POC 待验',
            pocPendingCnt,
            '验证中',
            verifyingCnt,
            '无 POC 待入库',
            noPocCnt,
          ),
        };
        break;
      }

      case 'vuln-intel': {
        const activeCnt = intelList.filter((r) => r.lifecycleStatus === 'active').length;
        const offlineCnt = intelList.length - activeCnt;
        const pocCnt = intelList.filter((r) => r.hasPoc && r.lifecycleStatus === 'active').length;
        const ruleCnt = intelList.filter(
          (r) => r.detectionRule && r.lifecycleStatus === 'active',
        ).length;

        donutPct = Math.round((pocCnt / Math.max(1, activeCnt)) * 100);
        donutLabel = 'POC 就绪';
        gaugeTone = 'violet';
        overviewTitle = '漏洞情报库同步概览';
        breakdown = [
          {
            label: '有效情报',
            count: activeCnt,
            barClass: 'bg-emerald-500 dark:bg-emerald-400',
            accentTextClass: 'text-emerald-600 dark:text-emerald-400',
          },
          {
            label: '支持 POC',
            count: pocCnt,
            barClass: 'bg-violet-500 dark:bg-violet-400',
          },
          {
            label: '检测规则',
            count: ruleCnt,
            barClass: 'bg-amber-500 dark:bg-amber-400',
          },
          {
            label: '云端下线',
            count: offlineCnt,
            barClass: 'bg-slate-400 dark:bg-slate-500',
          },
        ];
        throughputLabel = '情报库总数';
        throughputValue = `${intelList.length} 条`;
        throughputDelta = `${activeCnt} 有效`;

        const series = WORKBENCH_TAB_SERIES['vuln-intel'][analyticsRange];
        chart = {
          mode: 'stacked-columns',
          title: '情报增量与 POC 适配趋势',
          subtitle: `${rangeSubtext} · POC 与规则适配堆叠`,
          badge: series.badge,
          primaryName: series.primaryName,
          secondaryName: series.secondaryName,
          unit: series.unit,
          tone: 'violet',
          points: series.points,
        };

        const crit = intelList.filter((r) => r.severity === 'critical').length;
        const highCnt = intelList.filter((r) => r.severity === 'high').length;
        const lowCnt = Math.max(0, intelList.length - crit - highCnt);
        bottom = {
          title: '情报分布（按严重等级）',
          total: intelList.length,
          unit: '条',
          segments: makeDist('紧急', crit, '高危', highCnt, '中低危', lowCnt),
        };
        break;
      }

      case 'policy-blocks': {
        const ndr = POLICY_BLOCK_LOGS.filter((r) => r.sensor === 'NDR').length;
        const agent = POLICY_BLOCK_LOGS.length - ndr;
        const unwhitelisted = POLICY_BLOCK_LOGS.filter((r) => !whitelistSet.has(r.srcIp)).length;
        const whitelisted = POLICY_BLOCK_LOGS.length - unwhitelisted;

        donutPct = Math.round((unwhitelisted / Math.max(1, POLICY_BLOCK_LOGS.length)) * 100);
        donutLabel = '待核查率';
        gaugeTone = 'emerald';
        overviewTitle = '策略阻断与防线概览';
        breakdown = [
          {
            label: '待核查源 IP',
            count: unwhitelisted,
            barClass: 'bg-rose-500 dark:bg-rose-400',
            accentTextClass: 'text-rose-600 dark:text-rose-400',
          },
          {
            label: '已加白放行',
            count: whitelisted,
            barClass: 'bg-emerald-500 dark:bg-emerald-400',
          },
          {
            label: 'NDR 旁路',
            count: ndr,
            barClass: 'bg-violet-500 dark:bg-violet-400',
          },
          {
            label: 'Agent 主机',
            count: agent,
            barClass: 'bg-amber-500 dark:bg-amber-400',
          },
        ];
        throughputLabel = '实时阻断总计';
        throughputValue = `${liveBlocks.length} 条`;
        throughputDelta = blockEnabled ? '监听中' : '已暂停';
        throughputPositive = blockEnabled;

        const series = WORKBENCH_TAB_SERIES['policy-blocks'][analyticsRange];
        chart = {
          mode: 'dual-trend',
          title: '阻断拦截与旁路流量趋势',
          subtitle: `${rangeSubtext} · 实时策略拦截与 NDR 采样`,
          badge: series.badge,
          primaryName: series.primaryName,
          secondaryName: series.secondaryName,
          unit: series.unit,
          tone: 'emerald',
          points: series.points,
        };

        const isolateCnt = POLICY_BLOCK_LOGS.filter((r) => r.action === '隔离').length;
        const alertCnt = POLICY_BLOCK_LOGS.filter((r) => r.action === '告警并阻断').length;
        const blockCnt = POLICY_BLOCK_LOGS.length - isolateCnt - alertCnt;
        bottom = {
          title: '阻断动作分布（按处置策略）',
          total: POLICY_BLOCK_LOGS.length,
          unit: '条',
          segments: makeDist('隔离', isolateCnt, '告警阻断', alertCnt, '常规阻断', blockCnt),
        };
        break;
      }

      case 'new-discovery': {
        const assetCnt = discoveryItems.filter((d) => d.kind === 'asset').length;
        const svcCnt = discoveryItems.filter((d) => d.kind === 'service').length;
        const relCnt = discoveryItems.filter((d) => d.kind === 'relation').length;
        const pubSvc = discoveryItems.filter(
          (d) => d.kind === 'service' && d.raw.exposure === '公网暴露',
        ).length;
        const onlineAgent = discoveryItems.filter(
          (d) => d.kind !== 'relation' && d.raw.agentStatus === '在线',
        ).length;
        const hostSvcTotal = Math.max(1, assetCnt + svcCnt);

        donutPct = Math.round((onlineAgent / hostSvcTotal) * 100);
        donutLabel = 'Agent 在线';
        gaugeTone = 'emerald';
        overviewTitle = '新增资产与服务概览';
        breakdown = [
          {
            label: '新增主机',
            count: assetCnt,
            barClass: 'bg-violet-500 dark:bg-violet-400',
          },
          {
            label: '新增服务',
            count: svcCnt,
            barClass: 'bg-sky-500 dark:bg-sky-400',
          },
          {
            label: '未确认访问',
            count: relCnt,
            barClass: 'bg-amber-500 dark:bg-amber-400',
            accentTextClass: relCnt > 0 ? 'text-amber-600 dark:text-amber-400' : undefined,
          },
          {
            label: '公网暴露',
            count: pubSvc,
            barClass: 'bg-rose-500 dark:bg-rose-400',
            accentTextClass: 'text-rose-600 dark:text-rose-400',
          },
        ];
        throughputLabel = '待纳管条目';
        throughputValue = `${discoveryItems.length} 项`;
        throughputDelta = `${pubSvc} 公网`;

        const series = WORKBENCH_TAB_SERIES['new-discovery'][analyticsRange];
        chart = {
          mode: 'stacked-columns',
          title: '新增资产与服务发现趋势',
          subtitle: `${rangeSubtext} · 主机与端口服务增量`,
          badge: series.badge,
          primaryName: series.primaryName,
          secondaryName: series.secondaryName,
          unit: series.unit,
          tone: 'sky',
          points: series.points,
        };

        const coreAsset = discoveryItems.filter(
          (d) => d.kind === 'asset' && d.raw.criticality === '核心',
        ).length;
        const pubOrCore = pubSvc + coreAsset + relCnt;
        const internalHigh = discoveryItems.filter(
          (d) =>
            (d.kind === 'service' && d.raw.highRiskPort && d.raw.exposure !== '公网暴露') ||
            (d.kind === 'asset' && d.raw.criticality === '重要'),
        ).length;
        const rest = Math.max(0, discoveryItems.length - pubOrCore - internalHigh);
        bottom = {
          title: '新增发现分布（按安全边界）',
          total: discoveryItems.length,
          unit: '项',
          segments: makeDist('公网/异常', pubOrCore, '重要/高危口', internalHigh, '常规新增', rest),
        };
        break;
      }

      case 'high-risk-vulns': {
        const vulnUniverse = HIGH_RISK_VULNS.map((v) => {
          const deployed = deployedVulnRules[v.id];
          if (!deployed) return v;
          return {
            ...v,
            ruleAction: (deployed === 'reject' ? '阻断' : '告警') as HighRiskVulnRow['ruleAction'],
            lifecycleState: '已下发规则' as const,
          };
        });
        const fixedAll = vulnUniverse.filter((r) => r.status === '已修复');
        const unfixedAll = vulnUniverse.filter(
          (r) => r.status === '未处置' || r.status === '修复中',
        );
        const ruleApplied = openVulnAll.filter((r) => r.ruleAction !== '暂无规则').length;
        const unpatched = openVulnAll.filter((r) => r.status === '未处置').length;
        const fixing = openVulnAll.filter((r) => r.status === '修复中').length;
        const fixRate = Math.round(
          (fixedAll.length / Math.max(1, fixedAll.length + unfixedAll.length)) * 100,
        );

        donutPct = fixRate;
        donutLabel = '已修复率';
        gaugeTone = 'rose';
        overviewTitle = '关键漏洞防线与闭环概览';
        breakdown = [
          {
            label: '已修复',
            count: fixedAll.length,
            barClass: 'bg-emerald-500 dark:bg-emerald-400',
            accentTextClass: 'text-emerald-600 dark:text-emerald-400',
          },
          {
            label: '已下发规则',
            count: ruleApplied,
            barClass: 'bg-sky-500 dark:bg-sky-400',
            accentTextClass: 'text-sky-600 dark:text-sky-400',
          },
          {
            label: '未处置漏洞',
            count: unpatched,
            barClass: 'bg-amber-500 dark:bg-amber-400',
          },
          {
            label: '修复推进中',
            count: fixing,
            barClass: 'bg-violet-500 dark:bg-violet-400',
          },
        ];
        throughputLabel = '待闭环总数';
        throughputValue = `${openVulnAll.length} 项`;
        throughputDelta = `未修复 ${unfixedAll.length}`;
        throughputPositive = false;

        const fixTrendPoints =
          analyticsRange === '1d'
            ? [
                { label: '00:00', primary: 8, secondary: 1 },
                { label: '04:00', primary: 8, secondary: 1 },
                { label: '08:00', primary: 9, secondary: 1 },
                { label: '12:00', primary: 8, secondary: 2 },
                { label: '16:00', primary: 7, secondary: 2 },
                { label: '20:00', primary: unfixedAll.length, secondary: fixedAll.length },
              ]
            : analyticsRange === '7d'
              ? [
                  { label: '03-02', primary: 11, secondary: 1 },
                  { label: '03-03', primary: 10, secondary: 1 },
                  { label: '03-04', primary: 10, secondary: 2 },
                  { label: '03-05', primary: 9, secondary: 2 },
                  { label: '03-06', primary: 8, secondary: 2 },
                  { label: '03-07', primary: 7, secondary: 3 },
                  { label: '03-08', primary: unfixedAll.length, secondary: fixedAll.length },
                ]
              : [
                  { label: 'W1', primary: 14, secondary: 1 },
                  { label: 'W2', primary: 12, secondary: 2 },
                  { label: 'W3', primary: 9, secondary: 2 },
                  { label: 'W4', primary: unfixedAll.length, secondary: fixedAll.length },
                ];

        chart = {
          mode: 'dual-trend',
          title: '修复状态趋势',
          subtitle: `${rangeSubtext} · 对比未修复与已修复`,
          badge:
            analyticsRange === '1d'
              ? `已修复 ${fixedAll.length} 项`
              : analyticsRange === '7d'
                ? `修复率 ${fixRate}%`
                : `累计已修复 ${fixedAll.length} 项`,
          primaryName: '未修复',
          secondaryName: '已修复',
          unit: '项',
          tone: 'rose',
          points: fixTrendPoints,
        };

        const blockRuleCnt = openVulnAll.filter((r) => r.ruleAction === '阻断').length;
        const alertRuleCnt = openVulnAll.filter((r) => r.ruleAction === '告警').length;
        const noRuleCnt = Math.max(0, openVulnAll.length - blockRuleCnt - alertRuleCnt);
        bottom = {
          title: '关键漏洞规则覆盖分布',
          total: openVulnAll.length,
          unit: '项',
          segments: makeDist('阻断拦截', blockRuleCnt, '告警监控', alertRuleCnt, '暂无规则', noRuleCnt),
        };
        break;
      }

      case 'high-risk-ports': {
        const pubCnt = openPortAll.filter((r) => r.exposure === '公网暴露').length;
        const agentCnt = openPortAll.filter((r) => r.agentInstalled).length;
        const converged = HIGH_RISK_PORTS.filter((p) => p.status !== '暴露中').length;
        const vulnSum = openPortAll.reduce((s, r) => s + r.linkedVulns, 0);

        donutPct = Math.round((converged / Math.max(1, HIGH_RISK_PORTS.length)) * 100);
        donutLabel = '已收敛率';
        gaugeTone = 'amber';
        overviewTitle = '高危端口收敛概览';
        breakdown = [
          {
            label: '互联网暴露',
            count: pubCnt,
            barClass: 'bg-rose-500 dark:bg-rose-400',
            accentTextClass: 'text-rose-600 dark:text-rose-400',
          },
          {
            label: 'Agent 在线',
            count: agentCnt,
            barClass: 'bg-emerald-500 dark:bg-emerald-400',
          },
          {
            label: '已收敛/白名',
            count: converged,
            barClass: 'bg-violet-500 dark:bg-violet-400',
          },
          {
            label: '关联漏洞数',
            count: vulnSum,
            barClass: 'bg-amber-500 dark:bg-amber-400',
          },
        ];
        throughputLabel = '暴露高危端口';
        throughputValue = `${openPortAll.length} 个`;
        throughputDelta = `${converged} 已收敛`;

        const maxPortVuln = Math.max(1, ...openPortAll.map((r) => r.linkedVulns));
        const probeScale = analyticsRange === '1d' ? 12 : analyticsRange === '7d' ? 84 : 310;
        chart = {
          mode: 'ranked-telemetry',
          title: '暴露端口关联漏洞与探测热度',
          subtitle: `${rangeSubtext} · 按暴露边界与关联漏洞排序`,
          badge: `关联 ${vulnSum} 个漏洞`,
          rows: [...openPortAll]
            .sort((a, b) => Number(b.exposure === '公网暴露') - Number(a.exposure === '公网暴露') || b.linkedVulns - a.linkedVulns)
            .map((r, i) => ({
              id: r.id,
              title: `:${r.port}`,
              subTitle: `${r.service} · ${r.ip}`,
              metricValue: r.linkedVulns,
              metricLabel: `${r.linkedVulns} 洞`,
              maxValue: maxPortVuln,
              isPublic: r.exposure === '公网暴露',
              secondaryMetric: `${(r.linkedVulns + 1) * probeScale + i * 7} 探测`,
            })),
        };

        const multiVuln = openPortAll.filter(
          (r) => r.exposure !== '公网暴露' && r.linkedVulns >= 2,
        ).length;
        const other = Math.max(0, openPortAll.length - pubCnt - multiVuln);
        bottom = {
          title: '暴露端口分布（按边界风险）',
          total: openPortAll.length,
          unit: '个',
          segments: makeDist('互联网暴露', pubCnt, '高关联漏洞', multiVuln, '内网横向', other),
        };
        break;
      }

      case 'weak-passwords': {
        const extreme = weakAll.filter((r) => r.strength === '极弱').length;
        const unnotified = weakAll.filter((r) => !r.notified).length;
        const notified = weakAll.length - unnotified;
        const done = WEAK_PASSWORDS.length - weakAll.length;

        donutPct = Math.round((done / Math.max(1, WEAK_PASSWORDS.length)) * 100);
        donutLabel = '整改闭环';
        gaugeTone = 'rose';
        overviewTitle = '弱口令排查与整改概览';
        breakdown = [
          {
            label: '待通知改密',
            count: unnotified,
            barClass: 'bg-rose-500 dark:bg-rose-400',
            accentTextClass: 'text-rose-600 dark:text-rose-400',
          },
          {
            label: '已通知整改',
            count: notified,
            barClass: 'bg-amber-500 dark:bg-amber-400',
          },
          {
            label: '极弱默认密码',
            count: extreme,
            barClass: 'bg-violet-500 dark:bg-violet-400',
          },
          {
            label: '已验证关闭',
            count: done,
            barClass: 'bg-emerald-500 dark:bg-emerald-400',
          },
        ];
        throughputLabel = '待整改条目';
        throughputValue = `${weakAll.length} 项`;
        throughputDelta = `${unnotified} 未通知`;
        throughputPositive = unnotified === 0;

        const protoBuckets = ['Redis', 'MySQL', 'RDP', 'SSH/HTTP'].map((label) => {
          const items = weakAll.filter((r) =>
            label === 'SSH/HTTP'
              ? r.protocol.includes('SSH') || r.protocol.includes('HTTP')
              : r.service.includes(label) || r.protocol.includes(label),
          );
          const unnotifiedCnt = items.filter((r) => !r.notified || r.strength === '极弱').length;
          return {
            label,
            primary: unnotifiedCnt,
            secondary: Math.max(0, items.length - unnotifiedCnt),
            total: items.length,
          };
        });

        chart = {
          mode: 'bucket-bars',
          title: '高危协议口令分布与整改状态',
          subtitle: `${rangeSubtext} · 按协议聚合待通知与整改中`,
          badge: WORKBENCH_TAB_SERIES['weak-passwords'][analyticsRange].badge,
          primaryName: '极弱/未通知',
          secondaryName: '整改中',
          unit: '项',
          tone: 'amber',
          buckets: protoBuckets,
        };

        const weak = weakAll.filter((r) => r.strength === '弱').length;
        const guess = weakAll.filter((r) => r.strength === '可猜测').length;
        bottom = {
          title: '口令强度分级分布',
          total: weakAll.length,
          unit: '项',
          segments: makeDist('极弱', extreme, '弱口令', weak, '可猜测', guess),
        };
        break;
      }

      case 'attack-surface': {
        const pub = surfaceAll.filter((r) => r.exposed).length;
        const agentOnline = surfaceAll.filter((r) => r.agentStatus === '在线').length;
        const highPort = surfaceAll.filter((r) => r.highRiskPort).length;
        const keyVulns = surfaceAll.reduce((s, r) => s + r.keyVulnCount, 0);

        donutPct = Math.round((pub / Math.max(1, surfaceAll.length)) * 100);
        donutLabel = '公网占比';
        gaugeTone = 'rose';
        overviewTitle = '全网攻击面聚合概览';
        breakdown = [
          {
            label: '公网暴露映射',
            count: pub,
            barClass: 'bg-rose-500 dark:bg-rose-400',
            accentTextClass: 'text-rose-600 dark:text-rose-400',
          },
          {
            label: '高危端口面',
            count: highPort,
            barClass: 'bg-amber-500 dark:bg-amber-400',
          },
          {
            label: 'Agent 保护',
            count: agentOnline,
            barClass: 'bg-emerald-500 dark:bg-emerald-400',
          },
          {
            label: '关联关键漏洞',
            count: keyVulns,
            barClass: 'bg-violet-500 dark:bg-violet-400',
          },
        ];
        throughputLabel = '待收敛点位';
        throughputValue = `${surfaceAll.length} 个`;
        throughputDelta = `${pub} 公网`;

        const series = WORKBENCH_TAB_SERIES['attack-surface'][analyticsRange];
        chart = {
          mode: 'dual-trend',
          title: '公网与内网高危暴露面收敛趋势',
          subtitle: `${rangeSubtext} · 暴露节点收窄追踪`,
          badge: series.badge,
          primaryName: series.primaryName,
          secondaryName: series.secondaryName,
          unit: series.unit,
          tone: 'rose',
          points: series.points,
        };

        const p1 = surfaceAll.filter((r) => r.exposed && r.keyVulnCount > 0).length;
        const p2 = surfaceAll.filter(
          (r) => (r.exposed || r.highRiskPort) && !(r.exposed && r.keyVulnCount > 0),
        ).length;
        const p3 = Math.max(0, surfaceAll.length - p1 - p2);
        bottom = {
          title: '暴露面分布（按治理优先级）',
          total: surfaceAll.length,
          unit: '个',
          segments: makeDist('公网+关键洞', p1, '高危口/公网', p2, '其他暴露面', p3),
        };
        break;
      }
    }

    return {
      overviewTitle,
      overviewIcon: <QueueIcon className="w-3.5 h-3.5" />,
      donutPct,
      donutLabel,
      gaugeTone,
      breakdown,
      throughputLabel,
      throughputValue,
      throughputDelta,
      throughputPositive,
      range: analyticsRange,
      onRangeChange: setAnalyticsRange,
      chart,
      bottom,
    };
  }, [
    activeMeta.icon,
    activeMeta.label,
    activeMeta.count,
    activeQueue,
    activePendingPool,
    pendingActive,
    intelList,
    whitelistSet,
    liveBlocks.length,
    blockEnabled,
    discoveryItems,
    openVulnAll,
    openPortAll,
    weakAll,
    surfaceAll,
    analyticsRange,
    deployedVulnRules,
  ]);

  // 当前队列对应的 AegisTable 列与操作（字段对齐各所属页面，按列语义区分样式）
  const renderQueueTable = () => {
    const emptyText = '当前筛选条件下暂无待处理条目';
    const currentFocusKey = spotlightModel?.id ?? null;

    const toggleAllCurrent = <T extends { id: string }>(rows: T[]) => {
      const keys = rows.map((r) => r.id);
      const allIn = keys.length > 0 && keys.every((k) => selectedRowKeys.includes(k));
      setSelectedRowKeys(allIn ? [] : keys);
    };

    const toggleOne = (key: string) => {
      setSelectedRowKeys((prev) =>
        prev.includes(key) ? prev.filter((k) => k !== key) : [...prev, key],
      );
    };

    switch (activeQueue) {
      case 'pending-verify': {
        const pageRows = filteredPending.slice(pageStart, pageStart + tablePageSize);
        const columns: AegisTableColumn<PendingVerifyVuln>[] = [
          {
            key: 'cve',
            header: 'CVE 编号',
            render: (r) => <CveCodeCell cve={r.cve} missingText="编号缺失" />,
          },
          {
            key: 'title',
            header: '漏洞名称',
            render: (r) => (
              <span
                title={r.title?.trim() || '未命名漏洞'}
                className={`text-[13px] truncate block max-w-[215px] xl:max-w-[255px] 2xl:max-w-[295px] ${
                  r.title?.trim()
                    ? 'font-medium text-slate-900 dark:text-slate-100'
                    : 'text-slate-400 dark:text-slate-500 italic font-normal'
                }`}
              >
                {r.title?.trim() || '未命名漏洞'}
              </span>
            ),
          },
          {
            key: 'level',
            header: '风险等级',
            render: (r) => <VulnLevelTag level={r.level} />,
          },
          {
            key: 'asset',
            header: '目标资产',
            render: (r) => <AssetEndpointCell ip={r.assetIp} port={r.assetPort} />,
          },
          {
            key: 'fingerprint',
            header: '影响范围（指纹/版本）',
            render: (r) => (
              <span
                title={`${r.fingerprint}${r.version !== '未知' ? ` ${r.version}` : ''}`}
                className="inline-flex items-center gap-1.5 max-w-[185px] xl:max-w-[220px] whitespace-nowrap"
              >
                <span className="text-[12.5px] font-medium text-slate-700 dark:text-slate-200 truncate">
                  {r.fingerprint}
                </span>
                {r.version !== '未知' && (
                  <span className="px-1.5 py-0.5 rounded bg-slate-100/90 dark:bg-white/[0.06] font-mono tabular-nums text-[11px] text-slate-500 dark:text-slate-400 leading-none shrink-0">
                    {r.version}
                  </span>
                )}
              </span>
            ),
          },
          {
            key: 'hasPoc',
            header: 'POC',
            render: (r) => <PocCapabilityCell hasPoc={r.hasPoc} />,
          },
          {
            key: 'status',
            header: '状态',
            render: (r) => <VerifyStatusCell status={r.status} />,
          },
          {
            key: 'discoveredAt',
            header: '发现时间',
            columnClassName: 'hidden 2xl:table-cell',
            render: (r) => (
              <span className="font-mono tabular-nums text-[12px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                {r.discoveredAt.slice(5)}
              </span>
            ),
          },
        ];

        const rowActions: AegisTableRowAction<PendingVerifyVuln>[] = [
          {
            id: 'verify',
            label: '验证',
            tone: 'primary',
            disabled: false,
            hidden: (r) => !r.hasPoc,
            onClick: (r) => verifyPending(r.id),
          },
          {
            id: 'ingest',
            label: '入库',
            tone: 'default',
            onClick: (r) => ingestPending(r.id),
          },
        ];

        return (
          <AegisTable
            variant="glass"
            rowLines={1}
            compact
            columns={columns}
            data={pageRows}
            rowKey={(r) => r.id}
            activeRowKey={currentFocusKey}
            selectable
            selectedKeys={selectedRowKeys}
            onToggleRow={toggleOne}
            onToggleAll={() => toggleAllCurrent(pageRows)}
            onRowClick={(r) => setFocusId(r.id)}
            rowActions={rowActions}
            emptyText={emptyText}
          />
        );
      }

      case 'vuln-intel': {
        const pageRows = filteredIntel.slice(pageStart, pageStart + tablePageSize);
        const columns: AegisTableColumn<VulnIntelRecord>[] = [
          {
            key: 'cveId',
            header: 'CVE 编号',
            render: (r) => <CveCodeCell cve={r.cveId} missingText="编号待补" />,
          },
          {
            key: 'title',
            header: '漏洞名称',
            render: (r) => (
              <span
                title={r.title}
                className="text-[13px] font-medium truncate block max-w-[220px] xl:max-w-[265px] 2xl:max-w-[305px] text-slate-900 dark:text-slate-100"
              >
                {r.title}
              </span>
            ),
          },
          {
            key: 'severity',
            header: '等级',
            render: (r) => <IntelSeverityTag severity={r.severity} />,
          },
          {
            key: 'component',
            header: '影响组件',
            render: (r) => (
              <span
                title={r.component}
                className="inline-flex items-center px-1.5 py-0.5 rounded bg-slate-100/85 dark:bg-white/[0.06] text-[12px] font-medium text-slate-700 dark:text-slate-200 truncate max-w-[145px] xl:max-w-[175px] leading-4"
              >
                {r.component}
              </span>
            ),
          },
          {
            key: 'impact',
            header: '影响范围',
            render: (r) => (
              <span
                title={r.impact}
                className="text-[12.5px] text-slate-500 dark:text-slate-400 truncate block max-w-[170px] xl:max-w-[220px]"
              >
                {r.impact}
              </span>
            ),
          },
          {
            key: 'lifecycle',
            header: '情报状态',
            render: (r) =>
              r.lifecycleStatus === 'offline' ? (
                <span className="inline-flex items-center px-1.5 py-0.5 rounded bg-slate-100 dark:bg-white/[0.05] text-[11px] font-medium text-slate-400 dark:text-slate-500 whitespace-nowrap leading-4">
                  已下线
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                  <span className="inline-flex items-center gap-1 text-[12px] font-medium text-emerald-600 dark:text-emerald-400">
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                    <span>有效</span>
                  </span>
                  <PocCapabilityCell hasPoc={r.hasPoc} />
                </span>
              ),
          },
          {
            key: 'updatedAt',
            header: '更新时间',
            columnClassName: 'hidden 2xl:table-cell',
            render: (r) => (
              <span className="font-mono tabular-nums text-[12px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                {r.updatedAt.slice(5)}
              </span>
            ),
          },
        ];

        return (
          <AegisTable
            variant="glass"
            rowLines={1}
            compact
            columns={columns}
            data={pageRows}
            rowKey={(r) => r.id}
            activeRowKey={currentFocusKey}
            onRowClick={(r) => setFocusId(r.id)}
            rowActions={[
              {
                id: 'scan',
                label: '排查',
                tone: 'primary',
                hidden: (r) => r.lifecycleStatus === 'offline',
                onClick: () => startScan('vuln'),
              },
            ]}
            emptyText={emptyText}
          />
        );
      }

      case 'policy-blocks': {
        const pageRows = filteredPolicyBlocks.slice(pageStart, pageStart + tablePageSize);
        const columns: AegisTableColumn<PolicyBlockLog>[] = [
          {
            key: 'policyName',
            header: '策略名称',
            render: (r) => (
              <span
                title={r.policyName}
                className="text-[13px] font-medium text-slate-900 dark:text-slate-100 truncate block max-w-[180px] xl:max-w-[220px]"
              >
                {r.policyName}
              </span>
            ),
          },
          {
            key: 'action',
            header: '动作 / 探针',
            render: (r) => <PolicyActionSensorCell action={r.action} sensor={r.sensor} />,
          },
          {
            key: 'srcIp',
            header: '源 IP',
            render: (r) => (
              <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                <AssetEndpointCell ip={r.srcIp} />
                {whitelistSet.has(r.srcIp) && (
                  <span className="inline-flex items-center gap-0.5 px-1.5 py-0.5 rounded bg-emerald-500/10 text-[10.5px] font-medium text-emerald-700 dark:text-emerald-300 leading-none">
                    <CheckCircle2 className="w-2.5 h-2.5 shrink-0" />
                    <span>已加白</span>
                  </span>
                )}
              </span>
            ),
          },
          {
            key: 'dst',
            header: '目的地址',
            render: (r) => <AssetEndpointCell ip={r.dstIp} port={r.dstPort} />,
          },
          {
            key: 'reason',
            header: '命中原因',
            render: (r) => (
              <span
                title={r.reason}
                className="text-[12.5px] text-slate-500 dark:text-slate-400 truncate block max-w-[160px] xl:max-w-[205px]"
              >
                {r.reason}
              </span>
            ),
          },
          {
            key: 'time',
            header: '时间',
            render: (r) => (
              <span className="font-mono tabular-nums text-[12px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                {r.time.slice(11)}
              </span>
            ),
          },
        ];

        const rowActions: AegisTableRowAction<PolicyBlockLog>[] = [
          {
            id: 'analyze',
            label: '分析',
            tone: 'primary',
            onClick: (r) => setSourceEgressRow(r),
          },
          {
            id: 'whitelist',
            label: '加白',
            tone: 'default',
            hidden: (r) => whitelistSet.has(r.srcIp),
            onClick: (r) =>
              addWhitelistIp(r.srcIp, `策略阻断加白 · ${r.policyName}`, '监控加白'),
          },
        ];

        return (
          <AegisTable
            variant="glass"
            rowLines={1}
            compact
            columns={columns}
            data={pageRows}
            rowKey={(r) => r.id}
            activeRowKey={currentFocusKey}
            selectable
            selectedKeys={selectedRowKeys}
            onToggleRow={toggleOne}
            onToggleAll={() => toggleAllCurrent(pageRows)}
            onRowClick={(r) => setFocusId(r.id)}
            rowActions={rowActions}
            emptyText={emptyText}
          />
        );
      }

      case 'new-discovery': {
        const pageRows = filteredDiscovery.slice(pageStart, pageStart + tablePageSize);
        const columns: AegisTableColumn<DiscoveryEntry>[] = [
          {
            key: 'kind',
            header: '类型',
            render: (item) => <DiscoveryKindCell kind={item.kind} />,
          },
          {
            key: 'target',
            header: '资产名称 / 服务',
            render: (item) => {
              const titleText =
                item.kind === 'relation'
                  ? `${item.raw.srcIp} → ${item.raw.dstIp}:${item.raw.dstPort}`
                  : item.kind === 'asset'
                    ? item.raw.name
                    : `${item.raw.service} :${item.raw.port}`;
              return (
                <span
                  title={titleText}
                  className="text-[13px] font-medium text-slate-900 dark:text-slate-100 truncate block max-w-[180px] xl:max-w-[220px]"
                >
                  {item.kind === 'relation' ? (
                    <span className="font-mono text-[12px]">{titleText}</span>
                  ) : item.kind === 'asset' ? (
                    item.raw.name
                  ) : (
                    <>
                      {item.raw.service}
                      <span className="ml-1 font-mono tabular-nums text-[12px] text-violet-700 dark:text-violet-300">
                        :{item.raw.port}
                      </span>
                    </>
                  )}
                </span>
              );
            },
          },
          {
            key: 'ip',
            header: '资产 IP',
            render: (item) => (
              <AssetEndpointCell
                ip={item.kind === 'relation' ? item.raw.dstIp : item.raw.ip}
                port={item.kind === 'relation' ? item.raw.dstPort : undefined}
              />
            ),
          },
          {
            key: 'subnet',
            header: '安全域 / 暴露',
            render: (item) =>
              item.kind === 'relation' ? (
                <span className="inline-flex items-center px-1.5 py-0.5 rounded bg-amber-500/12 font-medium text-[11px] text-amber-700 dark:text-amber-300 whitespace-nowrap leading-4">
                  {item.raw.scopeHint}
                </span>
              ) : item.kind === 'asset' ? (
                <span
                  title={item.raw.subnet}
                  className="inline-flex items-center px-1.5 py-0.5 rounded bg-slate-100/85 dark:bg-white/[0.06] font-mono tabular-nums text-[11.5px] text-slate-600 dark:text-slate-300 whitespace-nowrap leading-4"
                >
                  {item.raw.subnet}
                </span>
              ) : (
                <ExposureBoundaryCell
                  isPublic={item.raw.exposure === '公网暴露'}
                  label={item.raw.exposure}
                />
              ),
          },
          {
            key: 'os',
            header: '系统 / 版本',
            render: (item) => {
              const info =
                item.kind === 'relation'
                  ? `${item.raw.protocol} · 命中 ${item.raw.hitCount} 次`
                  : item.kind === 'asset'
                    ? item.raw.os
                    : item.raw.version;
              return (
                <span
                  title={info}
                  className="text-[12.5px] text-slate-500 dark:text-slate-400 truncate block max-w-[140px] xl:max-w-[175px]"
                >
                  {info}
                </span>
              );
            },
          },
          {
            key: 'agentStatus',
            header: 'Agent',
            render: (item) =>
              item.kind === 'relation' ? (
                <span className="text-[11.5px] font-medium text-amber-600 dark:text-amber-400 whitespace-nowrap">
                  未确认
                </span>
              ) : (
                <AgentStatusCell
                  state={
                    item.raw.agentStatus === '在线'
                      ? 'online'
                      : item.raw.agentStatus === '离线'
                        ? 'offline'
                        : 'none'
                  }
                  text={
                    item.raw.agentStatus === '在线'
                      ? '已装 · 在线'
                      : item.raw.agentStatus === '离线'
                        ? '已装 · 离线'
                        : '未安装'
                  }
                />
              ),
          },
          {
            key: 'discoveredAt',
            header: '发现时间',
            columnClassName: 'hidden 2xl:table-cell',
            render: (item) => (
              <span className="font-mono tabular-nums text-[12px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                {item.kind === 'relation'
                  ? item.raw.firstSeenAt.slice(5, 16)
                  : item.raw.discoveredAt.slice(5)}
              </span>
            ),
          },
        ];

        return (
          <AegisTable
            variant="glass"
            rowLines={1}
            compact
            columns={columns}
            data={pageRows}
            rowKey={(item) => item.id}
            activeRowKey={currentFocusKey}
            onRowClick={(item) => setFocusId(item.id)}
            rowActions={[
              {
                id: 'analyze',
                label: '分析',
                tone: 'primary',
                hidden: (item) => item.kind === 'relation',
                onClick: (item) => {
                  if (item.kind === 'asset') {
                    openAnalyze('asset', item.raw.id, item.raw.name);
                  } else if (item.kind === 'service') {
                    openAnalyze('service', item.raw.id, `${item.raw.service} :${item.raw.port}`);
                  }
                },
              },
              {
                id: 'ingest',
                label: '入库',
                tone: 'default',
                hidden: (item) => item.kind === 'relation',
                onClick: (item) => {
                  if (item.kind === 'asset') {
                    openIngestAsset(item.raw);
                  } else if (item.kind === 'service') {
                    openIngestService(item.raw);
                  }
                },
              },
              {
                id: 'confirm-rel',
                label: '确认基线',
                tone: 'primary',
                hidden: (item) => item.kind !== 'relation',
                onClick: (item) => {
                  if (item.kind === 'relation') {
                    confirmBaselineRelation(item.raw.id);
                    pushToast(
                      'success',
                      '已确认为正常基线',
                      `${item.raw.srcIp} → ${item.raw.dstIp}:${item.raw.dstPort}`,
                    );
                  }
                },
              },
            ]}
            emptyText={emptyText}
          />
        );
      }

      case 'high-risk-vulns': {
        const pageRows = filteredHighVulns.slice(pageStart, pageStart + tablePageSize);
        const columns: AegisTableColumn<HighRiskVulnRow>[] = [
          {
            key: 'cve',
            header: 'CVE 编号',
            render: (r) => <CveCodeCell cve={r.cve} missingText="编号缺失" />,
          },
          {
            key: 'title',
            header: '漏洞名称',
            render: (r) => (
              <span
                title={r.title?.trim() || '未命名漏洞'}
                className={`text-[13px] truncate block max-w-[185px] xl:max-w-[230px] ${
                  r.title?.trim()
                    ? 'font-medium text-slate-900 dark:text-slate-100'
                    : 'text-slate-400 dark:text-slate-500 italic font-normal'
                }`}
              >
                {r.title?.trim() || '未命名漏洞'}
              </span>
            ),
          },
          {
            key: 'level',
            header: '风险等级',
            render: (r) => <VulnLevelTag level={r.level} />,
          },
          {
            key: 'status',
            header: '修复状态',
            render: (r) => (
              <span
                className={`inline-flex items-center px-1.5 py-0.5 rounded text-[11px] font-medium leading-none whitespace-nowrap ${
                  r.status === '未处置'
                    ? 'bg-rose-500/10 text-rose-700 dark:text-rose-300'
                    : r.status === '修复中'
                      ? 'bg-amber-500/10 text-amber-700 dark:text-amber-300'
                      : r.status === '已修复'
                        ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                        : 'bg-slate-100 text-slate-600 dark:bg-white/[0.06] dark:text-slate-300'
                }`}
              >
                {r.status}
              </span>
            ),
          },
          {
            key: 'asset',
            header: '所属资产',
            render: (r) => <AssetEndpointCell ip={r.assetIp} port={r.assetPort} />,
          },
          {
            key: 'component',
            header: '组件',
            render: (r) => (
              <span
                title={r.component}
                className="inline-flex items-center px-1.5 py-0.5 rounded bg-slate-100/85 dark:bg-white/[0.06] text-[12px] font-medium text-slate-700 dark:text-slate-200 truncate max-w-[135px] xl:max-w-[170px] leading-4"
              >
                {r.component}
              </span>
            ),
          },
          {
            key: 'ruleAction',
            header: '规则状态',
            render: (r) => <RuleActionCell action={r.ruleAction} />,
          },
        ];

        return (
          <AegisTable
            variant="glass"
            rowLines={1}
            compact
            columns={columns}
            data={pageRows}
            rowKey={(r) => r.id}
            activeRowKey={currentFocusKey}
            onRowClick={(r) => setFocusId(r.id)}
            rowActions={[
              {
                id: 'deploy-rule',
                label: '下发规则',
                tone: 'primary',
                hidden: (r) => !getVulnLinkedRule(r.linkedRuleId),
                onClick: (r) => {
                  setRuleDeployVuln(r);
                  setRuleDeployOpen(true);
                },
              },
            ]}
            emptyText={emptyText}
          />
        );
      }

      case 'high-risk-ports': {
        const pageRows = filteredHighPorts.slice(pageStart, pageStart + tablePageSize);
        const columns: AegisTableColumn<HighRiskPortRow>[] = [
          {
            key: 'endpoint',
            header: 'IP : 端口',
            render: (r) => <AssetEndpointCell ip={r.ip} port={r.port} highlight />,
          },
          {
            key: 'service',
            header: '服务 / 端口类型',
            render: (r) => (
              <span
                title={`${r.service} · ${r.portType}`}
                className="inline-flex items-center gap-1.5 max-w-[180px] xl:max-w-[220px] whitespace-nowrap"
              >
                <span className="text-[13px] font-medium text-slate-900 dark:text-slate-100 truncate">
                  {r.service}
                </span>
                <span className="px-1.5 py-0.5 rounded bg-slate-100/85 dark:bg-white/[0.06] text-[11px] font-medium text-slate-600 dark:text-slate-300 leading-none shrink-0">
                  {r.portType}
                </span>
              </span>
            ),
          },
          {
            key: 'exposure',
            header: '暴露边界',
            render: (r) => (
              <ExposureBoundaryCell
                isPublic={r.exposure === '公网暴露'}
                label={r.exposure === '公网暴露' ? '互联网暴露' : '横向风险'}
              />
            ),
          },
          {
            key: 'agent',
            header: 'Agent',
            render: (r) => (
              <AgentStatusCell
                state={r.agentInstalled ? 'online' : 'none'}
                text={r.agentInstalled ? '已在线' : '未安装'}
              />
            ),
          },
          {
            key: 'linkedVulns',
            header: '关联漏洞',
            align: 'right',
            render: (r) =>
              r.linkedVulns >= 2 ? (
                <span className="inline-flex items-center px-1.5 py-0.5 rounded bg-rose-500/10 font-mono tabular-nums text-[11.5px] font-semibold text-rose-700 dark:text-rose-300 whitespace-nowrap leading-none">
                  {r.linkedVulns} 个
                </span>
              ) : (
                <span className="font-mono tabular-nums text-[12px] font-medium text-slate-700 dark:text-slate-200 whitespace-nowrap">
                  {r.linkedVulns} 个
                </span>
              ),
          },
          {
            key: 'owner',
            header: '责任人',
            render: (r) => (
              <span className="text-[12.5px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                {r.owner}
              </span>
            ),
          },
        ];

        return (
          <AegisTable
            variant="glass"
            rowLines={1}
            compact
            columns={columns}
            data={pageRows}
            rowKey={(r) => r.id}
            activeRowKey={currentFocusKey}
            onRowClick={(r) => setFocusId(r.id)}
            rowActions={[
              {
                id: 'converge',
                label: '收敛',
                tone: 'primary',
                onClick: (r) => openConverge(r.id, `${r.ip}:${r.port}`),
              },
            ]}
            emptyText={emptyText}
          />
        );
      }

      case 'weak-passwords': {
        const pageRows = filteredWeak.slice(pageStart, pageStart + tablePageSize);
        const columns: AegisTableColumn<WeakPasswordRow>[] = [
          {
            key: 'title',
            header: '弱口令风险',
            render: (r) => (
              <span
                title={r.title}
                className="text-[13px] font-medium text-slate-900 dark:text-slate-100 truncate block max-w-[180px] xl:max-w-[225px]"
              >
                {r.title}
              </span>
            ),
          },
          {
            key: 'asset',
            header: '资产 IP · 协议',
            render: (r) => (
              <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
                <AssetEndpointCell ip={r.assetIp} />
                <span className="px-1.5 py-0.5 rounded bg-slate-100/90 dark:bg-white/[0.07] font-mono text-[10.5px] font-medium text-slate-600 dark:text-slate-300 leading-none">
                  {r.protocol}
                </span>
              </span>
            ),
          },
          {
            key: 'account',
            header: '账号 / 摘要',
            render: (r) => (
              <span
                title={`${r.account} (${r.maskedSecret})`}
                className="inline-flex items-center gap-1.5 font-mono text-[12px] whitespace-nowrap"
              >
                <span className="font-medium text-slate-800 dark:text-slate-100">{r.account}</span>
                <span className="px-1.5 py-0.5 rounded bg-slate-100/80 dark:bg-white/[0.05] text-[11px] text-slate-500 dark:text-slate-400 leading-none">
                  {r.maskedSecret}
                </span>
              </span>
            ),
          },
          {
            key: 'strength',
            header: '强度',
            render: (r) => <PasswordStrengthMeter strength={r.strength} />,
          },
          {
            key: 'notified',
            header: '通知状态',
            render: (r) => <NotifyStatusCell notified={r.notified} />,
          },
          {
            key: 'owner',
            header: '责任人',
            render: (r) => (
              <span className="text-[12.5px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                {r.owner}
              </span>
            ),
          },
        ];

        return (
          <AegisTable
            variant="glass"
            rowLines={1}
            compact
            columns={columns}
            data={pageRows}
            rowKey={(r) => r.id}
            activeRowKey={currentFocusKey}
            selectable
            selectedKeys={selectedRowKeys}
            onToggleRow={toggleOne}
            onToggleAll={() => toggleAllCurrent(pageRows)}
            onRowClick={(r) => setFocusId(r.id)}
            rowActions={[
              {
                id: 'notify',
                label: '通知改密',
                tone: 'primary',
                onClick: (r) => {
                  setHandledWeak((prev) => [...prev, r.id]);
                  pushToast('success', '已发送改密整改通知', `${r.hostname} (${r.account})`);
                },
              },
            ]}
            emptyText={emptyText}
          />
        );
      }

      case 'attack-surface': {
        const pageRows = filteredSurface.slice(pageStart, pageStart + tablePageSize);
        const columns: AegisTableColumn<AttackSurfaceRow>[] = [
          {
            key: 'endpoint',
            header: 'IP : 端口',
            render: (r) => <AssetEndpointCell ip={r.ip} port={r.port} highlight />,
          },
          {
            key: 'service',
            header: '服务 · 主机',
            render: (r) => (
              <span
                title={`${r.service} · ${r.hostname}`}
                className="text-[13px] truncate block max-w-[185px] xl:max-w-[230px]"
              >
                <span className="font-medium text-slate-900 dark:text-slate-100">{r.service}</span>
                <span className="text-slate-300 dark:text-slate-600 mx-1.5">·</span>
                <span className="font-mono text-[11.5px] text-slate-500 dark:text-slate-400">
                  {r.hostname}
                </span>
              </span>
            ),
          },
          {
            key: 'exposureLabel',
            header: '暴露边界',
            render: (r) => <ExposureBoundaryCell isPublic={r.exposed} label={r.exposureLabel} />,
          },
          {
            key: 'agentStatus',
            header: 'Agent',
            render: (r) => (
              <AgentStatusCell
                state={
                  r.agentStatus === '在线'
                    ? 'online'
                    : r.agentStatus === '离线'
                      ? 'offline'
                      : 'none'
                }
                text={r.agentStatus === '在线' ? '在线' : r.agentStatus === '离线' ? '离线' : '未装'}
              />
            ),
          },
          {
            key: 'vulns',
            header: '漏洞 / 关键',
            align: 'right',
            render: (r) => (
              <span className="inline-flex items-center gap-1 font-mono tabular-nums text-[12px] text-slate-700 dark:text-slate-200 whitespace-nowrap">
                <span>{r.vulnCount}</span>
                <span className="text-slate-300 dark:text-slate-600">/</span>
                {r.keyVulnCount > 0 ? (
                  <span className="px-1.5 py-0.5 rounded bg-rose-500/10 font-semibold text-[11.5px] text-rose-700 dark:text-rose-300 leading-none">
                    {r.keyVulnCount}
                  </span>
                ) : (
                  <span className="text-slate-400 dark:text-slate-500">0</span>
                )}
              </span>
            ),
          },
          {
            key: 'weakPasswordCount',
            header: '弱口令',
            align: 'right',
            render: (r) =>
              r.weakPasswordCount > 0 ? (
                <span className="inline-flex items-center px-1.5 py-0.5 rounded bg-amber-500/10 font-mono tabular-nums text-[11.5px] font-semibold text-amber-700 dark:text-amber-300 whitespace-nowrap leading-none">
                  {r.weakPasswordCount} 项
                </span>
              ) : (
                <span className="font-mono tabular-nums text-[12px] text-slate-400 dark:text-slate-500 whitespace-nowrap">
                  0 项
                </span>
              ),
          },
          {
            key: 'owner',
            header: '责任人',
            render: (r) => (
              <span className="text-[12.5px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                {r.owner}
              </span>
            ),
          },
        ];

        return (
          <AegisTable
            variant="glass"
            rowLines={1}
            compact
            columns={columns}
            data={pageRows}
            rowKey={(r) => r.id}
            activeRowKey={currentFocusKey}
            onRowClick={(r) => setFocusId(r.id)}
            rowActions={[
              {
                id: 'converge',
                label: '收敛',
                tone: 'primary',
                onClick: (r) => openConverge({ id: r.id, ip: r.ip, port: r.port }, `${r.ip}:${r.port}`),
              },
            ]}
            emptyText={emptyText}
          />
        );
      }
    }
  };

  const handleBatchAction = () => {
    if (selectedRowKeys.length === 0) return;
    if (activeQueue === 'pending-verify') {
      setPendingVerifyVulns((prev) =>
        prev.map((item) =>
          selectedRowKeys.includes(item.id) ? { ...item, status: '已入库' } : item,
        ),
      );
      pushToast('success', '批量入库完成', `已将 ${selectedRowKeys.length} 项待验证漏洞入库`);
      setSelectedRowKeys([]);
    } else if (activeQueue === 'policy-blocks') {
      const picked = filteredPolicyBlocks.filter((r) => selectedRowKeys.includes(r.id));
      picked.forEach((r) => {
        if (!whitelistSet.has(r.srcIp)) {
          addWhitelistIp(r.srcIp, `批量加白 · ${r.policyName}`, '监控加白');
        }
      });
      pushToast('success', '批量加白完成', `已处理 ${picked.length} 条源 IP 记录`);
      setSelectedRowKeys([]);
    } else if (activeQueue === 'weak-passwords') {
      setHandledWeak((prev) => [...new Set([...prev, ...selectedRowKeys])]);
      pushToast('success', '批量整改通知已发送', `共通知 ${selectedRowKeys.length} 项弱口令`);
      setSelectedRowKeys([]);
    }
  };

  const agentOnlinePct = Math.round(
    (OVERVIEW_STATS.agentOnline / OVERVIEW_STATS.agentInstalled) * 100,
  );

  const assetSegments: KpiProgressSegment[] = useMemo(() => {
    const total = OVERVIEW_STATS.riskRatedAssets.total;
    const widths = computeVisualBarWidths(
      OVERVIEW_STATS.riskRatedAssets.byRating.map((r) => r.count),
      total,
      4,
    );
    const palette: Record<string, { color: string; dot: string }> = {
      rose: { color: 'bg-rose-500 dark:bg-rose-400', dot: 'bg-rose-500' },
      amber: { color: 'bg-amber-400 dark:bg-amber-300', dot: 'bg-amber-400' },
      emerald: { color: 'bg-emerald-500 dark:bg-emerald-400', dot: 'bg-emerald-500' },
    };
    return OVERVIEW_STATS.riskRatedAssets.byRating.map((item, idx) => ({
      id: `asset-${item.rating}`,
      label: `${item.rating} 级（${item.scoreRange} 分）`,
      count: item.count,
      percent: (item.count / total) * 100,
      barWidthPct: widths[idx],
      colorClass: palette[item.tone]?.color ?? 'bg-slate-400',
      dotClass: palette[item.tone]?.dot ?? 'bg-slate-400',
    }));
  }, []);

  const vulnSegments: KpiProgressSegment[] = useMemo(() => {
    const total = OVERVIEW_STATS.vulnTotal;
    const widths = computeVisualBarWidths(
      OVERVIEW_STATS.vulnByLevel.map((v) => v.count),
      total,
      4,
    );
    const metaMap: Record<string, { label: string; color: string; dot: string }> = {
      'key-vuln': { label: '关键漏洞', color: 'bg-rose-600 dark:bg-rose-500', dot: 'bg-rose-600' },
      urgent: { label: '紧急', color: 'bg-orange-500 dark:bg-orange-400', dot: 'bg-orange-500' },
      high: { label: '高危', color: 'bg-amber-500 dark:bg-amber-400', dot: 'bg-amber-500' },
      medium: { label: '中危', color: 'bg-violet-500 dark:bg-violet-400', dot: 'bg-violet-500' },
      low: { label: '低危', color: 'bg-slate-400 dark:bg-slate-400/80', dot: 'bg-slate-400' },
    };
    return OVERVIEW_STATS.vulnByLevel.map((item, idx) => {
      const m = metaMap[item.level];
      return {
        id: `vuln-${item.level}`,
        label: m.label,
        count: item.count,
        percent: (item.count / total) * 100,
        barWidthPct: widths[idx],
        colorClass: m.color,
        dotClass: m.dot,
      };
    });
  }, []);

  const agentSegments: KpiProgressSegment[] = useMemo(() => {
    const totalAssets = OVERVIEW_STATS.riskRatedAssets.total;
    const widths = computeVisualBarWidths(
      [OVERVIEW_STATS.agentOnline, OVERVIEW_STATS.agentOffline],
      totalAssets,
      3.5,
    );
    return [
      {
        id: 'agent-online',
        label: '在线 Agent',
        count: OVERVIEW_STATS.agentOnline,
        percent: (OVERVIEW_STATS.agentOnline / totalAssets) * 100,
        barWidthPct: widths[0],
        colorClass: 'bg-emerald-500 dark:bg-emerald-400',
        dotClass: 'bg-emerald-500',
      },
      {
        id: 'agent-offline',
        label: '离线 Agent',
        count: OVERVIEW_STATS.agentOffline,
        percent: (OVERVIEW_STATS.agentOffline / totalAssets) * 100,
        barWidthPct: widths[1],
        colorClass: 'bg-amber-500 dark:bg-amber-400',
        dotClass: 'bg-amber-500',
      },
    ];
  }, []);

  const agentUninstalledCount =
    OVERVIEW_STATS.riskRatedAssets.total - OVERVIEW_STATS.agentInstalled;

  const exposedSegments: KpiProgressSegment[] = useMemo(() => {
    const total = OVERVIEW_STATS.exposedServices;
    const widths = computeVisualBarWidths(
      [OVERVIEW_STATS.exposedPublic, OVERVIEW_STATS.exposedHighRiskPorts],
      total,
      4,
    );
    return [
      {
        id: 'exposed-public',
        label: '公网暴露服务',
        count: OVERVIEW_STATS.exposedPublic,
        percent: (OVERVIEW_STATS.exposedPublic / total) * 100,
        barWidthPct: widths[0],
        colorClass: 'bg-sky-500 dark:bg-sky-400',
        dotClass: 'bg-sky-500',
      },
      {
        id: 'exposed-high-risk',
        label: '高危端口服务',
        count: OVERVIEW_STATS.exposedHighRiskPorts,
        percent: (OVERVIEW_STATS.exposedHighRiskPorts / total) * 100,
        barWidthPct: widths[1],
        colorClass: 'bg-amber-500 dark:bg-amber-400',
        dotClass: 'bg-amber-500',
      },
    ];
  }, []);

  const internalNormalServicesCount =
    OVERVIEW_STATS.exposedServices -
    OVERVIEW_STATS.exposedPublic -
    OVERVIEW_STATS.exposedHighRiskPorts;

  const ActiveIcon = activeMeta.icon;

  return (
    <div className="flex-1 lg:min-h-0 flex flex-col gap-2 xl:gap-2.5">
      {/* ===== 1. 顶部立体磨砂玻璃指挥横幅 + 5 枚 KPI 悬浮玻璃卡 ===== */}
      <section className={`${HERO_GLASS_SHELL} px-3.5 sm:px-4 xl:px-5 py-2.5 xl:py-3 shrink-0`}>
        {/* 毛玻璃内部光线折射层 */}
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 bg-gradient-to-br from-white/78 via-slate-50/35 to-violet-100/32 dark:from-white/[0.05] dark:via-slate-800/15 dark:to-violet-500/[0.14]"
        />
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 opacity-95 dark:opacity-0"
          style={{
            background:
              'radial-gradient(ellipse 56% 74% at 14% 0%, rgba(255,255,255,0.92), transparent 65%), radial-gradient(ellipse 42% 68% at 46% 12%, rgba(139,92,246,0.15), transparent 65%)',
          }}
        />
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 hidden dark:block"
          style={{
            background:
              'radial-gradient(ellipse 56% 74% at 14% 0%, rgba(255,255,255,0.08), transparent 65%), radial-gradient(ellipse 42% 68% at 46% 12%, rgba(139,92,246,0.22), transparent 65%)',
          }}
        />
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-x-8 top-0 h-px bg-gradient-to-r from-transparent via-white to-transparent opacity-95 dark:opacity-25"
        />

        {/* 装饰性立体磨砂棱镜盾牌与折射光环（宽屏空闲区视觉锚点，自然融入玻璃背景） */}
        <div
          aria-hidden="true"
          className="pointer-events-none hidden xl:flex absolute left-[41%] 2xl:left-[44%] -top-2 items-center justify-center select-none opacity-95 dark:opacity-80"
          style={{
            maskImage:
              'radial-gradient(ellipse 85% 92% at 50% 44%, rgba(0,0,0,1) 42%, rgba(0,0,0,0.55) 74%, transparent 100%)',
            WebkitMaskImage:
              'radial-gradient(ellipse 85% 92% at 50% 44%, rgba(0,0,0,1) 42%, rgba(0,0,0,0.55) 74%, transparent 100%)',
          }}
        >
          <svg width="240" height="124" viewBox="0 0 240 124" fill="none">
            <defs>
              <radialGradient id="wbHeroAmbientGlow" cx="50%" cy="56%" r="50%">
                <stop offset="0%" stopColor="#8b5cf6" stopOpacity="0.28" />
                <stop offset="55%" stopColor="#c4b5fd" stopOpacity="0.14" />
                <stop offset="100%" stopColor="#8b5cf6" stopOpacity="0" />
              </radialGradient>
              <linearGradient id="wbCrystalShell" x1="88" y1="14" x2="154" y2="94" gradientUnits="userSpaceOnUse">
                <stop offset="0%" stopColor="#ffffff" stopOpacity="0.92" />
                <stop offset="42%" stopColor="#ddd6fe" stopOpacity="0.62" />
                <stop offset="100%" stopColor="#7c3aed" stopOpacity="0.34" />
              </linearGradient>
              <linearGradient id="wbCrystalLeftFacet" x1="86" y1="18" x2="120" y2="88" gradientUnits="userSpaceOnUse">
                <stop offset="0%" stopColor="#ffffff" stopOpacity="0.88" />
                <stop offset="100%" stopColor="#ede9fe" stopOpacity="0.22" />
              </linearGradient>
              <linearGradient id="wbCrystalRightFacet" x1="120" y1="18" x2="154" y2="88" gradientUnits="userSpaceOnUse">
                <stop offset="0%" stopColor="#c4b5fd" stopOpacity="0.46" />
                <stop offset="100%" stopColor="#6d28d9" stopOpacity="0.48" />
              </linearGradient>
              <linearGradient id="wbCrystalRim" x1="88" y1="12" x2="152" y2="92" gradientUnits="userSpaceOnUse">
                <stop offset="0%" stopColor="#ffffff" stopOpacity="0.98" />
                <stop offset="55%" stopColor="#c4b5fd" stopOpacity="0.65" />
                <stop offset="100%" stopColor="#7c3aed" stopOpacity="0.28" />
              </linearGradient>
              <linearGradient id="wbRingStrokeOuter" x1="28" y1="74" x2="212" y2="94" gradientUnits="userSpaceOnUse">
                <stop offset="0%" stopColor="#ffffff" stopOpacity="0.15" />
                <stop offset="50%" stopColor="#a78bfa" stopOpacity="0.48" />
                <stop offset="100%" stopColor="#ffffff" stopOpacity="0.15" />
              </linearGradient>
              <linearGradient id="wbRingStrokeInner" x1="56" y1="72" x2="184" y2="90" gradientUnits="userSpaceOnUse">
                <stop offset="0%" stopColor="#ffffff" stopOpacity="0.85" />
                <stop offset="50%" stopColor="#c4b5fd" stopOpacity="0.55" />
                <stop offset="100%" stopColor="#8b5cf6" stopOpacity="0.25" />
              </linearGradient>
              <filter id="wbShieldSoftBlur" x="72" y="6" width="96" height="98" filterUnits="userSpaceOnUse">
                <feDropShadow dx="0" dy="8" stdDeviation="6" floodColor="#6d28d9" floodOpacity="0.18" />
              </filter>
            </defs>

            {/* 底层柔光光晕 */}
            <ellipse cx="120" cy="78" rx="98" ry="34" fill="url(#wbHeroAmbientGlow)" />

            {/* 同心玻璃折射轨道环 */}
            <ellipse
              cx="120"
              cy="82"
              rx="88"
              ry="20"
              stroke="url(#wbRingStrokeOuter)"
              strokeWidth="1"
              strokeDasharray="3 3"
            />
            <ellipse
              cx="120"
              cy="81"
              rx="64"
              ry="14.5"
              fill="#ffffff"
              fillOpacity="0.24"
              stroke="url(#wbRingStrokeInner)"
              strokeWidth="1.1"
            />
            <ellipse
              cx="120"
              cy="80"
              rx="42"
              ry="9.5"
              fill="#ede9fe"
              fillOpacity="0.34"
              stroke="#ffffff"
              strokeOpacity="0.68"
              strokeWidth="0.9"
            />

            {/* 悬浮立体磨砂玻璃盾牌 */}
            <g filter="url(#wbShieldSoftBlur)">
              {/* 外层玻璃盾体 */}
              <path
                d="M120 14L151 25.5V48.8C151 67.6 137.8 82.6 120 89C102.2 82.6 89 67.6 89 48.8V25.5L120 14Z"
                fill="url(#wbCrystalShell)"
                stroke="url(#wbCrystalRim)"
                strokeWidth="1.2"
              />
              {/* 左侧高光折面 */}
              <path
                d="M120 16.5L91.5 27.1V48.5C91.5 65.4 103.5 79.1 120 85.4V16.5Z"
                fill="url(#wbCrystalLeftFacet)"
              />
              {/* 右侧景深折面 */}
              <path
                d="M120 16.5L148.5 27.1V48.5C148.5 65.4 136.5 79.1 120 85.4V16.5Z"
                fill="url(#wbCrystalRightFacet)"
              />
              {/* 中轴玻璃棱线 */}
              <line x1="120" y1="16.5" x2="120" y2="85.4" stroke="#ffffff" strokeOpacity="0.58" strokeWidth="0.9" />
              {/* 内部晶格核心菱形与细微光点 */}
              <path
                d="M120 35L131.5 47.5L120 60L108.5 47.5L120 35Z"
                fill="#ffffff"
                fillOpacity="0.34"
                stroke="#ffffff"
                strokeOpacity="0.82"
                strokeWidth="1"
              />
              <circle cx="120" cy="47.5" r="3" fill="#ffffff" fillOpacity="0.92" />
            </g>

            {/* 环绕微光星点 */}
            <circle cx="58" cy="54" r="1.6" fill="#a78bfa" fillOpacity="0.65" />
            <circle cx="184" cy="46" r="1.8" fill="#8b5cf6" fillOpacity="0.55" />
            <circle cx="168" cy="68" r="1.2" fill="#ffffff" fillOpacity="0.85" />
          </svg>
        </div>

        {/* 上层：标题 + 实时阻断 + 最近扫描 + 独立主扫描按钮（统一 h-8 基线对齐） */}
        <div className="relative z-10 flex flex-wrap items-center justify-between gap-2.5">
          <div className="min-w-0">
            <h1 className="text-[19px] sm:text-[21px] font-bold tracking-[-0.015em] text-slate-900 dark:text-white font-display leading-tight">
              安全运营工作台
            </h1>
            <p className="mt-1 text-[12.5px] text-slate-500 dark:text-slate-300/80 tabular-nums truncate leading-snug">
              统一风险视图 · 聚焦待办验证 {pendingActive.length} · 闭环处置漏洞 {openVulnAll.length} · 收敛暴露端口 {openPortAll.length}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* 实时阻断胶囊 */}
            <div
              role="button"
              tabIndex={0}
              onClick={() => setLiveBlockDrawerOpen(true)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  setLiveBlockDrawerOpen(true);
                }
              }}
              className="group h-8 flex items-center gap-2 px-2.5 rounded-xl bg-white/85 hover:bg-white dark:bg-slate-800/72 dark:hover:bg-slate-800/92 backdrop-blur-xl border border-white/95 dark:border-white/[0.12] ring-1 ring-slate-900/[0.04] dark:ring-white/[0.05] shadow-[inset_0_1.5px_0_rgba(255,255,255,0.98),0_6px_16px_-6px_rgba(15,23,42,0.10)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_8px_20px_-8px_rgba(0,0,0,0.55)] transition-all cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-400"
            >
              <span
                className={`w-5 h-5 rounded-lg flex items-center justify-center shrink-0 ring-1 transition-colors ${
                  !blockEnabled
                    ? 'bg-slate-100/80 text-slate-400 ring-slate-200/70 dark:bg-white/[0.06] dark:text-slate-400 dark:ring-white/10'
                    : liveBlocks.length > 0
                      ? 'bg-rose-500/10 text-rose-500 ring-rose-500/20 dark:bg-rose-500/20 dark:text-rose-300 dark:ring-rose-400/25'
                      : 'bg-emerald-500/10 text-emerald-600 ring-emerald-500/20 dark:bg-emerald-500/20 dark:text-emerald-300 dark:ring-emerald-400/25'
                }`}
              >
                <ShieldBan className="w-3 h-3" />
              </span>
              <div className="flex items-center gap-1.5 text-xs whitespace-nowrap">
                <span className="font-medium text-slate-700 dark:text-white">实时阻断</span>
                {!blockEnabled ? (
                  <span className="text-slate-400">已关闭</span>
                ) : (
                  <span className="font-mono font-semibold text-rose-600 dark:text-rose-300 tabular-nums">
                    {liveBlocks.length} 条记录
                  </span>
                )}
              </div>
              <span aria-hidden="true" className="w-px h-3.5 bg-slate-200/80 dark:bg-white/12 shrink-0" />
              <div
                className="flex items-center shrink-0"
                onClick={(e) => e.stopPropagation()}
                onKeyDown={(e) => e.stopPropagation()}
              >
                <AegisSwitch
                  size="sm"
                  checked={blockEnabled}
                  onChange={(checked) => {
                    setBlockEnabled(checked);
                    if (checked && liveBlocks.length === 0) {
                      setLiveBlocks(INITIAL_LIVE_BLOCKS);
                    }
                  }}
                />
              </div>
            </div>

            {/* 最近扫描状态胶囊 */}
            <div className="h-8 flex items-center gap-2 px-2.5 rounded-xl bg-white/85 dark:bg-slate-800/72 backdrop-blur-xl border border-white/95 dark:border-white/[0.12] ring-1 ring-slate-900/[0.04] dark:ring-white/[0.05] shadow-[inset_0_1.5px_0_rgba(255,255,255,0.98),0_6px_16px_-6px_rgba(15,23,42,0.10)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.12),0_8px_20px_-8px_rgba(0,0,0,0.55)]">
              <span
                className={`w-5 h-5 rounded-lg flex items-center justify-center shrink-0 ring-1 ${
                  isScanOverdue
                    ? 'bg-amber-500/12 text-amber-600 ring-amber-500/20 dark:bg-amber-500/20 dark:text-amber-300 dark:ring-amber-400/25'
                    : 'bg-emerald-500/12 text-emerald-600 ring-emerald-500/20 dark:bg-emerald-500/20 dark:text-emerald-300 dark:ring-emerald-400/25'
                }`}
              >
                {isScanOverdue ? (
                  <AlertTriangle className="w-3 h-3" />
                ) : (
                  <CheckCircle2 className="w-3 h-3" />
                )}
              </span>
              <div className="flex items-center gap-1.5 text-xs whitespace-nowrap">
                <span className="text-slate-500 dark:text-slate-300/80">最近扫描</span>
                <span className="font-mono tabular-nums font-medium text-slate-800 dark:text-white">
                  {lastScanAt}
                </span>
                {isScanOverdue && (
                  <span className="hidden 2xl:inline-block rounded-md bg-amber-500/[0.10] dark:bg-amber-500/20 px-1.5 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-200 tabular-nums leading-none">
                    超 {daysSinceLastScan} 天
                  </span>
                )}
              </div>
            </div>

            {/* 独立主 CTA：开始扫描 */}
            <AegisSplitButton
              variant="primary"
              primaryLabel="开始扫描"
              primaryIcon={<ScanSearch className="w-3.5 h-3.5" />}
              onPrimaryClick={() => startScan('vuln')}
              menuHeader="选择快速扫描类型"
              menuItems={[
                {
                  id: 'scan-vuln',
                  label: '漏洞专项扫描',
                  description: '自动匹配指纹与最新高危 CVE POC',
                  icon: <ShieldAlert className="w-3.5 h-3.5" />,
                  onClick: () => startScan('vuln'),
                },
                {
                  id: 'scan-asset',
                  label: '资产测绘发现',
                  description: '探测新主机、开放端口与服务指纹',
                  icon: <Server className="w-3.5 h-3.5" />,
                  onClick: () => startScan('asset'),
                },
                {
                  id: 'scan-weak',
                  label: '弱口令核查',
                  description: '排查数据库、SSH 与远程桌面弱凭证',
                  icon: <KeyRound className="w-3.5 h-3.5" />,
                  onClick: () => startScan('weakpass'),
                },
              ]}
            />

            {learningPhase === 'ended' && (
              <button
                type="button"
                onClick={() => openLearningModal(false)}
                className="h-8 flex items-center gap-1.5 px-2.5 rounded-xl bg-white/85 hover:bg-white dark:bg-slate-800/72 dark:hover:bg-slate-800/92 backdrop-blur-xl border border-white/95 dark:border-white/[0.12] ring-1 ring-slate-900/[0.04] dark:ring-white/[0.05] shadow-[inset_0_1.5px_0_rgba(255,255,255,0.98),0_6px_16px_-6px_rgba(15,23,42,0.10)] text-xs font-medium text-slate-700 dark:text-slate-200 transition-all cursor-pointer"
                title="管理基线学习范围与公网访问源列表"
              >
                <SlidersHorizontal className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300" />
                <span>学习范围</span>
                <span className="font-mono text-[11px] text-slate-400">
                  {publicAccessSources.length}/{maxPublicAccessSources}
                </span>
              </button>
            )}
          </div>
        </div>

        {/* 学习期状态提示条（仅在未开始或学习中显示；结束后不再显示「学习中」） */}
        {learningPhase !== 'ended' && (
          <div
            className={`relative z-10 mt-2 rounded-2xl border px-3.5 py-2 flex flex-wrap items-center justify-between gap-2.5 ${
              learningPhase === 'learning'
                ? 'border-violet-300/80 bg-violet-50/85 dark:border-violet-400/30 dark:bg-violet-500/12'
                : 'border-slate-200/90 bg-white/80 dark:border-white/[0.1] dark:bg-slate-900/65'
            }`}
          >
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              {learningPhase === 'learning' ? (
                <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-violet-600 text-white shrink-0">
                  <span className="w-1.5 h-1.5 rounded-full bg-white animate-pulse" />
                  学习中
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-slate-600 text-white shrink-0">
                  <Clock className="w-3 h-3" />
                  未开始学习
                </span>
              )}
              <span className="text-[12px] font-medium text-slate-900 dark:text-white">
                {learningPhase === 'learning'
                  ? '学习中，新的访问会记为正常基线（不设到期日，手动结束前不产生新资产 / 新端口 / 新源通知与基线异常）'
                  : '尚未开启基线学习期，点击开始后将自动收敛范围内正常基线'}
              </span>
              <span className="hidden xl:inline-block text-[11.5px] text-slate-500 dark:text-slate-300 font-mono tabular-nums">
                默认私网 + {assetSubnets.length} 个资产子网 + {publicAccessSources.length}/{maxPublicAccessSources} 个公网源 · 已确认基线 {confirmedBaselineCount} 条
              </span>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <AegisButton
                variant="default"
                size="table"
                leftIcon={<SlidersHorizontal className="w-3 h-3" />}
                onClick={() => openLearningModal(false)}
              >
                学习范围与公网源
              </AegisButton>
              {learningPhase === 'learning' ? (
                <AegisButton
                  variant="primary"
                  size="table"
                  leftIcon={<Square className="w-3 h-3" />}
                  onClick={() => openLearningModal(true)}
                >
                  结束学习
                </AegisButton>
              ) : (
                <AegisButton
                  variant="primary"
                  size="table"
                  leftIcon={<Play className="w-3 h-3" />}
                  onClick={() => {
                    startLearning();
                    pushToast('info', '已开启学习期', '新的访问会记为正常基线，需手动结束。');
                  }}
                >
                  开始学习
                </AegisButton>
              )}
            </div>
          </div>
        )}

        {/* 下层：4 张悬浮磨砂玻璃指标卡（含进度条语义 Tooltip 说明） */}
        <div className="relative z-10 mt-2 xl:mt-2.5 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 xl:gap-2.5">
          {/* KPI 1: 风险评级资产 */}
          <div className={KPI_GLASS_TILE}>
            <div className="flex items-center gap-2 xl:gap-2.5">
              <span className="w-7 h-7 xl:w-8 xl:h-8 rounded-xl bg-rose-500/10 dark:bg-rose-500/20 border border-rose-500/20 dark:border-rose-400/25 text-rose-600 dark:text-rose-300 flex items-center justify-center shrink-0">
                <ShieldAlert className="w-4 h-4" />
              </span>
              <div className="min-w-0 flex-1">
                <span className="text-xs text-slate-500 dark:text-slate-300/80 block truncate leading-tight">
                  风险评级资产
                </span>
                <div className="mt-1 flex items-baseline justify-between gap-1.5 min-w-0">
                  <p className="text-[17px] xl:text-[20px] font-semibold font-mono tabular-nums tracking-[-0.02em] text-slate-900 dark:text-white leading-none shrink-0">
                    {OVERVIEW_STATS.riskRatedAssets.total.toLocaleString()}
                  </p>
                  <span className="text-[10.5px] xl:text-[11px] font-mono tabular-nums font-medium truncate min-w-0">
                    <span className="text-rose-600 dark:text-rose-400">
                      A {OVERVIEW_STATS.riskRatedAssets.byRating[0].count}
                    </span>
                    <span className="text-slate-300 dark:text-slate-600 mx-1">·</span>
                    <span className="text-amber-600 dark:text-amber-300">
                      B {OVERVIEW_STATS.riskRatedAssets.byRating[1].count}
                    </span>
                    <span className="text-slate-300 dark:text-slate-600 mx-1">·</span>
                    <span className="text-emerald-600 dark:text-emerald-400">
                      C {OVERVIEW_STATS.riskRatedAssets.byRating[2].count}
                    </span>
                  </span>
                </div>
              </div>
            </div>
            <KpiProgressBar
              tooltipTitle="资产风险评级分布"
              tooltipSubtitle="进度条代表资产按风险分数评级 A（> 500）、B（100 ~ 500）、C（< 100）的占比"
              totalLabel={`共 ${OVERVIEW_STATS.riskRatedAssets.total.toLocaleString()} 台`}
              segments={assetSegments}
            />
          </div>

          {/* KPI 2: 漏洞总数 */}
          <div className={KPI_GLASS_TILE}>
            <div className="flex items-center gap-2 xl:gap-2.5">
              <span className="w-7 h-7 xl:w-8 xl:h-8 rounded-xl bg-violet-500/10 dark:bg-violet-500/20 border border-violet-500/20 dark:border-violet-400/25 text-violet-600 dark:text-violet-300 flex items-center justify-center shrink-0">
                <FileWarning className="w-4 h-4" />
              </span>
              <div className="min-w-0 flex-1">
                <span className="text-xs text-slate-500 dark:text-slate-300/80 block truncate leading-tight">
                  漏洞总数
                </span>
                <div className="mt-1 flex items-baseline justify-between gap-2 min-w-0">
                  <p className="text-[17px] xl:text-[20px] font-semibold font-mono tabular-nums tracking-[-0.02em] text-slate-900 dark:text-white leading-none shrink-0">
                    {OVERVIEW_STATS.vulnTotal.toLocaleString()}
                  </p>
                  <span className="text-[11px] font-mono tabular-nums text-rose-600 dark:text-rose-400 font-semibold truncate min-w-0">
                    关键漏洞 {OVERVIEW_STATS.vulnByLevel[0].count}
                  </span>
                </div>
              </div>
            </div>
            <KpiProgressBar
              tooltipTitle="漏洞严重等级分布"
              tooltipSubtitle="进度条代表全量漏洞按关键漏洞、紧急、高危、中危、低危的占比构成"
              totalLabel={`共 ${OVERVIEW_STATS.vulnTotal.toLocaleString()} 个`}
              segments={vulnSegments}
            />
          </div>

          {/* KPI 3: 已装 Agent */}
          <div className={KPI_GLASS_TILE}>
            <div className="flex items-center gap-2 xl:gap-2.5">
              <span className="w-7 h-7 xl:w-8 xl:h-8 rounded-xl bg-emerald-500/10 dark:bg-emerald-500/20 border border-emerald-500/20 dark:border-emerald-400/25 text-emerald-600 dark:text-emerald-300 flex items-center justify-center shrink-0">
                <Cpu className="w-4 h-4" />
              </span>
              <div className="min-w-0 flex-1">
                <span className="text-xs text-slate-500 dark:text-slate-300/80 block truncate leading-tight">
                  已装 Agent
                </span>
                <div className="mt-1 flex items-baseline justify-between gap-2 min-w-0">
                  <p className="text-[17px] xl:text-[20px] font-semibold font-mono tabular-nums tracking-[-0.02em] text-slate-900 dark:text-white leading-none shrink-0">
                    {OVERVIEW_STATS.agentInstalled.toLocaleString()}
                  </p>
                  <span className="text-[11px] font-mono tabular-nums text-emerald-600 dark:text-emerald-300 font-medium truncate min-w-0">
                    在线率 {agentOnlinePct}%
                  </span>
                </div>
              </div>
            </div>
            <KpiProgressBar
              tooltipTitle="Agent 纳管与在线状态"
              tooltipSubtitle="进度条代表全部 1,286 台资产中已安装 Agent 的在线与离线占比"
              totalLabel={`覆盖 ${OVERVIEW_STATS.agentCoverage}%`}
              segments={agentSegments}
              remainderInfo={{
                label: '未安装 Agent 资产',
                count: agentUninstalledCount,
                percent: (agentUninstalledCount / OVERVIEW_STATS.riskRatedAssets.total) * 100,
              }}
            />
          </div>

          {/* KPI 4: 暴露服务 */}
          <div className={KPI_GLASS_TILE}>
            <div className="flex items-center gap-2 xl:gap-2.5">
              <span className="w-7 h-7 xl:w-8 xl:h-8 rounded-xl bg-sky-500/10 dark:bg-sky-500/20 border border-sky-500/20 dark:border-sky-400/25 text-sky-600 dark:text-sky-300 flex items-center justify-center shrink-0">
                <Globe className="w-4 h-4" />
              </span>
              <div className="min-w-0 flex-1">
                <span className="text-xs text-slate-500 dark:text-slate-300/80 block truncate leading-tight">
                  暴露服务
                </span>
                <div className="mt-1 flex items-baseline justify-between gap-2 min-w-0">
                  <p className="text-[17px] xl:text-[20px] font-semibold font-mono tabular-nums tracking-[-0.02em] text-slate-900 dark:text-white leading-none shrink-0">
                    {OVERVIEW_STATS.exposedServices.toLocaleString()}
                  </p>
                  <span className="text-[11px] font-mono tabular-nums text-slate-600 dark:text-slate-300 font-medium truncate min-w-0">
                    公网暴露 {OVERVIEW_STATS.exposedPublic} · 高危端口 {OVERVIEW_STATS.exposedHighRiskPorts}
                  </span>
                </div>
              </div>
            </div>
            <KpiProgressBar
              tooltipTitle="暴露服务与高危端口分布"
              tooltipSubtitle="进度条代表全部暴露服务中公网暴露与高危端口服务的风险占比"
              totalLabel={`共 ${OVERVIEW_STATS.exposedServices.toLocaleString()} 个`}
              segments={exposedSegments}
              remainderInfo={{
                label: '内网常规端口服务',
                count: internalNormalServicesCount,
                percent: (internalNormalServicesCount / OVERVIEW_STATS.exposedServices) * 100,
              }}
            />
          </div>
        </div>
      </section>

      {/* ===== 2. 8 维水平聚焦导航条（lg+ 单行自适应，杜绝溢出） ===== */}
      <section className="grid grid-cols-2 sm:grid-cols-4 lg:flex lg:items-center gap-1.5 xl:gap-2 shrink-0">
        {moduleTiles.map((tile) => {
          const Icon = tile.icon;
          const active = activeQueue === tile.id;
          return (
            <button
              key={tile.id}
              type="button"
              onClick={() => handleSelectTile(tile.id)}
              className={`group lg:flex-auto min-w-0 text-left rounded-2xl px-2.5 xl:px-3 py-1.5 xl:py-2 backdrop-blur-xl transition-all flex items-center justify-between gap-1.5 xl:gap-2 whitespace-nowrap ${
                active
                  ? 'bg-gradient-to-b from-violet-500 via-violet-600 to-purple-700 text-white border border-violet-500/40 shadow-[inset_0_1px_0_rgba(255,255,255,0.34),0_8px_18px_-6px_rgba(124,58,237,0.48)]'
                  : 'bg-white/78 dark:bg-[#172136]/82 border border-white/95 dark:border-white/[0.08] ring-1 ring-slate-900/[0.03] dark:ring-white/[0.04] shadow-[inset_0_1px_0_rgba(255,255,255,0.9),0_4px_12px_-6px_rgba(15,23,42,0.06)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.07),0_6px_16px_-8px_rgba(0,0,0,0.52)] hover:bg-white dark:hover:bg-[#1D2942] hover:border-violet-300/75 dark:hover:border-violet-400/40'
              }`}
            >
              <div className="flex items-center gap-1.5 min-w-0">
                <Icon
                  className={`w-3.5 h-3.5 shrink-0 transition-colors ${
                    active
                      ? 'text-white'
                      : 'text-slate-500 dark:text-slate-400 group-hover:text-violet-600 dark:group-hover:text-violet-300'
                  }`}
                />
                <span
                  className={`text-[12px] xl:text-[12.5px] font-medium truncate ${
                    active ? 'text-white font-semibold' : 'text-slate-700 dark:text-slate-200'
                  }`}
                >
                  {tile.label}
                </span>
              </div>
              <span
                className={`px-1.5 py-0.5 rounded-md font-mono text-[11px] font-semibold tabular-nums shrink-0 leading-none ${
                  active
                    ? 'bg-white/20 text-white'
                    : 'bg-slate-100/90 dark:bg-white/[0.07] text-slate-600 dark:text-slate-300'
                }`}
              >
                {tile.count}
              </span>
            </button>
          );
        })}
      </section>

      {/* ===== 3. 主体双栏工作台（一屏自适应等高锁定，零纵向滚动条与零卡片溢出） ===== */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-2 xl:gap-2.5 flex-1 lg:min-h-0 items-stretch">
        {/* 左侧主操作区（8 列） */}
        <div className="lg:col-span-8 flex flex-col gap-2 xl:gap-2.5 min-w-0 lg:min-h-0">
          {/* 3A. 重点待办聚焦卡 */}
          <section className={`${PANEL_GLASS_SHELL} p-3 xl:p-3.5 shrink-0`}>
            <span
              aria-hidden="true"
              className="pointer-events-none absolute inset-x-8 top-0 h-px bg-gradient-to-r from-transparent via-white to-transparent opacity-95 dark:opacity-20"
            />
            <div className="relative z-10 flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-200/70 dark:border-white/[0.06]">
              <div className="flex items-center gap-2 min-w-0">
                <span className="inline-flex h-7 w-7 items-center justify-center rounded-xl shrink-0 bg-violet-500/12 dark:bg-violet-500/20 border border-violet-500/20 dark:border-violet-400/25 text-violet-700 dark:text-violet-300">
                  <ActiveIcon className="w-3.5 h-3.5" />
                </span>
                <div className="min-w-0 flex flex-wrap items-baseline gap-x-2">
                  <h2 className="text-[14.5px] xl:text-[15px] font-semibold tracking-[-0.01em] text-slate-900 dark:text-white font-display">
                    {activeMeta.label}（重点待办）
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400 truncate hidden sm:block">
                    {activeMeta.hint}
                  </p>
                </div>
              </div>

              {activeItemsList.length > 0 && (
                <div className="inline-flex items-center gap-1 rounded-full bg-white/85 dark:bg-slate-950/50 border border-slate-200/85 dark:border-white/[0.09] p-0.5 shrink-0">
                  <button
                    type="button"
                    disabled={activeItemsList.length <= 1}
                    onClick={() => stepFocus(-1)}
                    aria-label="上一条重点待办"
                    className="h-6 w-6 inline-flex items-center justify-center rounded-full text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/[0.08] disabled:opacity-35 disabled:pointer-events-none transition-colors"
                  >
                    <ChevronLeft className="w-3.5 h-3.5" />
                  </button>
                  <span className="px-1.5 text-xs font-mono tabular-nums text-slate-600 dark:text-slate-300">
                    {focusedIndex + 1} / {activeItemsList.length}
                  </span>
                  <button
                    type="button"
                    disabled={activeItemsList.length <= 1}
                    onClick={() => stepFocus(1)}
                    aria-label="下一条重点待办"
                    className="h-6 w-6 inline-flex items-center justify-center rounded-full text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/[0.08] disabled:opacity-35 disabled:pointer-events-none transition-colors"
                  >
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}
            </div>

            {spotlightModel ? (
              <div className="relative z-10 mt-2.5 grid grid-cols-1 md:grid-cols-12 gap-2.5 xl:gap-3 items-stretch">
                {/* 左侧：3D 磨砂玻璃立体底座台 + 标题 + 说明 + 主操作 */}
                <div className="md:col-span-5 min-w-0 overflow-hidden rounded-2xl bg-gradient-to-br from-[#F6F1FF]/95 via-white/86 to-[#ECE4FF]/72 dark:from-[#261D49]/85 dark:via-[#192338]/90 dark:to-[#151D30]/95 border border-violet-200/75 dark:border-violet-400/25 shadow-[inset_0_1px_0_rgba(255,255,255,0.95)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.08)] p-3 xl:p-3.5 flex items-stretch gap-3">
                  {/* 3D 等距磨砂底座 + 悬浮图标块 */}
                  <div className="relative w-[64px] 2xl:w-[72px] shrink-0 hidden xl:flex flex-col items-center justify-center select-none">
                    <div
                      aria-hidden="true"
                      className="absolute inset-x-1 bottom-2.5 h-8 rounded-full bg-violet-500/24 dark:bg-violet-500/35 blur-md"
                    />
                    <div className="relative flex flex-col items-center">
                      <div className="relative z-10 w-12 h-12 rounded-2xl bg-gradient-to-br from-violet-400 via-violet-600 to-purple-700 border border-white/65 shadow-[inset_0_1.5px_1px_rgba(255,255,255,0.72),0_12px_22px_-6px_rgba(109,40,217,0.55)] flex items-center justify-center text-white -rotate-6">
                        <ActiveIcon className="w-5 h-5 rotate-6" />
                      </div>
                      <div className="-mt-2 w-14 h-4 rounded-xl bg-white/88 dark:bg-slate-800/85 border border-white dark:border-white/15 shadow-[inset_0_1px_0_rgba(255,255,255,0.98),0_6px_14px_-4px_rgba(124,58,237,0.28)] backdrop-blur-md" />
                      <div className="-mt-2.5 w-[64px] h-3.5 rounded-xl bg-violet-100/80 dark:bg-violet-500/18 border border-white/85 dark:border-violet-400/20" />
                    </div>
                  </div>

                  {/* 右侧内容与操作 */}
                  <div className="min-w-0 flex-1 flex flex-col justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-1.5 text-xs">
                        {spotlightModel.severityNode}
                        <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                        <span className="font-mono tabular-nums font-medium text-violet-700 dark:text-violet-300 truncate">
                          {spotlightModel.kicker}
                        </span>
                      </div>
                      <h3
                        className={`mt-1 text-[15px] xl:text-[15.5px] font-semibold font-display leading-[1.35] tracking-[-0.01em] line-clamp-2 ${
                          spotlightModel.titleMuted
                            ? 'text-slate-400 dark:text-slate-500 italic font-normal'
                            : 'text-slate-900 dark:text-white'
                        }`}
                      >
                        {spotlightModel.title}
                      </h3>
                      <p className="mt-1 text-[12px] xl:text-[12.5px] text-slate-600 dark:text-slate-300 leading-[1.48] line-clamp-2">
                        {spotlightModel.summary}
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 pt-0.5">
                      {spotlightModel.primaryAction && (
                        <AegisButton
                          variant="primary"
                          size="default"
                          leftIcon={spotlightModel.primaryAction.icon}
                          disabled={spotlightModel.primaryAction.disabled}
                          onClick={spotlightModel.primaryAction.onClick}
                        >
                          {spotlightModel.primaryAction.label}
                        </AegisButton>
                      )}
                      {spotlightModel.secondaryAction && (
                        <AegisButton
                          variant="default"
                          size="default"
                          leftIcon={spotlightModel.secondaryAction.icon}
                          disabled={spotlightModel.secondaryAction.disabled}
                          onClick={spotlightModel.secondaryAction.onClick}
                        >
                          {spotlightModel.secondaryAction.label}
                        </AegisButton>
                      )}
                    </div>
                  </div>
                </div>

                {/* 中间：4 行带图标结构化规格列表（图标顶部对齐首行） */}
                <div className="md:col-span-4 min-w-0 overflow-hidden rounded-2xl bg-white/74 dark:bg-slate-950/44 border border-slate-200/75 dark:border-white/[0.07] divide-y divide-slate-200/65 dark:divide-white/[0.06] px-3 xl:px-3.5 py-0.5 flex flex-col justify-center">
                  {spotlightModel.specs.map((spec) => (
                    <div
                      key={spec.label}
                      className="py-[5.5px] xl:py-[6.5px] flex items-start justify-between gap-2.5 min-w-0"
                    >
                      <span className="text-xs text-slate-400 dark:text-slate-400 shrink-0 leading-[1.35] whitespace-nowrap">
                        {spec.label}
                      </span>
                      <div className="min-w-0 flex items-start justify-end gap-1.5 text-right">
                        {spec.icon && (
                          <span className="shrink-0 mt-[1px]">{spec.icon}</span>
                        )}
                        <div className="min-w-0">
                          <span
                            className={`block text-[12px] xl:text-[12.5px] font-medium truncate leading-[1.35] ${
                              spec.mono ? 'font-mono tabular-nums' : ''
                            } ${spec.toneClass || 'text-slate-800 dark:text-slate-100'}`}
                          >
                            {spec.value}
                          </span>
                          {spec.subValue && (
                            <span className="block mt-0.5 text-[11px] text-slate-400 dark:text-slate-400 truncate leading-tight">
                              {spec.subValue}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>
                  ))}
                </div>

                {/* 右侧：1-2-3 处置建议步骤框 */}
                <div className="md:col-span-3 min-w-0 overflow-hidden rounded-2xl bg-[#F8F5FF]/90 dark:bg-[#1E1B3A]/72 border border-violet-200/70 dark:border-violet-400/20 p-3 xl:p-3.5 flex flex-col justify-between gap-1.5">
                  <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-violet-900 dark:text-violet-100 shrink-0">
                    <Sparkles className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300 shrink-0" />
                    <span>处置建议</span>
                  </div>
                  <ol className="space-y-1.5 flex-1 flex flex-col justify-center">
                    {spotlightModel.adviceSteps.map((stepText, idx) => (
                      <li key={idx} className="flex items-start gap-2 text-xs text-slate-600 dark:text-slate-300 leading-[1.4]">
                        <span className="mt-0.5 w-[17px] h-[17px] rounded-full bg-violet-600/12 dark:bg-violet-400/25 text-violet-700 dark:text-violet-200 font-mono text-[10px] font-semibold flex items-center justify-center shrink-0">
                          {idx + 1}
                        </span>
                        <span className="min-w-0 break-words">{stepText}</span>
                      </li>
                    ))}
                  </ol>
                </div>
              </div>
            ) : (
              <div className="relative z-10 py-8 flex flex-col items-center justify-center text-center">
                <ShieldCheck className="w-8 h-8 text-slate-300 dark:text-slate-600 mb-1.5" />
                <p className="text-[13px] text-slate-500 dark:text-slate-400">
                  当前筛选条件下暂无焦点待办
                </p>
                {(queueSearch || quickFilterOnly || riskFilter !== 'all') && (
                  <button
                    type="button"
                    onClick={() => {
                      setQueueSearch('');
                      setRiskFilter('all');
                      setQuickFilterOnly(false);
                      setCurrentPage(1);
                    }}
                    className="mt-1.5 text-xs text-violet-600 dark:text-violet-400 hover:underline"
                  >
                    重置筛选条件
                  </button>
                )}
              </div>
            )}
          </section>

          {/* 3B. 队列详情列表（高度自适应动态分页，永不溢出与裁剪） */}
          <section className={`${PANEL_GLASS_SHELL} p-3 xl:p-3.5 flex-1 lg:min-h-0 flex flex-col justify-between gap-2`}>
            <span
              aria-hidden="true"
              className="pointer-events-none absolute inset-x-8 top-0 h-px bg-gradient-to-r from-transparent via-white to-transparent opacity-95 dark:opacity-20"
            />
            <div className="relative z-10 flex-1 lg:min-h-0 flex flex-col gap-2 min-w-0">
              <div className="flex flex-wrap items-center justify-between gap-2 shrink-0">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="inline-flex h-7 w-7 items-center justify-center rounded-xl bg-violet-500/10 dark:bg-violet-500/20 border border-violet-500/20 dark:border-violet-400/25 text-violet-700 dark:text-violet-300 shrink-0">
                    <ActiveIcon className="w-3.5 h-3.5" />
                  </span>
                  <h2 className="text-[14.5px] xl:text-[15px] font-semibold tracking-[-0.01em] text-slate-900 dark:text-white font-display">
                    {activeMeta.label}列表
                  </h2>
                  <span className="font-mono tabular-nums text-xs text-slate-400">
                    {totalFilteredCount} 项
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-2 w-full sm:w-auto">
                  <div className="relative flex-1 sm:flex-none min-w-[150px]">
                    <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <input
                      type="text"
                      value={queueSearch}
                      onChange={(e) => {
                        setQueueSearch(e.target.value);
                        setCurrentPage(1);
                      }}
                      placeholder={activeMeta.searchPlaceholder}
                      className="h-8 w-full sm:w-48 xl:w-56 pl-8 pr-3 rounded-xl bg-white/90 dark:bg-slate-950/55 border border-slate-200/85 dark:border-white/[0.10] text-[12.5px] text-slate-800 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:border-violet-400 dark:focus:border-violet-400/70"
                    />
                  </div>

                  <div className="w-[112px] xl:w-[116px] shrink-0">
                    <AegisSelect
                      value={riskFilter}
                      onChange={(val) => {
                        setRiskFilter(val as RiskTierFilter);
                        setCurrentPage(1);
                      }}
                      options={RISK_FILTER_OPTIONS}
                      active={riskFilter !== 'all'}
                    />
                  </div>

                  <button
                    type="button"
                    onClick={() => {
                      setQuickFilterOnly((v) => !v);
                      setCurrentPage(1);
                    }}
                    className={`h-8 px-2.5 xl:px-3 rounded-xl text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                      quickFilterOnly
                        ? 'bg-violet-600 text-white shadow-xs'
                        : 'bg-white/90 dark:bg-slate-950/55 border border-slate-200/85 dark:border-white/[0.10] text-slate-600 dark:text-slate-300 hover:border-violet-300/70 dark:hover:border-violet-400/45 hover:bg-white dark:hover:bg-[#1D2942] dark:hover:text-white'
                    }`}
                  >
                    {activeMeta.quickFilterLabel}
                  </button>
                </div>
              </div>

              {selectedRowKeys.length > 0 && (
                <div className="flex items-center justify-between gap-3 px-3 py-1 rounded-xl bg-violet-500/[0.08] dark:bg-violet-500/[0.16] border border-violet-400/35 text-xs shrink-0">
                  <span className="font-medium text-violet-900 dark:text-violet-100 tabular-nums">
                    已选择 <strong className="font-mono">{selectedRowKeys.length}</strong> 项待办记录
                  </span>
                  <div className="flex items-center gap-2">
                    <AegisButton
                      variant="ghost"
                      size="table"
                      onClick={() => setSelectedRowKeys([])}
                    >
                      取消选择
                    </AegisButton>
                    <AegisButton
                      variant="primary"
                      size="table"
                      onClick={handleBatchAction}
                    >
                      {activeQueue === 'pending-verify'
                        ? '批量入库'
                        : activeQueue === 'policy-blocks'
                          ? '批量加白'
                          : '批量通知改密'}
                    </AegisButton>
                  </div>
                </div>
              )}

              <div ref={tableSlotRef} className="flex-1 lg:min-h-0 flex flex-col min-w-0 overflow-hidden">
                {renderQueueTable()}
              </div>
            </div>

            {totalFilteredCount > 0 && (
              <div className="relative z-10 shrink-0 pt-1 border-t border-slate-200/55 dark:border-white/[0.05]">
                <AegisPagination
                  variant="minimal"
                  currentPage={safePage}
                  totalPages={totalPages}
                  totalItems={totalFilteredCount}
                  onPageChange={(p) => setCurrentPage(p)}
                />
              </div>
            )}
          </section>
        </div>

        {/* 右侧态势分析栈（4 列，自动拉齐底部边缘） */}
        <aside className="lg:col-span-4 min-w-0 lg:min-h-0">
          <WorkbenchAnalyticsRail {...analyticsRailProps} />
        </aside>
      </div>

      {/* 实时阻断详情抽屉 */}
      <AegisDrawer
        open={liveBlockDrawerOpen}
        onClose={() => setLiveBlockDrawerOpen(false)}
        size="md"
        title="实时阻断记录"
        subtitle={
          blockEnabled
            ? `实时拦截监听运行中 · 当前共 ${liveBlocks.length} 条五元组阻断记录`
            : '实时拦截开关已关闭 · 以下为历史保留记录'
        }
        footerLeft={
          <div className="flex items-center gap-2">
            <span className="text-xs text-slate-500 dark:text-slate-400">阻断开关</span>
            <AegisSwitch
              size="sm"
              checked={blockEnabled}
              onChange={(checked) => {
                setBlockEnabled(checked);
                if (checked && liveBlocks.length === 0) {
                  setLiveBlocks(INITIAL_LIVE_BLOCKS);
                }
              }}
            />
          </div>
        }
        footer={
          <>
            <AegisButton
              variant="ghost"
              onClick={() => setLiveBlocks([])}
              disabled={liveBlocks.length === 0}
            >
              清空列表
            </AegisButton>
            <AegisButton variant="primary" onClick={() => setLiveBlockDrawerOpen(false)}>
              关闭
            </AegisButton>
          </>
        }
      >
        <div className="space-y-3">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={liveBlockSearch}
              onChange={(e) => setLiveBlockSearch(e.target.value)}
              placeholder="按源/目的 IP、端口或阻断原因筛选..."
              className="w-full h-9 pl-9 pr-3 rounded-xl bg-slate-100/80 dark:bg-slate-900/60 text-xs text-slate-800 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-violet-500/30"
            />
          </div>

          {liveBlocks.filter((b) =>
            !liveBlockSearch.trim()
              ? true
              : `${b.srcIp}:${b.srcPort} ${b.dstIp}:${b.dstPort} ${b.protocol} ${b.reason}`
                  .toLowerCase()
                  .includes(liveBlockSearch.trim().toLowerCase()),
          ).length === 0 ? (
            <div className="py-12 text-center text-[13px] text-slate-400">
              {blockEnabled ? '暂无匹配的阻断记录' : '实时阻断已关闭，暂无阻断记录'}
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-2">
              {liveBlocks
                .filter((b) =>
                  !liveBlockSearch.trim()
                    ? true
                    : `${b.srcIp}:${b.srcPort} ${b.dstIp}:${b.dstPort} ${b.protocol} ${b.reason}`
                        .toLowerCase()
                        .includes(liveBlockSearch.trim().toLowerCase()),
                )
                .map((row) => (
                  <div
                    key={row.id}
                    className="flex items-center justify-between gap-3 px-3.5 py-2.5 rounded-xl bg-slate-50/80 dark:bg-slate-900/50 ring-1 ring-slate-900/[0.04] dark:ring-white/[0.06]"
                  >
                    <div className="min-w-0">
                      <p className="text-xs font-mono tabular-nums text-slate-800 dark:text-slate-100 truncate">
                        {row.srcIp}:{row.srcPort}
                        <span className="text-slate-400 mx-1.5">→</span>
                        {row.dstIp}:{row.dstPort}
                      </p>
                      <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400 truncate">
                        {row.protocol} · {row.reason}
                      </p>
                    </div>
                    <span className="shrink-0 text-[11px] font-mono tabular-nums text-rose-600 dark:text-rose-400">
                      {row.blockedAt}
                    </span>
                  </div>
                ))}
            </div>
          )}
        </div>
      </AegisDrawer>

      <AccessAnalyzeModal
        open={analyzeOpen}
        graph={analyzeGraph}
        onClose={() => {
          setAnalyzeOpen(false);
          setAnalyzeGraph(null);
        }}
      />

      <PortConvergeModal
        open={convergeOpen}
        targetId={convergeTargetId}
        onClose={() => {
          setConvergeOpen(false);
          setConvergeTargetId(null);
        }}
        onDeployed={(message) => pushToast('success', message)}
        onBlocked={(message, description) => pushToast('warning', message, description)}
      />

      <SourceEgressAnalyzeModal
        open={Boolean(sourceEgressRow)}
        srcIp={sourceEgressRow?.srcIp ?? null}
        seed={
          sourceEgressRow
            ? { dstIp: sourceEgressRow.dstIp, dstPort: sourceEgressRow.dstPort }
            : null
        }
        policyName={sourceEgressRow?.policyName}
        onClose={() => setSourceEgressRow(null)}
      />

      <AssetIngestModal
        open={ingestOpen}
        target={ingestTarget}
        onClose={() => {
          setIngestOpen(false);
          setIngestTarget(null);
        }}
        onFinished={(message) => pushToast('success', message)}
      />

      <ScanTaskModals
        detailTask={null}
        onCloseDetail={() => {}}
        activeResultSubId={null}
        onBackToLogs={() => {}}
        onStartTask={() => {}}
        renderTaskDetailContent={() => null}
        createOpen={scanCreateOpen}
        onCloseCreate={() => setScanCreateOpen(false)}
        createTaskType={createTaskType}
        onCreateTaskTypeChange={(tab) => {
          setCreateTaskType(tab);
          applyCreateTypeDefaults(tab);
        }}
        createCategory={createCategory}
        newTaskName={newTaskName}
        setNewTaskName={setNewTaskName}
        newTaskTarget={newTaskTarget}
        setNewTaskTarget={setNewTaskTarget}
        newTaskPorts={newTaskPorts}
        setNewTaskPorts={setNewTaskPorts}
        newTaskMode={newTaskMode}
        setNewTaskMode={setNewTaskMode}
        onCreateTask={handleCreateScanTask}
        deleteTarget={null}
        onCloseDelete={() => {}}
        onConfirmDelete={() => {}}
      />

      <VulnRuleDeployModal
        open={ruleDeployOpen}
        vuln={ruleDeployVuln}
        onClose={() => {
          setRuleDeployOpen(false);
          setRuleDeployVuln(null);
        }}
        onDeploy={({ vuln, ruleName, action }) => {
          setDeployedVulnRules((prev) => ({ ...prev, [vuln.id]: action }));
          pushToast(
            'success',
            `已下发规则（${action === 'reject' ? '阻断' : '告警'}）`,
            ruleName,
          );
        }}
      />

      <LearningScopeModal
        open={learningModalOpen}
        onClose={() => setLearningModalOpen(false)}
        initialConfirmEnd={learningConfirmEnd}
        onPhaseChanged={(msg) => pushToast('success', '学习期状态已更新', msg)}
      />

      <AegisToastViewport
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
