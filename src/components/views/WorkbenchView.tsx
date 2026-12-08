import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  BellRing,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Database,
  FileWarning,
  FlaskConical,
  Globe,
  KeyRound,
  Radar,
  ScanSearch,
  Search,
  Server,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
} from 'lucide-react';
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
  LATEST_VULN_INTEL,
  LatestVulnIntel,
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
} from '../../data/workbenchData';
import { useRiskDiscovery } from '../../context/RiskDiscoveryContext';
import { ScanScheduleMode, ScanTabType, ScanTaskRecord } from '../../types/aegis';
import { VulnLevelText } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisDrawer,
  AegisSwitch,
  AegisToastItem,
  AegisToastTone,
  AegisToastViewport,
} from '../ui';
import type { IngestTarget } from '../../data/assetIngestData';
import { AccessAnalyzeModal } from './workbench/AccessAnalyzeModal';
import { AssetIngestModal } from './workbench/AssetIngestModal';
import { PortConvergeModal } from './workbench/PortConvergeModal';
import { SourceEgressAnalyzeModal } from './workbench/SourceEgressAnalyzeModal';
import { VulnRuleDeployModal } from './workbench/VulnRuleDeployModal';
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

type QueueGroup = 'daily' | 'governance';

type DiscoveryEntry =
  | { kind: 'asset'; id: string; raw: NewAssetItem; searchText: string }
  | { kind: 'service'; id: string; raw: NewServiceItem; searchText: string };

interface CardSlotMeta {
  isHero: boolean;
}

interface QueueInsight {
  headline: string;
  primaryLabel: string;
  primaryValue: string;
  secondaryLabel: string;
  secondaryValue: string;
  ratioPct: number;
  ratioCaption: string;
}

const PAGE_SIZE = 7;

function parseDateTimeSafe(dateStr: string): number {
  const normalized = dateStr.replace(' ', 'T');
  const ts = Date.parse(normalized);
  return Number.isNaN(ts) ? Date.now() : ts;
}

function calcDaysSince(dateStr: string): number {
  const diffMs = Math.max(0, Date.now() - parseDateTimeSafe(dateStr));
  return Math.floor(diffMs / 86_400_000);
}

function CardHeadline({
  kicker,
  title,
  emptyTitleText = '名称未知',
  isHero,
  badgeText,
}: {
  kicker: string;
  title?: string;
  emptyTitleText?: string;
  isHero: boolean;
  badgeText?: string;
}) {
  const hasTitle = Boolean(title?.trim());
  return (
    <div className="min-w-0">
      <div className="flex items-center gap-2 min-w-0">
        {badgeText && (
          <span className="shrink-0 rounded-md bg-violet-500/10 dark:bg-violet-400/20 border border-violet-500/20 dark:border-violet-400/30 px-1.5 py-0.5 text-[10px] font-semibold text-violet-700 dark:text-violet-200">
            {badgeText}
          </span>
        )}
        <span
          className={`font-mono tabular-nums text-[11px] font-medium truncate ${
            isHero ? 'text-violet-700 dark:text-violet-300' : 'text-slate-500 dark:text-slate-400'
          }`}
        >
          {kicker}
        </span>
      </div>
      <h3
        className={`mt-1 font-display font-semibold tracking-tight ${
          isHero ? 'text-[16px] leading-snug line-clamp-1' : 'text-[14px] leading-snug truncate'
        } ${hasTitle ? 'text-slate-900 dark:text-white' : 'text-slate-400 dark:text-slate-500 italic font-normal'}`}
      >
        {hasTitle ? title : emptyTitleText}
      </h3>
    </div>
  );
}

export function WorkbenchView() {
  const { pendingVerifyVulns, setPendingVerifyVulns, setScanTasks } = useRiskDiscovery();
  const { addWhitelistIp, whitelist } = useThreatEngine();
  const whitelistSet = useMemo(() => new Set(whitelist.map((w) => w.ip)), [whitelist]);

  const [activeQueue, setActiveQueue] = useState<QueueId>('pending-verify');
  const [queueSearch, setQueueSearch] = useState('');
  const [quickFilterOnly, setQuickFilterOnly] = useState(false);
  const [currentPage, setCurrentPage] = useState(1);

  const [handledWeak, setHandledWeak] = useState<string[]>([]);
  const [toasts, setToasts] = useState<AegisToastItem[]>([]);

  // 实时阻断状态 & 详情抽屉
  const [blockEnabled, setBlockEnabled] = useState(true);
  const [liveBlocks, setLiveBlocks] = useState<LiveBlockRecord[]>(INITIAL_LIVE_BLOCKS);
  const [liveBlockDrawerOpen, setLiveBlockDrawerOpen] = useState(false);
  const [liveBlockSearch, setLiveBlockSearch] = useState('');

  // 最近一次扫描时间（默认 12 天前，直观触发 >10 天未扫描提醒；发起新扫描后自动刷新）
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
      HIGH_RISK_VULNS.filter((v) => v.status === '未处置' || v.status === '修复中').sort((a, b) => {
        const rank = (v: HighRiskVulnRow) => (!v.cve?.trim() || !v.title?.trim() ? 0 : 1);
        return rank(a) - rank(b);
      }),
    [],
  );
  const openPortAll = useMemo(() => HIGH_RISK_PORTS.filter((p) => p.status === '暴露中'), []);
  const surfaceAll = useMemo(
    () => ATTACK_SURFACE_ROWS.filter((r) => r.exposed || r.highRiskPort || r.keyVulnCount > 0),
    [],
  );

  const discoveryItems: DiscoveryEntry[] = useMemo(() => {
    const assets: DiscoveryEntry[] = NEW_ASSETS.map((a) => ({
      kind: 'asset',
      id: a.id,
      raw: a,
      searchText: `${a.name} ${a.ip} ${a.source} ${a.os}`.toLowerCase(),
    }));
    const services: DiscoveryEntry[] = NEW_SERVICES.filter(
      (s) => s.highRiskPort || s.exposure === '公网暴露',
    ).map((s) => ({
      kind: 'service',
      id: s.id,
      raw: s,
      searchText: `${s.ip} ${s.port} ${s.service} ${s.hostname} ${s.exposure}`.toLowerCase(),
    }));
    return [...assets, ...services];
  }, []);

  const verifyPending = (id: string) => {
    const row = pendingVerifyVulns.find((item) => item.id === id);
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
    const row = pendingVerifyVulns.find((item) => item.id === id);
    setPendingVerifyVulns((prev) =>
      prev.map((item) => (item.id === id ? { ...item, status: '已入库' } : item)),
    );
    pushToast('success', '已入库', row ? `${row.assetIp}:${row.assetPort}` : undefined);
  };

  const startScan = () => {
    setCreateTaskType('vuln');
    applyCreateTypeDefaults('vuln');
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
    group: QueueGroup;
    label: string;
    hint: string;
    count: number;
    icon: React.ComponentType<{ className?: string }>;
    quickFilterLabel: string;
  }[] = useMemo(
    () => [
      {
        id: 'pending-verify',
        group: 'daily',
        label: '待验证漏洞',
        hint: '优先确认真实风险；无 POC 条目可直接人工确认入库',
        count: pendingActive.length,
        icon: Radar,
        quickFilterLabel: '仅看有 POC',
      },
      {
        id: 'vuln-intel',
        group: 'daily',
        label: '最新漏洞情报',
        hint: '高影响情报实时同步，「在野利用」代表外部已有真实攻击活动',
        count: LATEST_VULN_INTEL.length,
        icon: FileWarning,
        quickFilterLabel: '仅看在野利用',
      },
      {
        id: 'policy-blocks',
        group: 'daily',
        label: '策略阻断日志',
        hint: '今日关键安全策略阻断事件，支持外联流向分析与一键加白',
        count: POLICY_BLOCK_LOGS.length,
        icon: BellRing,
        quickFilterLabel: '仅看未加白',
      },
      {
        id: 'new-discovery',
        group: 'daily',
        label: '新资产 / 新服务',
        hint: '近 24h 自动发现的新主机与暴露服务，支持访问关系分析与入库',
        count: discoveryItems.length,
        icon: Server,
        quickFilterLabel: '仅看公网/高危',
      },
      {
        id: 'high-risk-vulns',
        group: 'governance',
        label: '高危漏洞',
        hint: '关键与紧急漏洞优先闭环，支持快速下发检测规则',
        count: openVulnAll.length,
        icon: ShieldAlert,
        quickFilterLabel: '仅看可下发规则',
      },
      {
        id: 'high-risk-ports',
        group: 'governance',
        label: '高危端口',
        hint: '暴露中的高危管理与数据库端口，优先执行访问收敛',
        count: openPortAll.length,
        icon: ShieldBan,
        quickFilterLabel: '仅看公网暴露',
      },
      {
        id: 'weak-passwords',
        group: 'governance',
        label: '弱口令',
        hint: '高频可猜测或极弱凭证，直接通知对应资产负责人整改',
        count: weakAll.length,
        icon: KeyRound,
        quickFilterLabel: '仅看极弱口令',
      },
      {
        id: 'attack-surface',
        group: 'governance',
        label: '攻击面治理',
        hint: 'IP + 端口关键暴露面聚合视角，综合评估漏洞与弱口令收敛',
        count: surfaceAll.length,
        icon: Globe,
        quickFilterLabel: '仅看公网暴露',
      },
    ],
    [pendingActive.length, discoveryItems.length, openVulnAll.length, openPortAll.length, weakAll.length, surfaceAll.length],
  );

  const activeMeta = useMemo(
    () => moduleTiles.find((m) => m.id === activeQueue) ?? moduleTiles[0],
    [moduleTiles, activeQueue],
  );

  const handleSelectTile = (id: QueueId) => {
    setActiveQueue(id);
    setQueueSearch('');
    setQuickFilterOnly(false);
    setCurrentPage(1);
  };

  const searchLower = queueSearch.trim().toLowerCase();

  const filteredPending = useMemo(
    () =>
      pendingActive.filter((r) => {
        if (quickFilterOnly && !r.hasPoc) return false;
        if (!searchLower) return true;
        return `${r.cve} ${r.title} ${r.assetIp} ${r.assetName} ${r.fingerprint}`
          .toLowerCase()
          .includes(searchLower);
      }),
    [pendingActive, quickFilterOnly, searchLower],
  );

  const filteredIntel = useMemo(
    () =>
      LATEST_VULN_INTEL.filter((r) => {
        if (quickFilterOnly && !r.exploitedInWild) return false;
        if (!searchLower) return true;
        return `${r.cve} ${r.title} ${r.source}`.toLowerCase().includes(searchLower);
      }),
    [quickFilterOnly, searchLower],
  );

  const filteredPolicyBlocks = useMemo(
    () =>
      POLICY_BLOCK_LOGS.filter((r) => {
        if (quickFilterOnly && whitelistSet.has(r.srcIp)) return false;
        if (!searchLower) return true;
        return `${r.policyName} ${r.srcIp} ${r.dstIp} ${r.dstPort} ${r.reason}`
          .toLowerCase()
          .includes(searchLower);
      }),
    [quickFilterOnly, searchLower, whitelistSet],
  );

  const filteredDiscovery = useMemo(
    () =>
      discoveryItems.filter((item) => {
        if (quickFilterOnly) {
          if (item.kind === 'asset' && item.raw.criticality !== '核心') return false;
          if (item.kind === 'service' && !item.raw.highRiskPort && item.raw.exposure !== '公网暴露')
            return false;
        }
        if (!searchLower) return true;
        return item.searchText.includes(searchLower);
      }),
    [discoveryItems, quickFilterOnly, searchLower],
  );

  const filteredHighVulns = useMemo(
    () =>
      openVulnAll.filter((r) => {
        if (quickFilterOnly && !getVulnLinkedRule(r.linkedRuleId)) return false;
        if (!searchLower) return true;
        return `${r.cve} ${r.title} ${r.assetIp} ${r.owner} ${r.exposure}`
          .toLowerCase()
          .includes(searchLower);
      }),
    [openVulnAll, quickFilterOnly, searchLower],
  );

  const filteredHighPorts = useMemo(
    () =>
      openPortAll.filter((r) => {
        if (quickFilterOnly && r.exposure !== '公网暴露') return false;
        if (!searchLower) return true;
        return `${r.ip} ${r.port} ${r.service} ${r.hostname} ${r.owner}`
          .toLowerCase()
          .includes(searchLower);
      }),
    [openPortAll, quickFilterOnly, searchLower],
  );

  const filteredWeak = useMemo(
    () =>
      weakAll.filter((r) => {
        if (quickFilterOnly && r.strength !== '极弱') return false;
        if (!searchLower) return true;
        return `${r.hostname} ${r.assetIp} ${r.service} ${r.account} ${r.owner}`
          .toLowerCase()
          .includes(searchLower);
      }),
    [weakAll, quickFilterOnly, searchLower],
  );

  const filteredSurface = useMemo(
    () =>
      surfaceAll.filter((r) => {
        if (quickFilterOnly && !r.exposed) return false;
        if (!searchLower) return true;
        return `${r.ip} ${r.port} ${r.service} ${r.owner} ${r.exposureLabel}`
          .toLowerCase()
          .includes(searchLower);
      }),
    [surfaceAll, quickFilterOnly, searchLower],
  );

  const totalFilteredCount = useMemo(() => {
    switch (activeQueue) {
      case 'pending-verify':
        return filteredPending.length;
      case 'vuln-intel':
        return filteredIntel.length;
      case 'policy-blocks':
        return filteredPolicyBlocks.length;
      case 'new-discovery':
        return filteredDiscovery.length;
      case 'high-risk-vulns':
        return filteredHighVulns.length;
      case 'high-risk-ports':
        return filteredHighPorts.length;
      case 'weak-passwords':
        return filteredWeak.length;
      case 'attack-surface':
        return filteredSurface.length;
    }
  }, [
    activeQueue,
    filteredPending.length,
    filteredIntel.length,
    filteredPolicyBlocks.length,
    filteredDiscovery.length,
    filteredHighVulns.length,
    filteredHighPorts.length,
    filteredWeak.length,
    filteredSurface.length,
  ]);

  const queueInsight: QueueInsight = useMemo(() => {
    switch (activeQueue) {
      case 'pending-verify': {
        const pocCount = pendingActive.filter((r) => r.hasPoc).length;
        const criticalCount = pendingActive.filter(
          (r) => r.level === 'key-vuln' || r.level === 'urgent',
        ).length;
        const pct = pendingActive.length ? Math.round((pocCount / pendingActive.length) * 100) : 0;
        return {
          headline: '当前队列研判态势',
          primaryLabel: '支持自动 POC',
          primaryValue: `${pocCount} / ${pendingActive.length}`,
          secondaryLabel: '关键 / 紧急项',
          secondaryValue: `${criticalCount} 项`,
          ratioPct: pct,
          ratioCaption: `自动化验证覆盖率 ${pct}%`,
        };
      }
      case 'vuln-intel': {
        const wildCount = LATEST_VULN_INTEL.filter((r) => r.exploitedInWild).length;
        const impacted = LATEST_VULN_INTEL.reduce((acc, r) => acc + r.affectedAssets, 0);
        const pct = Math.round((wildCount / LATEST_VULN_INTEL.length) * 100);
        return {
          headline: '情报威胁波及评估',
          primaryLabel: '在野利用条目',
          primaryValue: `${wildCount} / ${LATEST_VULN_INTEL.length}`,
          secondaryLabel: '波及现网资产',
          secondaryValue: `${impacted} 台`,
          ratioPct: pct,
          ratioCaption: `在野利用占比 ${pct}%`,
        };
      }
      case 'policy-blocks': {
        const ndrCount = POLICY_BLOCK_LOGS.filter((r) => r.sensor === 'NDR').length;
        const unwhitelisted = POLICY_BLOCK_LOGS.filter((r) => !whitelistSet.has(r.srcIp)).length;
        const pct = Math.round((unwhitelisted / POLICY_BLOCK_LOGS.length) * 100);
        return {
          headline: '探针阻断分布概览',
          primaryLabel: '待核查未加白',
          primaryValue: `${unwhitelisted} 条`,
          secondaryLabel: '探针分布',
          secondaryValue: `NDR ${ndrCount} · AGENT ${POLICY_BLOCK_LOGS.length - ndrCount}`,
          ratioPct: pct,
          ratioCaption: `未加白源 IP 占比 ${pct}%`,
        };
      }
      case 'new-discovery': {
        const assetCount = discoveryItems.filter((i) => i.kind === 'asset').length;
        const svcCount = discoveryItems.length - assetCount;
        const publicSvc = discoveryItems.filter(
          (i) => i.kind === 'service' && i.raw.exposure === '公网暴露',
        ).length;
        const pct = discoveryItems.length ? Math.round((svcCount / discoveryItems.length) * 100) : 0;
        return {
          headline: '近 24h 测绘结构',
          primaryLabel: '新主机 / 新服务',
          primaryValue: `${assetCount} / ${svcCount}`,
          secondaryLabel: '公网暴露服务',
          secondaryValue: `${publicSvc} 项`,
          ratioPct: pct,
          ratioCaption: `风险服务占比 ${pct}%`,
        };
      }
      case 'high-risk-vulns': {
        const ruleReady = openVulnAll.filter((r) => Boolean(getVulnLinkedRule(r.linkedRuleId))).length;
        const publicCnt = openVulnAll.filter((r) => r.exposure === '公网暴露').length;
        const pct = openVulnAll.length ? Math.round((ruleReady / openVulnAll.length) * 100) : 0;
        return {
          headline: '虚拟补丁可防护率',
          primaryLabel: '支持规则下发',
          primaryValue: `${ruleReady} / ${openVulnAll.length}`,
          secondaryLabel: '公网暴露项',
          secondaryValue: `${publicCnt} 项`,
          ratioPct: pct,
          ratioCaption: `规则可拦截占比 ${pct}%`,
        };
      }
      case 'high-risk-ports': {
        const pubCnt = openPortAll.filter((r) => r.exposure === '公网暴露').length;
        const vulnSum = openPortAll.reduce((acc, r) => acc + r.linkedVulns, 0);
        const pct = openPortAll.length ? Math.round((pubCnt / openPortAll.length) * 100) : 0;
        return {
          headline: '高危端口暴露收敛度',
          primaryLabel: '公网直连暴露',
          primaryValue: `${pubCnt} / ${openPortAll.length}`,
          secondaryLabel: '关联漏洞合计',
          secondaryValue: `${vulnSum} 个`,
          ratioPct: pct,
          ratioCaption: `高优先级公网暴露 ${pct}%`,
        };
      }
      case 'weak-passwords': {
        const extremeCnt = weakAll.filter((r) => r.strength === '极弱').length;
        const ownerCnt = new Set(weakAll.map((r) => r.owner)).size;
        const pct = weakAll.length ? Math.round((extremeCnt / weakAll.length) * 100) : 0;
        return {
          headline: '弱口令风险强度分布',
          primaryLabel: '极弱口令占比',
          primaryValue: `${extremeCnt} / ${weakAll.length}`,
          secondaryLabel: '涉及责任团队',
          secondaryValue: `${ownerCnt} 个`,
          ratioPct: pct,
          ratioCaption: `极高爆破风险占比 ${pct}%`,
        };
      }
      case 'attack-surface': {
        const pubCnt = surfaceAll.filter((r) => r.exposed).length;
        const keyVulnSum = surfaceAll.reduce((acc, r) => acc + r.keyVulnCount, 0);
        const pct = surfaceAll.length ? Math.round((pubCnt / surfaceAll.length) * 100) : 0;
        return {
          headline: '暴露面聚合威胁画像',
          primaryLabel: '公网暴露点',
          primaryValue: `${pubCnt} / ${surfaceAll.length}`,
          secondaryLabel: '关联关键漏洞',
          secondaryValue: `${keyVulnSum} 个`,
          ratioPct: pct,
          ratioCaption: `外部暴露面占比 ${pct}%`,
        };
      }
    }
  }, [activeQueue, pendingActive, whitelistSet, discoveryItems, openVulnAll, openPortAll, weakAll, surfaceAll]);

  const totalPages = Math.max(1, Math.ceil(totalFilteredCount / PAGE_SIZE));
  const safePage = Math.min(currentPage, totalPages);
  const pageStart = (safePage - 1) * PAGE_SIZE;

  const filteredLiveBlocks = useMemo(() => {
    const q = liveBlockSearch.trim().toLowerCase();
    if (!q) return liveBlocks;
    return liveBlocks.filter((b) =>
      `${b.srcIp}:${b.srcPort} ${b.dstIp}:${b.dstPort} ${b.protocol} ${b.reason}`
        .toLowerCase()
        .includes(q),
    );
  }, [liveBlocks, liveBlockSearch]);

  // 表面层次：中性清冷铂金底 + 克制紫罗兰主焦点 + 纯白伴随卡（深色模式下同步切换为深空灰蓝磨砂卡）
  const heroSurfaceCls =
    'rounded-[20px] bg-gradient-to-br from-[#F7F4FF] via-white to-[#FCFCFE] dark:from-[#231C46] dark:via-[#172136] dark:to-[#131B2E] border border-violet-300/80 dark:border-violet-400/35 shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_10px_26px_-14px_rgba(124,58,237,0.14)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.10),0_14px_30px_-12px_rgba(0,0,0,0.68),0_0_24px_-12px_rgba(139,92,246,0.28)] p-3.5 h-full flex flex-col';
  const companionSurfaceCls =
    'rounded-2xl bg-white/95 dark:bg-[#172136]/90 border border-slate-200/85 dark:border-white/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.9),0_4px_14px_-6px_rgba(15,23,42,0.05)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.07),0_8px_22px_-8px_rgba(0,0,0,0.52)] hover:border-violet-300/80 dark:hover:border-violet-400/40 dark:hover:bg-[#1C2740] hover:shadow-[0_10px_22px_-12px_rgba(124,58,237,0.12)] dark:hover:shadow-[inset_0_1px_0_rgba(255,255,255,0.10),0_12px_26px_-10px_rgba(0,0,0,0.64)] hover:-translate-y-[1px] p-3.5 flex flex-col justify-between gap-2.5 h-full transition-all duration-200';
  const heroMetricCellCls =
    'rounded-xl bg-[#F6F7FA] dark:bg-slate-950/60 border border-slate-200/65 dark:border-white/[0.06] px-3 py-2 min-w-0 flex flex-col justify-center';
  const companionTrayCls =
    'rounded-xl bg-[#F6F7FA] dark:bg-slate-950/60 border border-slate-200/60 dark:border-white/[0.05] px-3 py-2.5 grid grid-cols-3 gap-2 items-center text-xs my-auto';

  const renderPendingCard = (row: PendingVerifyVuln, { isHero }: CardSlotMeta) => {
    if (isHero) {
      return (
        <article key={row.id} className={heroSurfaceCls}>
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5 flex-1 min-h-0 items-stretch">
            <div className="md:col-span-5 flex flex-col justify-between gap-2 min-w-0">
              <div className="flex items-start justify-between gap-2">
                <CardHeadline
                  kicker={row.cve?.trim() ? row.cve : '编号待补'}
                  title={row.title}
                  isHero
                  badgeText="优先处置"
                />
                <VulnLevelText level={row.level} showIcon={false} />
              </div>

              <div className="rounded-xl bg-[#F6F7FA]/90 dark:bg-white/[0.04] border border-slate-200/65 dark:border-white/[0.05] px-3 py-2 text-[11.5px] text-slate-600 dark:text-slate-300 leading-snug">
                建议先发起自动化 POC 验证确认漏洞可利用性，确认后再入库进入修复闭环。
              </div>

              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-mono tabular-nums text-slate-400 truncate">
                  {row.hasPoc ? '有 POC' : '无 POC'} · {row.discoveredAt.slice(5)}
                </span>
                <div className="flex items-center gap-1.5 shrink-0">
                  <AegisButton
                    variant="ghost"
                    size="table"
                    leftIcon={<FlaskConical className="w-3 h-3" />}
                    disabled={!row.hasPoc || row.status === '验证中'}
                    onClick={() => verifyPending(row.id)}
                  >
                    {row.status === '验证中' ? '验证中' : '验证'}
                  </AegisButton>
                  <AegisButton
                    variant="primary"
                    size="table"
                    leftIcon={<Database className="w-3 h-3" />}
                    onClick={() => ingestPending(row.id)}
                  >
                    入库
                  </AegisButton>
                </div>
              </div>
            </div>

            <div className="md:col-span-7 grid grid-cols-2 grid-rows-2 gap-2 h-full">
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">目标资产</span>
                <span className="mt-0.5 font-mono tabular-nums text-[12.5px] font-medium text-slate-800 dark:text-slate-100 block truncate">
                  {row.assetIp}:{row.assetPort}
                </span>
                <span className="text-[11px] text-slate-400 block truncate">{row.assetName}</span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">命中指纹与版本</span>
                <span className="mt-0.5 text-[12.5px] font-medium text-slate-800 dark:text-slate-100 block truncate">
                  {row.fingerprint}
                </span>
                <span className="font-mono text-[11px] text-slate-400 block truncate">{row.version}</span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">发现来源</span>
                <span className="mt-0.5 text-xs text-slate-700 dark:text-slate-200 block truncate">
                  {row.scanner}
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">验证可行性</span>
                <span
                  className={`mt-0.5 text-xs font-medium block ${
                    row.hasPoc ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  {row.hasPoc ? '具备自动化 POC' : '人工核实入库'}
                </span>
              </div>
            </div>
          </div>
        </article>
      );
    }

    return (
      <article key={row.id} className={companionSurfaceCls}>
        <div className="flex items-start justify-between gap-2.5">
          <CardHeadline
            kicker={row.cve?.trim() ? row.cve : '编号待补'}
            title={row.title}
            isHero={false}
          />
          <VulnLevelText level={row.level} showIcon={false} />
        </div>

        <div className={companionTrayCls}>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">目标资产</span>
            <span className="mt-0.5 font-mono tabular-nums text-slate-700 dark:text-slate-200 truncate block">
              {row.assetIp}:{row.assetPort}
            </span>
          </div>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">命中指纹</span>
            <span className="mt-0.5 text-slate-700 dark:text-slate-200 truncate block">
              {row.fingerprint}
            </span>
          </div>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">发现来源</span>
            <span className="mt-0.5 text-slate-600 dark:text-slate-300 truncate block">{row.scanner}</span>
          </div>
        </div>

        <div className="flex items-center justify-between gap-2">
          <div className="text-[11px] text-slate-400 truncate">
            <span
              className={
                row.hasPoc ? 'text-emerald-600 dark:text-emerald-400 font-medium' : 'text-slate-400'
              }
            >
              {row.hasPoc ? '有 POC' : '无 POC'}
            </span>
            <span className="mx-1.5">·</span>
            <span className="font-mono tabular-nums">{row.discoveredAt.slice(5)}</span>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            <AegisButton
              variant="ghost"
              size="table"
              leftIcon={<FlaskConical className="w-3 h-3" />}
              disabled={!row.hasPoc || row.status === '验证中'}
              onClick={() => verifyPending(row.id)}
            >
              {row.status === '验证中' ? '验证中' : '验证'}
            </AegisButton>
            <AegisButton
              variant="default"
              size="table"
              leftIcon={<Database className="w-3 h-3" />}
              onClick={() => ingestPending(row.id)}
            >
              入库
            </AegisButton>
          </div>
        </div>
      </article>
    );
  };

  const renderIntelCard = (row: LatestVulnIntel, { isHero }: CardSlotMeta) => {
    if (isHero) {
      return (
        <article key={row.id} className={heroSurfaceCls}>
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5 flex-1 min-h-0 items-stretch">
            <div className="md:col-span-5 flex flex-col justify-between gap-2 min-w-0">
              <div className="flex items-start justify-between gap-2">
                <CardHeadline
                  kicker={row.cve?.trim() ? row.cve : '编号待补'}
                  title={row.title}
                  isHero
                  badgeText="重点情报"
                />
                <span
                  className={`text-xs font-semibold shrink-0 ${
                    row.exploitedInWild ? 'text-rose-600 dark:text-rose-400' : 'text-slate-400'
                  }`}
                >
                  {row.exploitedInWild ? '在野利用' : '未见利用'}
                </span>
              </div>

              <div className="rounded-xl bg-[#F6F7FA]/90 dark:bg-white/[0.04] border border-slate-200/65 dark:border-white/[0.05] px-3 py-2 text-[11.5px] text-slate-600 dark:text-slate-300 leading-snug">
                {row.exploitedInWild
                  ? `已监测到在野攻击活动，建议优先排查受波及的 ${row.affectedAssets} 台资产。`
                  : '暂未监测到大规模在野利用，建议纳入常态化基线排查范围。'}
              </div>

              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span>已纳入威胁知识库</span>
                <span className="font-mono tabular-nums">发布 {row.publishedAt.slice(5)}</span>
              </div>
            </div>

            <div className="md:col-span-7 grid grid-cols-2 grid-rows-2 gap-2 h-full">
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">情报来源</span>
                <span className="mt-0.5 text-[12.5px] font-medium text-slate-800 dark:text-slate-100 block truncate">
                  {row.source}
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">波及现网资产</span>
                <span className="mt-0.5 text-sm font-mono tabular-nums font-semibold text-slate-900 dark:text-white block">
                  {row.affectedAssets} 台
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">威胁级别</span>
                <div className="mt-0.5">
                  <VulnLevelText level={row.level} showIcon={false} />
                </div>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">同步时间</span>
                <span className="mt-0.5 font-mono tabular-nums text-xs text-slate-700 dark:text-slate-200 block">
                  {row.publishedAt}
                </span>
              </div>
            </div>
          </div>
        </article>
      );
    }

    return (
      <article key={row.id} className={companionSurfaceCls}>
        <div className="flex items-start justify-between gap-2.5">
          <CardHeadline
            kicker={row.cve?.trim() ? row.cve : '编号待补'}
            title={row.title}
            isHero={false}
          />
          <span
            className={`text-xs font-semibold shrink-0 ${
              row.exploitedInWild ? 'text-rose-600 dark:text-rose-400' : 'text-slate-400'
            }`}
          >
            {row.exploitedInWild ? '在野利用' : '未见利用'}
          </span>
        </div>

        <div className={companionTrayCls}>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">情报来源</span>
            <span className="mt-0.5 text-slate-700 dark:text-slate-200 truncate block">{row.source}</span>
          </div>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">波及资产</span>
            <span className="mt-0.5 font-mono tabular-nums font-medium text-slate-800 dark:text-slate-100 block">
              {row.affectedAssets} 台
            </span>
          </div>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">威胁级别</span>
            <div className="mt-0.5">
              <VulnLevelText level={row.level} showIcon={false} />
            </div>
          </div>
        </div>

        <div className="flex items-center justify-between text-[11px] text-slate-400">
          <span>已纳入威胁知识库</span>
          <span className="font-mono tabular-nums">发布 {row.publishedAt.slice(5)}</span>
        </div>
      </article>
    );
  };

  const renderPolicyBlockCard = (row: PolicyBlockLog, { isHero }: CardSlotMeta) => {
    const whitelisted = whitelistSet.has(row.srcIp);
    if (isHero) {
      return (
        <article key={row.id} className={heroSurfaceCls}>
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5 flex-1 min-h-0 items-stretch">
            <div className="md:col-span-5 flex flex-col justify-between gap-2 min-w-0">
              <div className="flex items-start justify-between gap-2">
                <CardHeadline
                  kicker={`${row.sensor} 探针阻断`}
                  title={row.policyName}
                  isHero
                  badgeText="焦点阻断"
                />
                <span className="text-xs font-semibold text-rose-600 dark:text-rose-400 shrink-0">
                  {row.action}
                </span>
              </div>

              <div className="rounded-xl bg-[#F6F7FA]/90 dark:bg-white/[0.04] border border-slate-200/65 dark:border-white/[0.05] px-3 py-2 text-[11.5px] text-slate-600 dark:text-slate-300 leading-snug">
                可通过外联分析确认源主机进程与业务合理性，确认误报后支持一键加白放行。
              </div>

              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-mono tabular-nums text-slate-400">
                  {row.time.slice(5)}
                </span>
                <div className="flex items-center gap-1.5 shrink-0">
                  <AegisButton variant="ghost" size="table" onClick={() => setSourceEgressRow(row)}>
                    分析
                  </AegisButton>
                  <AegisButton
                    variant={whitelisted ? 'ghost' : 'primary'}
                    size="table"
                    disabled={whitelisted}
                    onClick={() => addWhitelistIp(row.srcIp, `策略阻断加白 · ${row.policyName}`, '监控加白')}
                  >
                    {whitelisted ? '已加白' : '加白'}
                  </AegisButton>
                </div>
              </div>
            </div>

            <div className="md:col-span-7 grid grid-cols-2 grid-rows-2 gap-2 h-full">
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">源主机 IP</span>
                <span className="mt-0.5 font-mono tabular-nums text-[12.5px] font-medium text-slate-800 dark:text-slate-100 block truncate">
                  {row.srcIp}
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">目的地址与端口</span>
                <span className="mt-0.5 font-mono tabular-nums text-[12.5px] font-medium text-slate-800 dark:text-slate-100 block truncate">
                  {row.dstIp}:{row.dstPort}
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">命中原因</span>
                <span className="mt-0.5 text-xs text-slate-700 dark:text-slate-200 block truncate">
                  {row.reason}
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">采集探针</span>
                <span className="mt-0.5 font-mono text-xs text-slate-700 dark:text-slate-200 block">
                  {row.sensor} · {row.action}
                </span>
              </div>
            </div>
          </div>
        </article>
      );
    }

    return (
      <article key={row.id} className={companionSurfaceCls}>
        <div className="flex items-start justify-between gap-2.5">
          <CardHeadline
            kicker={`${row.sensor} 探针阻断`}
            title={row.policyName}
            isHero={false}
          />
          <span className="text-xs font-semibold text-rose-600 dark:text-rose-400 shrink-0">
            {row.action}
          </span>
        </div>

        <div className={companionTrayCls}>
          <div className="col-span-2 min-w-0">
            <span className="text-[11px] text-slate-400 block">阻断会话流向</span>
            <p className="mt-0.5 font-mono tabular-nums text-slate-700 dark:text-slate-200 truncate">
              {row.srcIp} → {row.dstIp}:{row.dstPort}
            </p>
          </div>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">命中原因</span>
            <span className="mt-0.5 text-slate-600 dark:text-slate-300 truncate block">{row.reason}</span>
          </div>
        </div>

        <div className="flex items-center justify-between gap-2">
          <span className="text-[11px] font-mono tabular-nums text-slate-400">{row.time.slice(5)}</span>
          <div className="flex items-center gap-1.5 shrink-0">
            <AegisButton variant="ghost" size="table" onClick={() => setSourceEgressRow(row)}>
              分析
            </AegisButton>
            <AegisButton
              variant={whitelisted ? 'ghost' : 'default'}
              size="table"
              disabled={whitelisted}
              onClick={() => addWhitelistIp(row.srcIp, `策略阻断加白 · ${row.policyName}`, '监控加白')}
            >
              {whitelisted ? '已加白' : '加白'}
            </AegisButton>
          </div>
        </div>
      </article>
    );
  };

  const renderDiscoveryCard = (item: DiscoveryEntry, { isHero }: CardSlotMeta) => {
    if (item.kind === 'asset') {
      const row = item.raw;
      if (isHero) {
        return (
          <article key={row.id} className={heroSurfaceCls}>
            <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5 flex-1 min-h-0 items-stretch">
              <div className="md:col-span-5 flex flex-col justify-between gap-2 min-w-0">
                <div className="flex items-start justify-between gap-2">
                  <CardHeadline
                    kicker={`新发现资产 · ${row.source}`}
                    title={row.name}
                    isHero
                    badgeText="优先纳管"
                  />
                  <span className="text-xs font-medium text-slate-500 dark:text-slate-300 shrink-0">
                    {row.criticality}
                  </span>
                </div>

                <div className="rounded-xl bg-[#F6F7FA]/90 dark:bg-white/[0.04] border border-slate-200/65 dark:border-white/[0.05] px-3 py-2 text-[11.5px] text-slate-600 dark:text-slate-300 leading-snug">
                  建议先查看资产访问关系拓扑，确认业务归属后执行资产入库纳管。
                </div>

                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-mono tabular-nums text-slate-400">
                    {row.discoveredAt.slice(5)}
                  </span>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <AegisButton
                      variant="ghost"
                      size="table"
                      onClick={() => openAnalyze('asset', row.id, row.name)}
                    >
                      分析
                    </AegisButton>
                    <AegisButton
                      variant="primary"
                      size="table"
                      onClick={() => openIngestAsset(row)}
                    >
                      入库
                    </AegisButton>
                  </div>
                </div>
              </div>

              <div className="md:col-span-7 grid grid-cols-2 grid-rows-2 gap-2 h-full">
                <div className={heroMetricCellCls}>
                  <span className="text-[11px] text-slate-400 block">IP 地址</span>
                  <span className="mt-0.5 font-mono tabular-nums text-[12.5px] font-medium text-slate-800 dark:text-slate-100 block truncate">
                    {row.ip}
                  </span>
                </div>
                <div className={heroMetricCellCls}>
                  <span className="text-[11px] text-slate-400 block">操作系统</span>
                  <span className="mt-0.5 text-[12.5px] text-slate-700 dark:text-slate-200 block truncate">
                    {row.os}
                  </span>
                </div>
                <div className={heroMetricCellCls}>
                  <span className="text-[11px] text-slate-400 block">所属网段</span>
                  <span className="mt-0.5 font-mono tabular-nums text-xs text-slate-700 dark:text-slate-200 block">
                    {row.subnet}
                  </span>
                </div>
                <div className={heroMetricCellCls}>
                  <span className="text-[11px] text-slate-400 block">发现来源</span>
                  <span className="mt-0.5 text-xs text-slate-700 dark:text-slate-200 block">
                    {row.source} · {row.criticality}
                  </span>
                </div>
              </div>
            </div>
          </article>
        );
      }

      return (
        <article key={row.id} className={companionSurfaceCls}>
          <div className="flex items-start justify-between gap-2.5">
            <CardHeadline
              kicker={`新发现资产 · ${row.source}`}
              title={row.name}
              isHero={false}
            />
            <span className="text-xs font-medium text-slate-500 dark:text-slate-300 shrink-0">
              {row.criticality}
            </span>
          </div>

          <div className={companionTrayCls}>
            <div className="min-w-0">
              <span className="text-[11px] text-slate-400 block">IP 地址</span>
              <span className="mt-0.5 font-mono tabular-nums text-slate-700 dark:text-slate-200 truncate block">
                {row.ip}
              </span>
            </div>
            <div className="min-w-0">
              <span className="text-[11px] text-slate-400 block">操作系统</span>
              <span className="mt-0.5 text-slate-700 dark:text-slate-200 truncate block">{row.os}</span>
            </div>
            <div className="min-w-0">
              <span className="text-[11px] text-slate-400 block">所属网段</span>
              <span className="mt-0.5 font-mono text-slate-600 dark:text-slate-300 truncate block">
                {row.subnet}
              </span>
            </div>
          </div>

          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-mono tabular-nums text-slate-400">
              {row.discoveredAt.slice(5)}
            </span>
            <div className="flex items-center gap-1.5 shrink-0">
              <AegisButton
                variant="ghost"
                size="table"
                onClick={() => openAnalyze('asset', row.id, row.name)}
              >
                分析
              </AegisButton>
              <AegisButton variant="default" size="table" onClick={() => openIngestAsset(row)}>
                入库
              </AegisButton>
            </div>
          </div>
        </article>
      );
    }

    const row = item.raw;
    if (isHero) {
      return (
        <article key={row.id} className={heroSurfaceCls}>
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5 flex-1 min-h-0 items-stretch">
            <div className="md:col-span-5 flex flex-col justify-between gap-2 min-w-0">
              <div className="flex items-start justify-between gap-2">
                <CardHeadline
                  kicker={`${row.ip}:${row.port} · ${row.protocol}`}
                  title={row.service}
                  isHero
                  badgeText="优先纳管"
                />
                <span
                  className={`text-xs font-semibold shrink-0 ${
                    row.highRiskPort
                      ? 'text-amber-600 dark:text-amber-400'
                      : 'text-rose-600 dark:text-rose-400'
                  }`}
                >
                  {row.highRiskPort ? '高危端口' : '公网暴露'}
                </span>
              </div>

              <div className="rounded-xl bg-[#F6F7FA]/90 dark:bg-white/[0.04] border border-slate-200/65 dark:border-white/[0.05] px-3 py-2 text-[11.5px] text-slate-600 dark:text-slate-300 leading-snug">
                当前服务处于 {row.exposure} 状态，可先分析调用来源，再纳入服务台账管理。
              </div>

              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-mono tabular-nums text-slate-400">
                  {row.discoveredAt.slice(5)}
                </span>
                <div className="flex items-center gap-1.5 shrink-0">
                  <AegisButton
                    variant="ghost"
                    size="table"
                    onClick={() => openAnalyze('service', row.id, `${row.ip}:${row.port}`)}
                  >
                    分析
                  </AegisButton>
                  <AegisButton
                    variant="primary"
                    size="table"
                    onClick={() => openIngestService(row)}
                  >
                    入库
                  </AegisButton>
                </div>
              </div>
            </div>

            <div className="md:col-span-7 grid grid-cols-2 grid-rows-2 gap-2 h-full">
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">所属主机</span>
                <span className="mt-0.5 text-[12.5px] font-medium text-slate-800 dark:text-slate-100 block truncate">
                  {row.hostname}
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">版本信息</span>
                <span className="mt-0.5 text-[12.5px] text-slate-700 dark:text-slate-200 block truncate">
                  {row.version}
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">暴露边界</span>
                <span className="mt-0.5 text-xs font-medium text-rose-600 dark:text-rose-400 block">
                  {row.exposure}
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">发现时间</span>
                <span className="mt-0.5 font-mono tabular-nums text-xs text-slate-700 dark:text-slate-200 block">
                  {row.discoveredAt}
                </span>
              </div>
            </div>
          </div>
        </article>
      );
    }

    return (
      <article key={row.id} className={companionSurfaceCls}>
        <div className="flex items-start justify-between gap-2.5">
          <CardHeadline
            kicker={`${row.ip}:${row.port} · ${row.protocol}`}
            title={row.service}
            isHero={false}
          />
          <span
            className={`text-xs font-semibold shrink-0 ${
              row.highRiskPort
                ? 'text-amber-600 dark:text-amber-400'
                : 'text-rose-600 dark:text-rose-400'
            }`}
          >
            {row.highRiskPort ? '高危端口' : '公网暴露'}
          </span>
        </div>

        <div className={companionTrayCls}>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">所属主机</span>
            <span className="mt-0.5 text-slate-700 dark:text-slate-200 truncate block">{row.hostname}</span>
          </div>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">版本信息</span>
            <span className="mt-0.5 text-slate-700 dark:text-slate-200 truncate block">{row.version}</span>
          </div>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">暴露边界</span>
            <span className="mt-0.5 text-slate-600 dark:text-slate-300 truncate block">{row.exposure}</span>
          </div>
        </div>

        <div className="flex items-center justify-between gap-2">
          <span className="text-[11px] font-mono tabular-nums text-slate-400">
            {row.exposure} · {row.discoveredAt.slice(5)}
          </span>
          <div className="flex items-center gap-1.5 shrink-0">
            <AegisButton
              variant="ghost"
              size="table"
              onClick={() => openAnalyze('service', row.id, `${row.ip}:${row.port}`)}
            >
              分析
            </AegisButton>
            <AegisButton variant="default" size="table" onClick={() => openIngestService(row)}>
              入库
            </AegisButton>
          </div>
        </div>
      </article>
    );
  };

  const renderHighVulnCard = (row: HighRiskVulnRow, { isHero }: CardSlotMeta) => {
    const hasRule = Boolean(getVulnLinkedRule(row.linkedRuleId));
    if (isHero) {
      return (
        <article key={row.id} className={heroSurfaceCls}>
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5 flex-1 min-h-0 items-stretch">
            <div className="md:col-span-5 flex flex-col justify-between gap-2 min-w-0">
              <div className="flex items-start justify-between gap-2">
                <CardHeadline
                  kicker={row.cve?.trim() ? row.cve : '编号待补'}
                  title={row.title}
                  isHero
                  badgeText="优先闭环"
                />
                <VulnLevelText level={row.level} showIcon={false} />
              </div>

              <div className="rounded-xl bg-[#F6F7FA]/90 dark:bg-white/[0.04] border border-slate-200/65 dark:border-white/[0.05] px-3 py-2 text-[11.5px] text-slate-600 dark:text-slate-300 leading-snug">
                {hasRule
                  ? '已匹配虚拟补丁检测规则，可直接下发至探针与主防阻断利用行为。'
                  : '当前漏洞暂无自动关联规则，建议协同责任人优先升级或下线暴露端口。'}
              </div>

              <div className="flex items-center justify-between gap-2">
                <span
                  className={`text-[11px] font-medium ${
                    hasRule ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'
                  }`}
                >
                  {hasRule ? '已关联防护规则' : '暂未关联规则'}
                </span>
                <AegisButton
                  variant="primary"
                  size="table"
                  disabled={!hasRule}
                  onClick={() => {
                    if (!hasRule) {
                      pushToast('warning', '无关联规则', '该漏洞尚未关联检测规则，无法下发');
                      return;
                    }
                    setRuleDeployVuln(row);
                    setRuleDeployOpen(true);
                  }}
                >
                  下发规则
                </AegisButton>
              </div>
            </div>

            <div className="md:col-span-7 grid grid-cols-2 grid-rows-2 gap-2 h-full">
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">暴露资产</span>
                <span className="mt-0.5 font-mono tabular-nums text-[12.5px] font-medium text-slate-800 dark:text-slate-100 block truncate">
                  {row.assetIp}:{row.assetPort}
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">责任人 · 网络</span>
                <span className="mt-0.5 text-[12.5px] text-slate-700 dark:text-slate-200 block truncate">
                  {row.owner} · {row.exposure}
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">CVSS 评分</span>
                <span className="mt-0.5 font-mono tabular-nums text-sm font-semibold text-rose-600 dark:text-rose-400 block">
                  {row.cvss.toFixed(1)}
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">首次发现</span>
                <span className="mt-0.5 font-mono tabular-nums text-xs text-slate-700 dark:text-slate-200 block">
                  {row.firstSeen}
                </span>
              </div>
            </div>
          </div>
        </article>
      );
    }

    return (
      <article key={row.id} className={companionSurfaceCls}>
        <div className="flex items-start justify-between gap-2.5">
          <CardHeadline
            kicker={row.cve?.trim() ? row.cve : '编号待补'}
            title={row.title}
            isHero={false}
          />
          <VulnLevelText level={row.level} showIcon={false} />
        </div>

        <div className={companionTrayCls}>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">暴露资产</span>
            <span className="mt-0.5 font-mono tabular-nums text-slate-700 dark:text-slate-200 truncate block">
              {row.assetIp}:{row.assetPort}
            </span>
          </div>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">责任人 · 网络</span>
            <span className="mt-0.5 text-slate-700 dark:text-slate-200 truncate block">
              {row.owner} · {row.exposure}
            </span>
          </div>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">CVSS 评分</span>
            <span className="mt-0.5 font-mono font-semibold text-rose-600 dark:text-rose-400 block">
              {row.cvss.toFixed(1)}
            </span>
          </div>
        </div>

        <div className="flex items-center justify-between gap-2">
          <span
            className={`text-[11px] font-medium ${
              hasRule ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'
            }`}
          >
            {hasRule ? '已关联防护规则' : '暂未关联规则'}
          </span>
          <AegisButton
            variant="default"
            size="table"
            disabled={!hasRule}
            title={hasRule ? undefined : '无关联规则，无法下发'}
            onClick={() => {
              if (!hasRule) {
                pushToast('warning', '无关联规则', '该漏洞尚未关联检测规则，无法下发');
                return;
              }
              setRuleDeployVuln(row);
              setRuleDeployOpen(true);
            }}
          >
            下发规则
          </AegisButton>
        </div>
      </article>
    );
  };

  const renderHighPortCard = (row: HighRiskPortRow, { isHero }: CardSlotMeta) => {
    if (isHero) {
      return (
        <article key={row.id} className={heroSurfaceCls}>
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5 flex-1 min-h-0 items-stretch">
            <div className="md:col-span-5 flex flex-col justify-between gap-2 min-w-0">
              <div className="flex items-start justify-between gap-2">
                <CardHeadline
                  kicker={`${row.ip}:${row.port} · ${row.protocol}`}
                  title={`${row.service} (${row.portType})`}
                  isHero
                  badgeText="优先收敛"
                />
                <span className="text-xs font-semibold text-rose-600 dark:text-rose-400 shrink-0">
                  {row.status}
                </span>
              </div>

              <div className="rounded-xl bg-[#F6F7FA]/90 dark:bg-white/[0.04] border border-slate-200/65 dark:border-white/[0.05] px-3 py-2 text-[11.5px] text-slate-600 dark:text-slate-300 leading-snug">
                建议通过微隔离策略或访问白名单收敛该端口暴露范围，降低横向移动风险。
              </div>

              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-slate-400 tabular-nums">
                  关联漏洞 {row.linkedVulns} · {row.owner}
                </span>
                <AegisButton
                  variant="primary"
                  size="table"
                  onClick={() => openConverge(row.id, `${row.ip}:${row.port}`)}
                >
                  收敛
                </AegisButton>
              </div>
            </div>

            <div className="md:col-span-7 grid grid-cols-2 grid-rows-2 gap-2 h-full">
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">主机名称</span>
                <span className="mt-0.5 text-[12.5px] font-medium text-slate-800 dark:text-slate-100 block truncate">
                  {row.hostname}
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">暴露范围</span>
                <span className="mt-0.5 text-[12.5px] text-slate-700 dark:text-slate-200 block truncate">
                  {row.exposure}
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">关联漏洞数</span>
                <span className="mt-0.5 font-mono tabular-nums text-sm font-semibold text-slate-900 dark:text-white block">
                  {row.linkedVulns} 个
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">资产负责人</span>
                <span className="mt-0.5 text-xs text-slate-700 dark:text-slate-200 block">{row.owner}</span>
              </div>
            </div>
          </div>
        </article>
      );
    }

    return (
      <article key={row.id} className={companionSurfaceCls}>
        <div className="flex items-start justify-between gap-2.5">
          <CardHeadline
            kicker={`${row.ip}:${row.port} · ${row.protocol}`}
            title={`${row.service} (${row.portType})`}
            isHero={false}
          />
          <span className="text-xs font-semibold text-rose-600 dark:text-rose-400 shrink-0">
            {row.status}
          </span>
        </div>

        <div className={companionTrayCls}>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">主机名称</span>
            <span className="mt-0.5 text-slate-700 dark:text-slate-200 truncate block">{row.hostname}</span>
          </div>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">暴露范围</span>
            <span className="mt-0.5 text-slate-700 dark:text-slate-200 truncate block">{row.exposure}</span>
          </div>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">关联漏洞</span>
            <span className="mt-0.5 font-mono font-medium text-slate-800 dark:text-slate-100 block">
              {row.linkedVulns} 个
            </span>
          </div>
        </div>

        <div className="flex items-center justify-between gap-2">
          <span className="text-[11px] text-slate-400 tabular-nums">
            关联漏洞 {row.linkedVulns} · {row.owner}
          </span>
          <AegisButton
            variant="default"
            size="table"
            onClick={() => openConverge(row.id, `${row.ip}:${row.port}`)}
          >
            收敛
          </AegisButton>
        </div>
      </article>
    );
  };

  const renderWeakCard = (row: WeakPasswordRow, { isHero }: CardSlotMeta) => {
    if (isHero) {
      return (
        <article key={row.id} className={heroSurfaceCls}>
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5 flex-1 min-h-0 items-stretch">
            <div className="md:col-span-5 flex flex-col justify-between gap-2 min-w-0">
              <div className="flex items-start justify-between gap-2">
                <CardHeadline
                  kicker={`账号：${row.account}`}
                  title={row.hostname}
                  isHero
                  badgeText="优先整改"
                />
                <span className="text-xs font-semibold text-amber-600 dark:text-amber-400 shrink-0">
                  {row.status}
                </span>
              </div>

              <div className="rounded-xl bg-[#F6F7FA]/90 dark:bg-white/[0.04] border border-slate-200/65 dark:border-white/[0.05] px-3 py-2 text-[11.5px] text-slate-600 dark:text-slate-300 leading-snug">
                极弱及常见字典口令极易引发批量爆破，请立即通知负责人强制更换高强度凭证。
              </div>

              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-slate-400 font-mono tabular-nums">
                  {row.owner} · {row.lastProbe.slice(5)}
                </span>
                <AegisButton
                  variant="primary"
                  size="table"
                  onClick={() => {
                    setHandledWeak((prev) => [...prev, row.id]);
                    pushToast('success', '已下发整改通知', `${row.hostname} (${row.account})`);
                  }}
                >
                  通知整改
                </AegisButton>
              </div>
            </div>

            <div className="md:col-span-7 grid grid-cols-2 grid-rows-2 gap-2 h-full">
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">资产与服务</span>
                <span className="mt-0.5 font-mono tabular-nums text-[12.5px] font-medium text-slate-800 dark:text-slate-100 block truncate">
                  {row.assetIp} · {row.service}
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">口令评级</span>
                <span className="mt-0.5 text-[12.5px] font-medium text-rose-600 dark:text-rose-400 block">
                  {row.strength}
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">责任人</span>
                <span className="mt-0.5 text-xs text-slate-700 dark:text-slate-200 block">{row.owner}</span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">最近探测</span>
                <span className="mt-0.5 font-mono tabular-nums text-xs text-slate-700 dark:text-slate-200 block">
                  {row.lastProbe}
                </span>
              </div>
            </div>
          </div>
        </article>
      );
    }

    return (
      <article key={row.id} className={companionSurfaceCls}>
        <div className="flex items-start justify-between gap-2.5">
          <CardHeadline kicker={`账号：${row.account}`} title={row.hostname} isHero={false} />
          <span className="text-xs font-semibold text-amber-600 dark:text-amber-400 shrink-0">
            {row.status}
          </span>
        </div>

        <div className={companionTrayCls}>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">资产与服务</span>
            <span className="mt-0.5 font-mono tabular-nums text-slate-700 dark:text-slate-200 truncate block">
              {row.assetIp} · {row.service}
            </span>
          </div>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">口令评级</span>
            <span className="mt-0.5 font-medium text-rose-600 dark:text-rose-400 block">{row.strength}</span>
          </div>
          <div className="min-w-0">
            <span className="text-[11px] text-slate-400 block">责任人</span>
            <span className="mt-0.5 text-slate-600 dark:text-slate-300 truncate block">{row.owner}</span>
          </div>
        </div>

        <div className="flex items-center justify-between gap-2">
          <span className="text-[11px] text-slate-400 font-mono tabular-nums">
            负责人 {row.owner} · {row.lastProbe.slice(5)}
          </span>
          <AegisButton
            variant="default"
            size="table"
            onClick={() => {
              setHandledWeak((prev) => [...prev, row.id]);
              pushToast('success', '已下发整改通知', `${row.hostname} (${row.account})`);
            }}
          >
            通知整改
          </AegisButton>
        </div>
      </article>
    );
  };

  const renderSurfaceCard = (row: AttackSurfaceRow, { isHero }: CardSlotMeta) => {
    if (isHero) {
      return (
        <article key={row.id} className={heroSurfaceCls}>
          <div className="grid grid-cols-1 md:grid-cols-12 gap-3.5 flex-1 min-h-0 items-stretch">
            <div className="md:col-span-5 flex flex-col justify-between gap-2 min-w-0">
              <div className="flex items-start justify-between gap-2">
                <CardHeadline
                  kicker={`${row.ip}:${row.port} · ${row.protocol}`}
                  title={row.service}
                  isHero
                  badgeText="核心暴露面"
                />
                <span
                  className={`text-xs font-semibold shrink-0 ${
                    row.highRiskPort
                      ? 'text-amber-600 dark:text-amber-400'
                      : row.exposed
                        ? 'text-rose-600 dark:text-rose-400'
                        : 'text-slate-500 dark:text-slate-400'
                  }`}
                >
                  {row.highRiskPort ? '高危端口' : row.exposureLabel}
                </span>
              </div>

              <div className="rounded-xl bg-[#F6F7FA]/90 dark:bg-white/[0.04] border border-slate-200/65 dark:border-white/[0.05] px-3 py-2 text-[11.5px] text-slate-600 dark:text-slate-300 leading-snug">
                综合暴露面风险集中，建议一键收敛外网访问并协同清理遗留弱凭证。
              </div>

              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-slate-400 font-mono tabular-nums">
                  {row.owner} · {row.lastSeen.slice(5)}
                </span>
                <AegisButton
                  variant="primary"
                  size="table"
                  onClick={() =>
                    openConverge({ id: row.id, ip: row.ip, port: row.port }, `${row.ip}:${row.port}`)
                  }
                >
                  收敛
                </AegisButton>
              </div>
            </div>

            <div className="md:col-span-7 grid grid-cols-2 grid-rows-2 gap-2 h-full">
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">漏洞总数</span>
                <span className="mt-0.5 font-mono tabular-nums text-sm font-semibold text-slate-800 dark:text-slate-100 block">
                  {row.vulnCount} 个
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">关键漏洞</span>
                <span className="mt-0.5 font-mono tabular-nums text-sm font-semibold text-rose-600 dark:text-rose-400 block">
                  {row.keyVulnCount} 个
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">弱口令</span>
                <span className="mt-0.5 font-mono tabular-nums text-sm font-semibold text-slate-800 dark:text-slate-100 block">
                  {row.weakPasswordCount} 项
                </span>
              </div>
              <div className={heroMetricCellCls}>
                <span className="text-[11px] text-slate-400 block">暴露属性与责任人</span>
                <span className="mt-0.5 text-xs text-slate-700 dark:text-slate-200 block truncate">
                  {row.exposureLabel} · {row.owner}
                </span>
              </div>
            </div>
          </div>
        </article>
      );
    }

    return (
      <article key={row.id} className={companionSurfaceCls}>
        <div className="flex items-start justify-between gap-2.5">
          <CardHeadline
            kicker={`${row.ip}:${row.port} · ${row.protocol}`}
            title={row.service}
            isHero={false}
          />
          <span
            className={`text-xs font-semibold shrink-0 ${
              row.highRiskPort
                ? 'text-amber-600 dark:text-amber-400'
                : row.exposed
                  ? 'text-rose-600 dark:text-rose-400'
                  : 'text-slate-500 dark:text-slate-400'
            }`}
          >
            {row.highRiskPort ? '高危端口' : row.exposureLabel}
          </span>
        </div>

        <div className={companionTrayCls}>
          <div>
            <span className="text-[11px] text-slate-400 block">漏洞数</span>
            <span className="mt-0.5 font-mono tabular-nums font-medium text-slate-700 dark:text-slate-200 block">
              {row.vulnCount}
            </span>
          </div>
          <div>
            <span className="text-[11px] text-slate-400 block">关键漏洞</span>
            <span className="mt-0.5 font-mono tabular-nums font-semibold text-rose-600 dark:text-rose-400 block">
              {row.keyVulnCount}
            </span>
          </div>
          <div>
            <span className="text-[11px] text-slate-400 block">弱口令</span>
            <span className="mt-0.5 font-mono tabular-nums font-medium text-slate-700 dark:text-slate-200 block">
              {row.weakPasswordCount}
            </span>
          </div>
        </div>

        <div className="flex items-center justify-between gap-2">
          <span className="text-[11px] text-slate-400 font-mono tabular-nums">
            {row.owner} · {row.lastSeen.slice(5)}
          </span>
          <AegisButton
            variant="default"
            size="table"
            onClick={() =>
              openConverge({ id: row.id, ip: row.ip, port: row.port }, `${row.ip}:${row.port}`)
            }
          >
            收敛
          </AegisButton>
        </div>
      </article>
    );
  };

  const renderQueueSnapshotCard = () => (
    <div className="rounded-[20px] bg-[#F3F5FA]/95 dark:bg-[#151E32]/95 border border-slate-200/85 dark:border-white/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.92),0_6px_18px_-10px_rgba(15,23,42,0.06)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.07),0_10px_24px_-10px_rgba(0,0,0,0.55)] p-3.5 h-full flex flex-col justify-between gap-2.5">
      <div className="flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-1.5 min-w-0">
          <span className="h-1.5 w-1.5 rounded-full bg-violet-600 dark:bg-violet-400 shrink-0" />
          <span className="text-xs font-semibold text-slate-800 dark:text-slate-100 truncate">
            {queueInsight.headline}
          </span>
        </div>
        <button
          type="button"
          onClick={() => {
            setQuickFilterOnly((v) => !v);
            setCurrentPage(1);
          }}
          className={`text-[11px] font-medium px-2.5 py-0.5 rounded-lg transition-colors shrink-0 ${
            quickFilterOnly
              ? 'bg-violet-600 text-white shadow-xs'
              : 'bg-white/95 dark:bg-white/[0.07] text-slate-700 dark:text-slate-200 border border-slate-200/85 dark:border-white/[0.10] hover:border-violet-300 dark:hover:border-violet-400/45 hover:text-violet-700 dark:hover:text-violet-200'
          }`}
        >
          {quickFilterOnly ? '已启用筛选' : activeMeta.quickFilterLabel}
        </button>
      </div>

      <div className="grid grid-cols-2 gap-2 flex-1 min-h-0">
        <div className="rounded-xl bg-white/95 dark:bg-slate-950/60 border border-slate-200/75 dark:border-white/[0.06] px-3 py-2 flex flex-col justify-center shadow-[0_1px_3px_rgba(15,23,42,0.03)] dark:shadow-none">
          <span className="text-[11px] text-slate-400 block">{queueInsight.primaryLabel}</span>
          <span className="mt-0.5 font-mono tabular-nums text-[15px] font-semibold text-slate-900 dark:text-white block">
            {queueInsight.primaryValue}
          </span>
        </div>
        <div className="rounded-xl bg-white/95 dark:bg-slate-950/60 border border-slate-200/75 dark:border-white/[0.06] px-3 py-2 flex flex-col justify-center shadow-[0_1px_3px_rgba(15,23,42,0.03)] dark:shadow-none">
          <span className="text-[11px] text-slate-400 block">{queueInsight.secondaryLabel}</span>
          <span className="mt-0.5 font-mono tabular-nums text-[15px] font-semibold text-slate-800 dark:text-slate-100 block truncate">
            {queueInsight.secondaryValue}
          </span>
        </div>
      </div>

      <div className="space-y-1.5 shrink-0">
        <div className="flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
          <span>{queueInsight.ratioCaption}</span>
          <span className="font-mono tabular-nums font-medium text-violet-700 dark:text-violet-300">
            {queueInsight.ratioPct}%
          </span>
        </div>
        <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-200/75 dark:bg-white/[0.10]">
          <div
            className="h-full rounded-full bg-violet-600 dark:bg-violet-400 transition-all duration-300"
            style={{ width: `${Math.min(100, Math.max(4, queueInsight.ratioPct))}%` }}
          />
        </div>
      </div>
    </div>
  );

  const renderSpatialBentoStage = () => {
    const buildNodes = <T,>(
      items: T[],
      renderer: (item: T, meta: CardSlotMeta) => React.ReactNode,
    ): React.ReactNode[] => {
      const slice = items.slice(pageStart, pageStart + PAGE_SIZE);
      return slice.map((item, idx) => renderer(item, { isHero: idx === 0 }));
    };

    let nodes: React.ReactNode[] = [];
    switch (activeQueue) {
      case 'pending-verify':
        nodes = buildNodes(filteredPending, renderPendingCard);
        break;
      case 'vuln-intel':
        nodes = buildNodes(filteredIntel, renderIntelCard);
        break;
      case 'policy-blocks':
        nodes = buildNodes(filteredPolicyBlocks, renderPolicyBlockCard);
        break;
      case 'new-discovery':
        nodes = buildNodes(filteredDiscovery, renderDiscoveryCard);
        break;
      case 'high-risk-vulns':
        nodes = buildNodes(filteredHighVulns, renderHighVulnCard);
        break;
      case 'high-risk-ports':
        nodes = buildNodes(filteredHighPorts, renderHighPortCard);
        break;
      case 'weak-passwords':
        nodes = buildNodes(filteredWeak, renderWeakCard);
        break;
      case 'attack-surface':
        nodes = buildNodes(filteredSurface, renderSurfaceCard);
        break;
    }

    if (nodes.length === 0) {
      return (
        <div className="flex-1 min-h-0 rounded-[22px] bg-white/85 dark:bg-[#172136]/80 border border-slate-200/85 dark:border-white/[0.08] flex flex-col items-center justify-center py-12 text-center">
          <ShieldCheck className="w-9 h-9 text-slate-300 dark:text-slate-600 mb-2" />
          <p className="text-[13px] text-slate-500 dark:text-slate-400">当前筛选条件下暂无待处理条目</p>
          {(queueSearch || quickFilterOnly) && (
            <button
              type="button"
              onClick={() => {
                setQueueSearch('');
                setQuickFilterOnly(false);
                setCurrentPage(1);
              }}
              className="mt-2 text-xs text-violet-600 dark:text-violet-400 hover:underline"
            >
              清除筛选条件
            </button>
          )}
        </div>
      );
    }

    const heroNode = nodes[0];
    const companions = nodes.slice(1);
    const hasTwoCompanionRows = companions.length >= 4;

    const singleRowGridClass =
      companions.length === 1
        ? 'grid-cols-1'
        : companions.length === 2
          ? 'grid-cols-1 md:grid-cols-2'
          : 'grid-cols-1 md:grid-cols-2 xl:grid-cols-3';

    return (
      <div className="flex-1 min-h-0 flex flex-col gap-2.5">
        {/* 第一排：横向焦点主卡 (8列) + 当前队列态势简报 (4列)；条目充足时自适应填满，稀疏时保持自然紧凑高度 */}
        <div
          className={`${
            hasTwoCompanionRows
              ? 'flex-[1.12] min-h-0 max-h-[240px]'
              : 'shrink-0 min-h-[176px]'
          } grid grid-cols-12 gap-2.5 items-stretch`}
        >
          <div className="col-span-12 lg:col-span-8 min-h-0">{heroNode}</div>
          <div className="col-span-12 lg:col-span-4 min-h-0">{renderQueueSnapshotCard()}</div>
        </div>

        {/* 第二/三排：数据较多(>=4张伴随卡)时自适应均分剩余视口，稀疏(1-3张)时按自然紧凑高度展示 */}
        {companions.length > 0 && (
          hasTwoCompanionRows ? (
            <div className="flex-[2] min-h-0 max-h-[420px] grid grid-cols-1 lg:grid-rows-2 gap-2.5">
              {companions.length === 4 ? (
                <>
                  <div className="min-h-0 grid grid-cols-1 md:grid-cols-2 gap-2.5 items-stretch">
                    {companions.slice(0, 2).map((card, i) => (
                      <div key={i} className="min-w-0 min-h-0 h-full">
                        {card}
                      </div>
                    ))}
                  </div>
                  <div className="min-h-0 grid grid-cols-1 md:grid-cols-2 gap-2.5 items-stretch">
                    {companions.slice(2, 4).map((card, i) => (
                      <div key={i + 2} className="min-w-0 min-h-0 h-full">
                        {card}
                      </div>
                    ))}
                  </div>
                </>
              ) : companions.length === 5 ? (
                <>
                  <div className="min-h-0 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2.5 items-stretch">
                    {companions.slice(0, 3).map((card, i) => (
                      <div key={i} className="min-w-0 min-h-0 h-full">
                        {card}
                      </div>
                    ))}
                  </div>
                  <div className="min-h-0 grid grid-cols-1 md:grid-cols-2 gap-2.5 items-stretch">
                    {companions.slice(3, 5).map((card, i) => (
                      <div key={i + 3} className="min-w-0 min-h-0 h-full">
                        {card}
                      </div>
                    ))}
                  </div>
                </>
              ) : (
                <>
                  <div className="min-h-0 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2.5 items-stretch">
                    {companions.slice(0, 3).map((card, i) => (
                      <div key={i} className="min-w-0 min-h-0 h-full">
                        {card}
                      </div>
                    ))}
                  </div>
                  <div className="min-h-0 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2.5 items-stretch">
                    {companions.slice(3, 6).map((card, i) => (
                      <div key={i + 3} className="min-w-0 min-h-0 h-full">
                        {card}
                      </div>
                    ))}
                  </div>
                </>
              )}
            </div>
          ) : (
            <div className={`shrink-0 grid ${singleRowGridClass} gap-2.5 items-stretch`}>
              {companions.map((card, i) => (
                <div key={i} className="min-w-0 min-h-[146px]">
                  {card}
                </div>
              ))}
            </div>
          )
        )}
      </div>
    );
  };

  const exposedPublicPct = Math.round(
    (OVERVIEW_STATS.exposedPublic / OVERVIEW_STATS.exposedServices) * 100,
  );
  const criticalAndHighAssetCount =
    OVERVIEW_STATS.riskRatedAssets.byRating[0].count +
    OVERVIEW_STATS.riskRatedAssets.byRating[1].count;
  const criticalAssetPct = Math.round(
    (OVERVIEW_STATS.riskRatedAssets.byRating[0].count / OVERVIEW_STATS.riskRatedAssets.total) * 100,
  );
  const highAssetPct = Math.round(
    (OVERVIEW_STATS.riskRatedAssets.byRating[1].count / OVERVIEW_STATS.riskRatedAssets.total) * 100,
  );
  const keyVulnPct = Math.max(
    3,
    Math.round((OVERVIEW_STATS.vulnByLevel[0].count / OVERVIEW_STATS.vulnTotal) * 100),
  );
  const urgentVulnPct = Math.max(
    4,
    Math.round((OVERVIEW_STATS.vulnByLevel[1].count / OVERVIEW_STATS.vulnTotal) * 100),
  );

  const dailyTiles = moduleTiles.filter((t) => t.group === 'daily');
  const governanceTiles = moduleTiles.filter((t) => t.group === 'governance');

  return (
    <div className="h-full flex-1 min-h-0 flex flex-col gap-2.5 p-0.5 lg:overflow-hidden">
      {/* ===== 1. 首页专属：立体磨砂玻璃指挥横幅 + 4 枚悬浮玻璃微卡 ===== */}
      <section className="relative shrink-0 overflow-hidden rounded-[22px] bg-white/55 dark:bg-slate-900/65 backdrop-blur-2xl backdrop-saturate-150 border border-white/90 dark:border-white/[0.12] ring-1 ring-slate-900/[0.04] dark:ring-white/[0.06] shadow-[inset_0_1.5px_1px_rgba(255,255,255,0.95),inset_0_-1px_1px_rgba(148,163,184,0.16),0_18px_38px_-16px_rgba(15,23,42,0.14),0_6px_14px_-6px_rgba(124,58,237,0.08)] dark:shadow-[inset_0_1px_1px_rgba(255,255,255,0.12),inset_0_-1px_1px_rgba(0,0,0,0.45),0_20px_42px_-16px_rgba(0,0,0,0.72),0_6px_18px_-6px_rgba(124,58,237,0.18)] px-5 py-3">
        {/* 毛玻璃内部光线折射与高光层 */}
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 bg-gradient-to-br from-white/70 via-slate-100/30 to-violet-100/25 dark:from-white/[0.05] dark:via-slate-800/10 dark:to-violet-500/[0.12]"
        />
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 opacity-90 dark:opacity-0"
          style={{
            background:
              'radial-gradient(ellipse 58% 72% at 14% 0%, rgba(255,255,255,0.88), transparent 65%), radial-gradient(ellipse 46% 65% at 88% 10%, rgba(139,92,246,0.11), transparent 65%)',
          }}
        />
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 hidden dark:block"
          style={{
            background:
              'radial-gradient(ellipse 58% 72% at 14% 0%, rgba(255,255,255,0.07), transparent 65%), radial-gradient(ellipse 46% 65% at 88% 10%, rgba(139,92,246,0.16), transparent 65%)',
          }}
        />
        <span
          aria-hidden="true"
          className="pointer-events-none absolute inset-x-8 top-0 h-px bg-gradient-to-r from-transparent via-white to-transparent opacity-95 dark:opacity-25"
        />

        {/* 上层：首页标题 + 实时阻断胶囊 + 主动扫描胶囊 */}
        <div className="relative z-10 flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0">
            <h1 className="text-[19px] font-semibold tracking-tight text-slate-900 dark:text-white font-display">
              安全运营工作台
            </h1>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-300/80 tabular-nums">
              待验证漏洞 {pendingActive.length} · 待闭环高危漏洞 {openVulnAll.length} · 暴露高危端口{' '}
              {openPortAll.length} · 弱口令 {weakAll.length}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* 实时阻断精简胶囊 */}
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
              className="group h-10 flex items-center gap-2.5 pl-2 pr-3 rounded-[14px] bg-white/80 hover:bg-white/95 dark:bg-slate-800/65 dark:hover:bg-slate-800/85 backdrop-blur-xl border border-white/95 dark:border-white/[0.12] ring-1 ring-slate-900/[0.04] dark:ring-white/[0.05] shadow-[inset_0_1.5px_0_rgba(255,255,255,0.98),inset_0_-1px_0_rgba(148,163,184,0.10),0_6px_16px_-6px_rgba(15,23,42,0.10),0_2px_4px_-1px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.12),inset_0_-1px_0_rgba(0,0,0,0.35),0_8px_20px_-8px_rgba(0,0,0,0.55)] hover:-translate-y-[0.5px] transition-all cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-violet-400"
            >
              <span
                className={`w-6 h-6 rounded-lg flex items-center justify-center shrink-0 ring-1 transition-colors ${
                  !blockEnabled
                    ? 'bg-slate-100/80 text-slate-400 ring-slate-200/70 dark:bg-white/[0.06] dark:text-slate-400 dark:ring-white/10'
                    : liveBlocks.length > 0
                      ? 'bg-rose-500/10 text-rose-500 ring-rose-500/20 dark:bg-rose-500/20 dark:text-rose-300 dark:ring-rose-400/25'
                      : 'bg-emerald-500/10 text-emerald-600 ring-emerald-500/20 dark:bg-emerald-500/20 dark:text-emerald-300 dark:ring-emerald-400/25'
                }`}
              >
                <ShieldBan className="w-3.5 h-3.5" />
              </span>
              <div className="flex items-center gap-1.5 text-xs whitespace-nowrap">
                <span className="font-medium text-slate-700 dark:text-white">实时阻断</span>
                {!blockEnabled ? (
                  <span className="text-slate-400 dark:text-slate-400">已关闭</span>
                ) : liveBlocks.length > 0 ? (
                  <span className="inline-flex items-center gap-1 rounded-md bg-rose-500/[0.08] dark:bg-rose-500/20 border border-rose-500/15 dark:border-rose-400/25 px-1.5 py-0.5 text-[11px] font-semibold text-rose-600 dark:text-rose-200 tabular-nums leading-none">
                    <span className="w-1.5 h-1.5 rounded-full bg-rose-500 dark:bg-rose-300" />
                    {liveBlocks.length} 条记录
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 rounded-md bg-emerald-500/[0.08] dark:bg-emerald-500/20 border border-emerald-500/15 dark:border-emerald-400/25 px-1.5 py-0.5 text-[11px] font-medium text-emerald-600 dark:text-emerald-200 leading-none">
                    <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 dark:bg-emerald-300" />
                    暂无记录
                  </span>
                )}
              </div>
              <span
                aria-hidden="true"
                className="w-px h-4 bg-slate-200/80 dark:bg-white/12 shrink-0"
              />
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

            {/* 主动扫描精简胶囊 */}
            <div className="h-10 flex items-center gap-2.5 pl-2 pr-1 rounded-[14px] bg-white/80 dark:bg-slate-800/65 backdrop-blur-xl border border-white/95 dark:border-white/[0.12] ring-1 ring-slate-900/[0.04] dark:ring-white/[0.05] shadow-[inset_0_1.5px_0_rgba(255,255,255,0.98),inset_0_-1px_0_rgba(148,163,184,0.10),0_6px_16px_-6px_rgba(15,23,42,0.10),0_2px_4px_-1px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.12),inset_0_-1px_0_rgba(0,0,0,0.35),0_8px_20px_-8px_rgba(0,0,0,0.55)]">
              <span
                className={`w-6 h-6 rounded-lg flex items-center justify-center shrink-0 ring-1 ${
                  isScanOverdue
                    ? 'bg-amber-500/12 text-amber-600 ring-amber-500/20 dark:bg-amber-500/20 dark:text-amber-300 dark:ring-amber-400/25'
                    : 'bg-emerald-500/12 text-emerald-600 ring-emerald-500/20 dark:bg-emerald-500/20 dark:text-emerald-300 dark:ring-emerald-400/25'
                }`}
              >
                {isScanOverdue ? (
                  <AlertTriangle className="w-3.5 h-3.5" />
                ) : (
                  <CheckCircle2 className="w-3.5 h-3.5" />
                )}
              </span>
              <div className="flex items-center gap-1.5 text-xs whitespace-nowrap">
                <span className="text-slate-500 dark:text-slate-300/80">最近扫描</span>
                <span className="font-mono tabular-nums font-medium text-slate-800 dark:text-white">
                  {lastScanAt}
                </span>
                {isScanOverdue && (
                  <span className="rounded-md bg-amber-500/[0.10] dark:bg-amber-500/20 border border-amber-500/20 dark:border-amber-400/25 px-1.5 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-200 tabular-nums leading-none">
                    超 10 天未扫描（{daysSinceLastScan} 天）
                  </span>
                )}
              </div>
              <AegisButton
                variant="primary"
                className="!rounded-[10px]"
                leftIcon={<ScanSearch className="w-3.5 h-3.5" />}
                onClick={startScan}
              >
                开始扫描
              </AegisButton>
            </div>
          </div>
        </div>

        {/* 下层：4 张悬浮磨砂玻璃指标卡（立体高光边缘 + 内嵌微阴影） */}
        <div className="relative z-10 mt-2.5 grid grid-cols-2 xl:grid-cols-4 gap-2.5">
          <div className="rounded-xl bg-white/78 hover:bg-white/92 dark:bg-slate-950/45 dark:hover:bg-slate-900/70 backdrop-blur-xl border border-white/95 dark:border-white/[0.09] dark:hover:border-white/[0.16] ring-1 ring-slate-900/[0.04] dark:ring-white/[0.04] shadow-[inset_0_1.5px_0_rgba(255,255,255,0.98),inset_0_-1px_0_rgba(148,163,184,0.10),0_8px_20px_-8px_rgba(15,23,42,0.09),0_2px_6px_-2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.09),inset_0_-1px_0_rgba(0,0,0,0.40),0_8px_20px_-8px_rgba(0,0,0,0.55)] hover:-translate-y-[1px] transition-all px-3.5 py-2">
            <div className="flex items-center justify-between text-[11px]">
              <span className="inline-flex items-center gap-1.5 text-slate-500 dark:text-slate-300/80">
                <span className="h-1.5 w-1.5 rounded-full bg-rose-500" />
                风险评级资产
              </span>
              <span className="font-mono tabular-nums text-rose-600 dark:text-rose-200 font-medium">
                严重 {OVERVIEW_STATS.riskRatedAssets.byRating[0].count} · 高危{' '}
                {OVERVIEW_STATS.riskRatedAssets.byRating[1].count}
              </span>
            </div>
            <div className="mt-0.5 flex items-baseline justify-between gap-2">
              <p className="text-[17px] font-semibold font-mono tabular-nums text-slate-900 dark:text-white leading-tight">
                {OVERVIEW_STATS.riskRatedAssets.total.toLocaleString()}
              </p>
              <span className="text-[11px] text-slate-400 dark:text-slate-300/65 tabular-nums">
                中高以上 {criticalAndHighAssetCount}
              </span>
            </div>
            <div className="mt-1.5 flex h-1.5 w-full overflow-hidden rounded-full bg-slate-200/65 dark:bg-white/[0.10] gap-0.5">
              <div
                className="h-full rounded-full bg-rose-500 dark:bg-rose-400"
                style={{ width: `${Math.max(4, criticalAssetPct)}%` }}
              />
              <div
                className="h-full rounded-full bg-amber-400 dark:bg-amber-300"
                style={{ width: `${highAssetPct}%` }}
              />
            </div>
          </div>

          <div className="rounded-xl bg-white/78 hover:bg-white/92 dark:bg-slate-950/45 dark:hover:bg-slate-900/70 backdrop-blur-xl border border-white/95 dark:border-white/[0.09] dark:hover:border-white/[0.16] ring-1 ring-slate-900/[0.04] dark:ring-white/[0.04] shadow-[inset_0_1.5px_0_rgba(255,255,255,0.98),inset_0_-1px_0_rgba(148,163,184,0.10),0_8px_20px_-8px_rgba(15,23,42,0.09),0_2px_6px_-2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.09),inset_0_-1px_0_rgba(0,0,0,0.40),0_8px_20px_-8px_rgba(0,0,0,0.55)] hover:-translate-y-[1px] transition-all px-3.5 py-2">
            <div className="flex items-center justify-between text-[11px]">
              <span className="inline-flex items-center gap-1.5 text-slate-500 dark:text-slate-300/80">
                <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
                漏洞总数
              </span>
              <span className="font-mono tabular-nums text-amber-600 dark:text-amber-200 font-medium">
                关键 {OVERVIEW_STATS.vulnByLevel[0].count} · 紧急{' '}
                {OVERVIEW_STATS.vulnByLevel[1].count}
              </span>
            </div>
            <div className="mt-0.5 flex items-baseline justify-between gap-2">
              <p className="text-[17px] font-semibold font-mono tabular-nums text-slate-900 dark:text-white leading-tight">
                {OVERVIEW_STATS.vulnTotal.toLocaleString()}
              </p>
              <span className="text-[11px] text-slate-400 dark:text-slate-300/65 tabular-nums">
                高危 {OVERVIEW_STATS.vulnByLevel[2].count}
              </span>
            </div>
            <div className="mt-1.5 flex h-1.5 w-full overflow-hidden rounded-full bg-slate-200/65 dark:bg-white/[0.10] gap-0.5">
              <div
                className="h-full rounded-full bg-amber-500 dark:bg-amber-300"
                style={{ width: `${keyVulnPct + urgentVulnPct}%` }}
              />
              <div
                className="h-full rounded-full bg-violet-500/75 dark:bg-violet-400"
                style={{ width: '18%' }}
              />
            </div>
          </div>

          <div className="rounded-xl bg-white/78 hover:bg-white/92 dark:bg-slate-950/45 dark:hover:bg-slate-900/70 backdrop-blur-xl border border-white/95 dark:border-white/[0.09] dark:hover:border-white/[0.16] ring-1 ring-slate-900/[0.04] dark:ring-white/[0.04] shadow-[inset_0_1.5px_0_rgba(255,255,255,0.98),inset_0_-1px_0_rgba(148,163,184,0.10),0_8px_20px_-8px_rgba(15,23,42,0.09),0_2px_6px_-2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.09),inset_0_-1px_0_rgba(0,0,0,0.40),0_8px_20px_-8px_rgba(0,0,0,0.55)] hover:-translate-y-[1px] transition-all px-3.5 py-2">
            <div className="flex items-center justify-between text-[11px]">
              <span className="inline-flex items-center gap-1.5 text-slate-500 dark:text-slate-300/80">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                已装 Agent
              </span>
              <span className="font-mono tabular-nums text-emerald-600 dark:text-emerald-200 font-medium">
                覆盖 {OVERVIEW_STATS.agentCoverage}%
              </span>
            </div>
            <div className="mt-0.5 flex items-baseline justify-between gap-2">
              <p className="text-[17px] font-semibold font-mono tabular-nums text-slate-900 dark:text-white leading-tight">
                {OVERVIEW_STATS.agentInstalled.toLocaleString()}
              </p>
              <span className="text-[11px] text-slate-400 dark:text-slate-300/65 tabular-nums">
                在线 {OVERVIEW_STATS.agentOnline} / 离线 {OVERVIEW_STATS.agentOffline}
              </span>
            </div>
            <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-200/65 dark:bg-white/[0.10]">
              <div
                className="h-full rounded-full bg-emerald-500 dark:bg-emerald-400"
                style={{ width: `${OVERVIEW_STATS.agentCoverage}%` }}
              />
            </div>
          </div>

          <div className="rounded-xl bg-white/78 hover:bg-white/92 dark:bg-slate-950/45 dark:hover:bg-slate-900/70 backdrop-blur-xl border border-white/95 dark:border-white/[0.09] dark:hover:border-white/[0.16] ring-1 ring-slate-900/[0.04] dark:ring-white/[0.04] shadow-[inset_0_1.5px_0_rgba(255,255,255,0.98),inset_0_-1px_0_rgba(148,163,184,0.10),0_8px_20px_-8px_rgba(15,23,42,0.09),0_2px_6px_-2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.09),inset_0_-1px_0_rgba(0,0,0,0.40),0_8px_20px_-8px_rgba(0,0,0,0.55)] hover:-translate-y-[1px] transition-all px-3.5 py-2">
            <div className="flex items-center justify-between text-[11px]">
              <span className="inline-flex items-center gap-1.5 text-slate-500 dark:text-slate-300/80">
                <span className="h-1.5 w-1.5 rounded-full bg-violet-500" />
                暴露服务
              </span>
              <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200 font-medium">
                公网 {exposedPublicPct}%
              </span>
            </div>
            <div className="mt-0.5 flex items-baseline justify-between gap-2">
              <p className="text-[17px] font-semibold font-mono tabular-nums text-slate-900 dark:text-white leading-tight">
                {OVERVIEW_STATS.exposedServices.toLocaleString()}
              </p>
              <span className="text-[11px] text-slate-400 dark:text-slate-300/65 tabular-nums">
                公网 {OVERVIEW_STATS.exposedPublic} · 高危端口 {OVERVIEW_STATS.exposedHighRiskPorts}
              </span>
            </div>
            <div className="mt-1.5 flex h-1.5 w-full overflow-hidden rounded-full bg-slate-200/65 dark:bg-white/[0.10] gap-0.5">
              <div
                className="h-full rounded-full bg-violet-500 dark:bg-violet-400"
                style={{ width: `${exposedPublicPct}%` }}
              />
              <div
                className="h-full rounded-full bg-amber-400 dark:bg-amber-300/85"
                style={{
                  width: `${Math.round(
                    (OVERVIEW_STATS.exposedHighRiskPorts / OVERVIEW_STATS.exposedServices) * 100,
                  )}%`,
                }}
              />
            </div>
          </div>
        </div>
      </section>

      {/* ===== 2. 8 维聚焦切换轨（清净白卡 + 柔和磨砂紫罗兰聚焦态，深色模式同步深空卡与霓虹紫罗兰聚焦态） ===== */}
      <section className="shrink-0 grid grid-cols-1 xl:grid-cols-2 gap-3">
        {[
          { title: '日常运营', items: dailyTiles },
          { title: '常态风险治理', items: governanceTiles },
        ].map((group) => (
          <div key={group.title} className="space-y-1.5">
            <span className="px-1 inline-flex items-center gap-1.5 text-[11px] font-medium text-slate-400 dark:text-slate-400">
              <span className="h-1 w-1 rounded-full bg-slate-400/70 dark:bg-slate-500" />
              {group.title}
            </span>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {group.items.map((tile) => {
                const Icon = tile.icon;
                const active = activeQueue === tile.id;
                return (
                  <button
                    key={tile.id}
                    type="button"
                    onClick={() => handleSelectTile(tile.id)}
                    className={`group text-left rounded-xl px-2.5 py-2 transition-all flex items-center justify-between gap-2 ${
                      active
                        ? 'bg-gradient-to-r from-[#F4F0FF] to-[#ECE5FF] dark:from-violet-600/28 dark:to-purple-600/20 border border-violet-400/75 dark:border-violet-400/55 shadow-[inset_0_1px_0_rgba(255,255,255,0.9),0_6px_16px_-8px_rgba(124,58,237,0.24)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.14),0_8px_20px_-8px_rgba(124,58,237,0.45)]'
                        : 'bg-white/95 dark:bg-[#172136]/85 border border-slate-200/85 dark:border-white/[0.08] shadow-[0_2px_6px_-3px_rgba(15,23,42,0.04)] dark:shadow-[0_4px_12px_-6px_rgba(0,0,0,0.45)] hover:border-violet-300/70 dark:hover:border-violet-400/40 hover:bg-white dark:hover:bg-[#1D2942]'
                    }`}
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <span
                        className={`inline-flex h-6 w-6 items-center justify-center rounded-lg shrink-0 transition-colors ${
                          active
                            ? 'bg-violet-600 text-white shadow-2xs'
                            : 'bg-slate-100/85 dark:bg-white/[0.06] text-slate-500 dark:text-slate-400 group-hover:bg-violet-50 dark:group-hover:bg-violet-500/20 group-hover:text-violet-600 dark:group-hover:text-violet-300'
                        }`}
                      >
                        <Icon className="w-3.5 h-3.5 shrink-0" />
                      </span>
                      <span
                        className={`text-xs font-medium truncate ${
                          active ? 'text-violet-950 dark:text-white font-semibold' : 'text-slate-700 dark:text-slate-200'
                        }`}
                      >
                        {tile.label}
                      </span>
                    </div>
                    <span
                      className={`text-[15px] font-semibold font-mono tabular-nums shrink-0 ${
                        active ? 'text-violet-700 dark:text-violet-200' : 'text-slate-900 dark:text-slate-100'
                      }`}
                    >
                      {tile.count}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </section>

      {/* ===== 3. 首页非列表空间舞台 ===== */}
      <section className="flex-1 min-h-0 flex flex-col gap-2">
        <div className="shrink-0 flex flex-wrap items-center justify-between gap-3 px-0.5">
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="inline-flex h-8 w-8 items-center justify-center rounded-xl shrink-0 bg-[#F4F0FF] dark:bg-violet-500/20 border border-violet-200/80 dark:border-violet-400/25 text-violet-700 dark:text-violet-300">
              <activeMeta.icon className="w-4 h-4" />
            </span>
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
                  {activeMeta.label}
                </h2>
                <span className="text-xs font-mono tabular-nums text-slate-400">
                  {totalFilteredCount} 项
                </span>
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 truncate">{activeMeta.hint}</p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={queueSearch}
                onChange={(e) => {
                  setQueueSearch(e.target.value);
                  setCurrentPage(1);
                }}
                placeholder="检索 IP / CVE / 资产..."
                className="h-8 w-44 sm:w-52 pl-8 pr-3 rounded-xl bg-white/95 dark:bg-[#172136]/90 border border-slate-200/85 dark:border-white/[0.09] text-xs text-slate-800 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:border-violet-400 dark:focus:border-violet-400/70"
              />
            </div>

            <button
              type="button"
              onClick={() => {
                setQuickFilterOnly((v) => !v);
                setCurrentPage(1);
              }}
              className={`h-8 px-3 rounded-xl text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                quickFilterOnly
                  ? 'bg-violet-600 text-white shadow-xs'
                  : 'bg-white/95 dark:bg-[#172136]/90 border border-slate-200/85 dark:border-white/[0.09] text-slate-600 dark:text-slate-300 hover:border-violet-300/70 dark:hover:border-violet-400/45 hover:bg-white dark:hover:bg-[#1D2942] dark:hover:text-white'
              }`}
            >
              {activeMeta.quickFilterLabel}
            </button>

            {totalPages > 1 && (
              <div className="flex items-center gap-1 rounded-xl bg-white/95 dark:bg-[#172136]/90 border border-slate-200/85 dark:border-white/[0.09] p-0.5">
                <button
                  type="button"
                  disabled={safePage <= 1}
                  onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                  aria-label="上一页"
                  className="h-7 w-7 inline-flex items-center justify-center rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/[0.08] disabled:opacity-35 disabled:pointer-events-none transition-colors"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                </button>
                <span className="px-1.5 text-xs font-mono tabular-nums text-slate-600 dark:text-slate-300">
                  {safePage} / {totalPages}
                </span>
                <button
                  type="button"
                  disabled={safePage >= totalPages}
                  onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                  aria-label="下一页"
                  className="h-7 w-7 inline-flex items-center justify-center rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-white/[0.08] disabled:opacity-35 disabled:pointer-events-none transition-colors"
                >
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            )}
          </div>
        </div>

        <div className="flex-1 min-h-0 flex flex-col p-0.5 overflow-y-auto lg:overflow-hidden">
          {renderSpatialBentoStage()}
        </div>
      </section>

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

          {filteredLiveBlocks.length === 0 ? (
            <div className="py-12 text-center text-[13px] text-slate-400">
              {blockEnabled ? '暂无匹配的阻断记录' : '实时阻断已关闭，暂无阻断记录'}
            </div>
          ) : (
            <div className="grid grid-cols-1 gap-2">
              {filteredLiveBlocks.map((row) => (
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
        onDeploy={({ ruleName, action }) =>
          pushToast('success', `已下发规则（${action}）`, ruleName)
        }
      />

      <AegisToastViewport
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
