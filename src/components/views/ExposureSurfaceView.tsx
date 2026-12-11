import React, { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import {
  AlertTriangle,
  ArrowRight,
  ArrowUpRight,
  Ban,
  BellRing,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  CornerDownRight,
  Crosshair,
  Eye,
  Globe,
  Hash,
  KeyRound,
  Lock,
  Maximize2,
  Minimize2,
  Network,
  Plus,
  Radar,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
  Wrench,
  X,
  XCircle,
} from 'lucide-react';
import { useIncident, type IncidentRiskItem } from '../../context/IncidentContext';
import { useRiskDiscovery } from '../../context/RiskDiscoveryContext';
import {
  exposurePortToIncident,
  exposureVulnToIncident,
  exposureWeakToIncident,
  resolveIncidentAsset,
} from '../../data/incidentAssets';
import { buildAssetDetailBundle } from '../../data/assetDetailData';
import {
  INITIAL_EXPOSURE_ASSETS,
  type DiscoverySource,
  type ExposureAssetRecord,
  type ExposureVulnDetail,
  type RemediationActionType,
  type RemediationStatus,
} from '../../data/exposureAssets';
import { PageHeader, VULN_LEVEL_META, VulnLevel, VulnLevelText } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisCheckbox,
  AegisDrawer,
  AegisEmptyState,
  AegisInput,
  AegisModal,
  AegisPagination,
  AegisRadioGroup,
  AegisSelect,
  AegisSwitch,
  AegisTable,
  AegisTabs,
  AegisToastItem,
  AegisToastTone,
  AegisToastVariant,
  AegisToastViewport,
} from '../ui';

type PassiveNdrStatus = 'healthy' | 'no-traffic' | 'error';
interface EasmScanTask {
  id: string;
  ipRange: string;
  portMode: 'top100' | 'all' | 'custom';
  portLabel: string;
  probeTag: string;
  ntaVerified: boolean;
  status: 'running' | 'completed' | 'failed';
  progress: number;
  stageText: string;
  startedAt: string;
  foundCount: number;
  mergedCount: number;
  errorMessage?: string;
}

const INITIAL_EASM_TASKS: EasmScanTask[] = [
  {
    id: 'EASM-20261201-01',
    ipRange: '203.0.113.10/29',
    portMode: 'custom',
    portLabel: '21, 22, 23, 80, 443, 1433, 3306, 3389, 5432, 6379, 8080, 8443, 9000, 9200, 27017',
    probeTag: 'EASM-NTA-8821',
    ntaVerified: true,
    status: 'completed',
    progress: 100,
    stageText: '已完成：NTA 捕获 2 条带标记映射并去重入库',
    startedAt: '今天 10:18',
    foundCount: 3,
    mergedCount: 2,
  },
  {
    id: 'EASM-20261130-03',
    ipRange: '198.51.100.80/28',
    portMode: 'custom',
    portLabel: '22, 80, 443, 3389, 6379',
    probeTag: 'EASM-NTA-7704',
    ntaVerified: true,
    status: 'failed',
    progress: 42,
    stageText: 'NTA 标记回传通道握手超时',
    startedAt: '昨天 16:40',
    foundCount: 0,
    mergedCount: 0,
    errorMessage: 'EASM 调度网关返回 HTTP 504，未能收取探测回包。',
  },
  {
    id: 'EASM-20261128-01',
    ipRange: '198.51.100.0/26',
    portMode: 'top100',
    portLabel: 'Top 100 高危端口',
    probeTag: 'EASM-NTA-6932',
    ntaVerified: true,
    status: 'completed',
    progress: 100,
    stageText: '已完成：核验 14 个公网映射，未新增盲区暴露',
    startedAt: '11-28 15:20',
    foundCount: 0,
    mergedCount: 0,
  },
  {
    id: 'EASM-20261125-04',
    ipRange: '203.0.113.64/26',
    portMode: 'custom',
    portLabel: '80, 443, 8000-8090, 8443, 9000-9010',
    probeTag: 'EASM-NTA-6190',
    ntaVerified: true,
    status: 'completed',
    progress: 100,
    stageText: '已完成：识别 1 条边缘测试网关映射并合并台账',
    startedAt: '11-25 11:05',
    foundCount: 1,
    mergedCount: 1,
  },
  {
    id: 'EASM-20261120-02',
    ipRange: '192.0.2.0/24',
    portMode: 'all',
    portLabel: '1–65535 全端口',
    probeTag: 'EASM-NTA-5408',
    ntaVerified: true,
    status: 'completed',
    progress: 100,
    stageText: '已完成：周期性双向 NAT 补盲复核完成',
    startedAt: '11-20 09:30',
    foundCount: 0,
    mergedCount: 0,
  },
];

const PASSIVE_STATUS_META: Record<
  PassiveNdrStatus,
  {
    dotClass: string;
    pillClass: string;
    textClass: string;
    icon: React.ComponentType<{ className?: string }>;
    shortLabel: string;
    message: string;
  }
> = {
  healthy: {
    dotClass: 'bg-emerald-500',
    pillClass: 'border-slate-200/85 dark:border-white/10 bg-white/80 dark:bg-slate-900/75',
    textClass: 'text-slate-700 dark:text-slate-200',
    icon: CheckCircle2,
    shortLabel: '绿灯',
    message:
      '被动流量分析运行中：NDR 服务正常，已检测到有效流量接入。当前正在实时识别互联网暴露面。',
  },
  'no-traffic': {
    dotClass: 'bg-amber-500',
    pillClass:
      'border-amber-300/80 dark:border-amber-500/30 bg-amber-50/75 dark:bg-amber-500/[0.06]',
    textClass: 'text-amber-900 dark:text-amber-200',
    icon: AlertTriangle,
    shortLabel: '黄灯',
    message:
      '被动流量分析待生效：NDR 服务正常，但未检测到有效流量接入。请检查流量镜像配置或等待流量产生。',
  },
  error: {
    dotClass: 'bg-rose-500',
    pillClass: 'border-rose-300/80 dark:border-rose-500/30 bg-rose-50/75 dark:bg-rose-500/[0.06]',
    textClass: 'text-rose-900 dark:text-rose-200',
    icon: XCircle,
    shortLabel: '红灯',
    message:
      '被动流量分析已停止：NDR 服务异常或流量接入中断，无法识别暴露面。请检查 NDR 服务状态或联系管理员。',
  },
};

const SOURCE_LABEL: Record<DiscoverySource, string> = {
  passive: '被动流量',
  easm: 'EASM 扫描',
  merged: '被动 + EASM',
  manual: '手动新增',
};

function hasPublicEndpoint(r: ExposureAssetRecord): boolean {
  return r.source !== 'passive' && Boolean(r.externalIp) && typeof r.externalPort === 'number';
}

function formatAssetEndpoint(r: ExposureAssetRecord): string {
  return hasPublicEndpoint(r)
    ? `${r.externalIp}:${r.externalPort}`
    : `${r.internalIp}:${r.internalPort}`;
}

const REMEDIATION_META: Record<
  RemediationStatus,
  { label: string; shortLabel: string; textClass: string }
> = {
  pending: {
    label: '待处置',
    shortLabel: '待处置',
    textClass: 'text-amber-700 dark:text-amber-400',
  },
  'vuln-ticket': {
    label: '已转漏洞修复',
    shortLabel: '已转工单',
    textClass: 'text-slate-700 dark:text-slate-200',
  },
  'monitor-dispatched': {
    label: '专项监控中',
    shortLabel: '监控中',
    textClass: 'text-slate-700 dark:text-slate-200',
  },
  'block-enforced': {
    label: '已联动阻断',
    shortLabel: '已阻断',
    textClass: 'text-emerald-700 dark:text-emerald-400',
  },
  'pentest-verified': {
    label: '渗透已验证',
    shortLabel: '已验证',
    textClass: 'text-slate-700 dark:text-slate-200',
  },
};

function renderRemediationCell(r: ExposureAssetRecord) {
  const meta = REMEDIATION_META[r.remediationStatus];
  const hasFailedLog = r.dispatchLogs.some((l) => l.status === 'failed');

  if (hasFailedLog) {
    return (
      <div className="min-w-0 whitespace-nowrap">
        <div className="leading-5 inline-flex items-center gap-1 text-xs font-medium text-rose-600 dark:text-rose-400">
          <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
          <span>同步异常</span>
        </div>
        <p className="mt-0.5 leading-4 text-[11px] text-rose-500/80 dark:text-rose-400/80">
          规则下发失败
        </p>
      </div>
    );
  }

  const subText =
    r.pentestStatus === 'running'
      ? '深渗验证中'
      : r.pentestStatus === 'completed'
      ? '深渗已验证'
      : r.dispatchLogs[0]
      ? r.dispatchLogs[0].time
      : '待下发策略';

  return (
    <div className="min-w-0 whitespace-nowrap">
      <div className={`leading-5 text-xs font-medium ${meta.textClass}`}>
        {meta.shortLabel}
      </div>
      <p
        className={`mt-0.5 leading-4 text-[11px] tabular-nums ${
          r.pentestStatus === 'running'
            ? 'text-violet-600 dark:text-violet-400 font-medium'
            : 'font-mono text-slate-400 dark:text-slate-500'
        }`}
      >
        {subText}
      </p>
    </div>
  );
}

type SeverityFilterValue = 'all' | VulnLevel | 'none';

function sortVulnsForDisplay(vulns: ExposureVulnDetail[]): ExposureVulnDetail[] {
  return [...vulns].sort((a, b) => {
    const rankDiff = VULN_LEVEL_META[b.severity].rank - VULN_LEVEL_META[a.severity].rank;
    if (rankDiff !== 0) return rankDiff;
    const expDiff = (b.hasExp ? 1 : 0) - (a.hasExp ? 1 : 0);
    if (expDiff !== 0) return expDiff;
    return b.cvss - a.cvss;
  });
}

function getTopVuln(vulns: ExposureVulnDetail[]): ExposureVulnDetail | null {
  if (vulns.length === 0) return null;
  return sortVulnsForDisplay(vulns)[0];
}

function getMaxVulnRank(vulns: ExposureVulnDetail[]): number {
  if (vulns.length === 0) return 0;
  return Math.max(...vulns.map((v) => VULN_LEVEL_META[v.severity].rank));
}

function hasKeyVulnLevel(asset: ExposureAssetRecord): boolean {
  return asset.vulns.some((v) => v.severity === 'key-vuln');
}

function isValidIpOrCidrList(raw: string): boolean {
  const parts = raw
    .split(/[,，\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (parts.length === 0) return false;
  const ipv4CidrRegex =
    /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(\/([1-9]|[12]\d|3[0-2]))?$/;
  return parts.every((p) => ipv4CidrRegex.test(p));
}

function isValidPortSpec(raw: string): boolean {
  const parts = raw
    .split(/[,，\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (parts.length === 0) return false;
  return parts.every((p) => {
    if (/^\d+$/.test(p)) {
      const n = Number(p);
      return n >= 1 && n <= 65535;
    }
    const range = p.match(/^(\d+)-(\d+)$/);
    if (!range) return false;
    const a = Number(range[1]);
    const b = Number(range[2]);
    return a >= 1 && b <= 65535 && a <= b;
  });
}

const HIGH_RISK_EXPOSURE_PORTS = new Set([
  21, 22, 23, 445, 1433, 1521, 2375, 3306, 3389, 5432, 6379, 8080, 9000, 9200, 27017,
]);

function isValidIpv4Address(raw: string): boolean {
  const ipv4Regex =
    /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  return ipv4Regex.test(raw.trim());
}

export function ExposureSurfaceView({ onOpenIncident }: { onOpenIncident?: () => void } = {}) {
  const { tickets, createOrUpdateIpIncident, createSingleRiskIncident, setSelectedTicketId } = useIncident();
  const {
    assetList,
    vulnRecords,
    assetVulns,
    exposureAssets: sourceAssets,
    setExposureAssets: setAssets,
  } = useRiskDiscovery();
  const prefersReducedMotion = useReducedMotion();

  // Toast
  const [toasts, setToasts] = useState<AegisToastItem[]>([]);
  const pushToast = (
    tone: AegisToastTone,
    title: string,
    description?: string,
    variant: AegisToastVariant = description ? 'aurora-pill-detail' : 'aurora-pill'
  ) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [...prev.slice(-4), { id, variant, tone, title, description }]);
  };

  // Passive NDR & NAT blind-spot state
  const [passiveStatus, setPassiveStatus] = useState<PassiveNdrStatus>('healthy');
  const [showNatNotice, setShowNatNotice] = useState(true);
  const [natTooltipOpen, setNatTooltipOpen] = useState(false);
  const [syncingPassive, setSyncingPassive] = useState(false);

  // Core data (synced via RiskDiscoveryContext with AssetDetailDrawer)
  const assets = useMemo(() => {
    const exposureTickets = tickets.filter((ticket) => ticket.sourceModule === '暴露面');
    return sourceAssets.map((asset): ExposureAssetRecord => {
      if (asset.remediationStatus !== 'pending') return asset;
      const hasTicket = exposureTickets.some((ticket) =>
        ticket.assetIp === asset.internalIp && (ticket.ticketScope === 'ip-comprehensive' ||
          ticket.riskItems.some((item) => item.id.startsWith(`${asset.id}:`)))
      );
      return hasTicket ? { ...asset, remediationStatus: 'vuln-ticket' } : asset;
    });
  }, [sourceAssets, tickets]);
  const [scanTasks, setScanTasks] = useState<EasmScanTask[]>(INITIAL_EASM_TASKS);

  // EASM Tasks Drawer & Running-Only Bottom-Right Dock
  const [easmTasksDrawerOpen, setEasmTasksDrawerOpen] = useState(false);
  const [easmTaskFilter, setEasmTaskFilter] = useState<'all' | 'running' | 'completed' | 'failed'>('all');
  const [easmDockVisible, setEasmDockVisible] = useState(true);
  const [easmDockExpanded, setEasmDockExpanded] = useState(false);
  const [easmTasksExpanded, setEasmTasksExpanded] = useState(true);
  const [allTasksDrawerOpen, setAllTasksDrawerOpen] = useState(false);
  const [taskHistorySearch, setTaskHistorySearch] = useState('');
  const [taskHistoryStatus, setTaskHistoryStatus] = useState<'all' | EasmScanTask['status']>('all');
  const [taskHistoryPage, setTaskHistoryPage] = useState(1);
  const [hoveredPortTooltip, setHoveredPortTooltip] = useState<{
    text: string;
    top: number;
    left: number;
  } | null>(null);

  // Filters, sort, selection & pagination
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<SeverityFilterValue>('all');
  const [sourceFilter, setSourceFilter] = useState<'all' | DiscoverySource>('all');
  const [timeFilter, setTimeFilter] = useState<'all' | '24h' | '7d' | '30d'>('all');
  const [remediationFilter, setRemediationFilter] = useState<'all' | RemediationStatus>('all');
  const [onlyHighRiskPort, setOnlyHighRiskPort] = useState(false);
  const [onlyKeyVuln, setOnlyKeyVuln] = useState(false);
  const [onlyWeakPassword, setOnlyWeakPassword] = useState(false);
  const [riskMatchMode, setRiskMatchMode] = useState<'any' | 'all'>('any');
  const [sortKey, setSortKey] = useState<string>('vulns');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('desc');
  const [selectedRowKeys, setSelectedRowKeys] = useState<string[]>([]);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);
  const tableFitRef = useRef<HTMLDivElement>(null);

  // Drawer tabs & endpoint copy feedback
  const [drawerTab, setDrawerTab] = useState<'vulns' | 'pentest'>('vulns');
  const [copiedEndpoint, setCopiedEndpoint] = useState<'ext' | 'int' | null>(null);

  // Expanded dropdown per-item governance states
  const [itemRuleActions, setItemRuleActions] = useState<Record<string, 'alert' | 'block'>>({
    'EXP-01:CVE-2022-0543': 'block',
  });
  const [weakPwdNotified, setWeakPwdNotified] = useState<Record<string, boolean>>({});
  const [portConverged, setPortConverged] = useState<Record<string, boolean>>({});
  const [activeRuleMenu, setActiveRuleMenu] = useState<{
    key: string;
    asset: ExposureAssetRecord;
    vuln: ExposureVulnDetail;
    top: number;
    left: number;
    openUp: boolean;
  } | null>(null);
  const ruleMenuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!activeRuleMenu) return;
    const handleOutside = (e: MouseEvent) => {
      if (ruleMenuRef.current?.contains(e.target as Node)) return;
      const targetEl = e.target as HTMLElement | null;
      if (targetEl?.closest(`[data-rule-trigger="${activeRuleMenu.key}"]`)) return;
      setActiveRuleMenu(null);
    };
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setActiveRuleMenu(null);
    };
    const handleScroll = () => setActiveRuleMenu(null);

    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleEsc);
    window.addEventListener('scroll', handleScroll, true);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleEsc);
      window.removeEventListener('scroll', handleScroll, true);
    };
  }, [activeRuleMenu]);

  // Discovery mode popover & Drawers & Modal
  const [discoveryMenuOpen, setDiscoveryMenuOpen] = useState(false);
  const discoveryMenuRef = useRef<HTMLDivElement>(null);
  const [easmDrawerOpen, setEasmDrawerOpen] = useState(false);
  const [pentestModalOpen, setPentestModalOpen] = useState(false);
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);

  useEffect(() => {
    if (!discoveryMenuOpen) return;
    const handleOutside = (e: MouseEvent) => {
      if (!discoveryMenuRef.current?.contains(e.target as Node)) {
        setDiscoveryMenuOpen(false);
      }
    };
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setDiscoveryMenuOpen(false);
    };
    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleEsc);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleEsc);
    };
  }, [discoveryMenuOpen]);

  // EASM Manual Authorization Form
  const [easmIpRange, setEasmIpRange] = useState('203.0.113.10/29');
  const [easmPortMode, setEasmPortMode] = useState<'top100' | 'all' | 'custom'>('top100');
  const [easmCustomPorts, setEasmCustomPorts] = useState('22, 80, 443, 3389, 6379');
  const [easmNtaChecked, setEasmNtaChecked] = useState(true);
  const [easmNtaProbeStatus, setEasmNtaProbeStatus] = useState<
    'idle' | 'checking' | 'verified' | 'failed'
  >('verified');
  const [easmManualConfirmed, setEasmManualConfirmed] = useState(false);
  const [easmSimulateFailure, setEasmSimulateFailure] = useState(false);
  const [easmSubmitAttempted, setEasmSubmitAttempted] = useState(false);
  const [easmApiError, setEasmApiError] = useState<string | null>(null);
  const [easmSubmitting, setEasmSubmitting] = useState(false);

  // Pentest Modal Form
  const [pentestTargetAssetId, setPentestTargetAssetId] = useState<string>('EXP-02');
  const [pentestCrossNetReady, setPentestCrossNetReady] = useState(true);
  const [pentestIdentityCode, setPentestIdentityCode] = useState('AEGIS-CUST-2026-PROD');
  const [pentestScopeNote, setPentestScopeNote] = useState('');
  const [pentestRunning, setPentestRunning] = useState(false);

  // Manual Add Exposure Modal Form (strictly constrained to existing asset IPs & existing ports)
  const [manualAddModalOpen, setManualAddModalOpen] = useState(false);
  const [manualAssetId, setManualAssetId] = useState<string>('');
  const [manualPortKey, setManualPortKey] = useState<string>('');
  const [manualExternalIp, setManualExternalIp] = useState('');
  const [manualExternalPort, setManualExternalPort] = useState('');
  const [manualNatBypass, setManualNatBypass] = useState(false);
  const [manualProtocol, setManualProtocol] = useState('');
  const [manualComponent, setManualComponent] = useState('');
  const [manualHasWeakPwd, setManualHasWeakPwd] = useState(false);
  const [manualWeakPwdNote, setManualWeakPwdNote] = useState('');
  const [manualSubmitAttempted, setManualSubmitAttempted] = useState(false);
  const [manualFormError, setManualFormError] = useState<string | null>(null);

  const selectedManualAsset = useMemo(
    () => assetList.find((a) => a.id === manualAssetId) ?? null,
    [assetList, manualAssetId]
  );

  const selectedManualBundle = useMemo(
    () =>
      selectedManualAsset
        ? buildAssetDetailBundle(selectedManualAsset, vulnRecords, assetVulns)
        : null,
    [selectedManualAsset, vulnRecords, assetVulns]
  );

  const selectedManualPort = useMemo(() => {
    if (!selectedManualBundle || !manualPortKey) return null;
    return (
      selectedManualBundle.ports.find((p) => `${p.port}:${p.protocol}` === manualPortKey) ?? null
    );
  }, [selectedManualBundle, manualPortKey]);

  const manualAssetOptions = useMemo(
    () =>
      assetList.map((a) => ({
        value: a.id,
        label: a.ip,
        hint: `${a.name} · ${a.ports.length} 个端口`,
      })),
    [assetList]
  );

  const manualPortOptions = useMemo(() => {
    if (!selectedManualBundle) return [];
    return selectedManualBundle.ports.map((p) => ({
      value: `${p.port}:${p.protocol}`,
      label: `:${p.port} (${p.service})`,
      hint: `${p.protocol} · ${p.exposures.length > 0 ? '已暴露 · ' : ''}${p.isAlive ? '存活' : '失活'}`,
    }));
  }, [selectedManualBundle]);

  const selectedAsset = useMemo(
    () => assets.find((a) => a.id === selectedAssetId) || null,
    [assets, selectedAssetId]
  );

  useEffect(() => {
    setCopiedEndpoint(null);
  }, [selectedAssetId]);

  const activeRiskFacetCount =
    Number(onlyHighRiskPort) + Number(onlyKeyVuln) + Number(onlyWeakPassword);

  // Base-filtered assets (before severity/risk facets) for accurate live facet counts
  const baseMatchedAssets = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return assets.filter((item) => {
      if (q) {
        const hasExt = hasPublicEndpoint(item);
        const hitIpPort =
          (hasExt &&
            (item.externalIp!.toLowerCase().includes(q) ||
              String(item.externalPort).includes(q) ||
              `${item.externalIp}:${item.externalPort}`.toLowerCase().includes(q))) ||
          item.internalIp.toLowerCase().includes(q) ||
          String(item.internalPort).includes(q) ||
          `${item.internalIp}:${item.internalPort}`.toLowerCase().includes(q);
        const hitMeta =
          item.assetName.toLowerCase().includes(q) ||
          item.component.toLowerCase().includes(q) ||
          item.protocol.toLowerCase().includes(q);
        const hitVuln = item.vulns.some(
          (v) => v.cve.toLowerCase().includes(q) || v.title.toLowerCase().includes(q)
        );
        if (!hitIpPort && !hitMeta && !hitVuln) return false;
      }
      if (sourceFilter !== 'all' && item.source !== sourceFilter) return false;
      if (timeFilter === '24h' && item.discoveredHoursAgo > 24) return false;
      if (timeFilter === '7d' && item.discoveredHoursAgo > 24 * 7) return false;
      if (timeFilter === '30d' && item.discoveredHoursAgo > 24 * 30) return false;
      if (remediationFilter !== 'all' && item.remediationStatus !== remediationFilter) {
        return false;
      }
      return true;
    });
  }, [assets, searchQuery, sourceFilter, timeFilter, remediationFilter]);

  const facetCounts = useMemo(() => {
    const severityCounts: Record<SeverityFilterValue, number> = {
      all: baseMatchedAssets.length,
      'key-vuln': 0,
      urgent: 0,
      high: 0,
      medium: 0,
      low: 0,
      none: 0,
    };
    let highRiskPort = 0;
    let keyVuln = 0;
    let weakPassword = 0;

    baseMatchedAssets.forEach((item) => {
      if (item.isHighRiskPort) highRiskPort += 1;
      if (hasKeyVulnLevel(item)) keyVuln += 1;
      if (item.hasWeakPassword) weakPassword += 1;
      const top = getTopVuln(item.vulns);
      if (top) {
        severityCounts[top.severity] += 1;
      } else {
        severityCounts.none += 1;
      }
    });

    return { severityCounts, highRiskPort, keyVuln, weakPassword };
  }, [baseMatchedAssets]);

  // Filtered & sorted rows
  const filteredAssets = useMemo(() => {
    const matched = baseMatchedAssets.filter((item) => {
      if (severityFilter !== 'all') {
        const top = getTopVuln(item.vulns);
        if (severityFilter === 'none') {
          if (top !== null) return false;
        } else if (!top || top.severity !== severityFilter) {
          return false;
        }
      }
      if (activeRiskFacetCount > 0) {
        const checks: boolean[] = [];
        if (onlyHighRiskPort) checks.push(item.isHighRiskPort);
        if (onlyKeyVuln) checks.push(hasKeyVulnLevel(item));
        if (onlyWeakPassword) checks.push(Boolean(item.hasWeakPassword));
        if (riskMatchMode === 'all') {
          if (!checks.every(Boolean)) return false;
        } else {
          if (!checks.some(Boolean)) return false;
        }
      }
      return true;
    });

    const dir = sortOrder === 'asc' ? 1 : -1;
    return [...matched].sort((a, b) => {
      if (sortKey === 'vulns') {
        const rankDiff = (getMaxVulnRank(a.vulns) - getMaxVulnRank(b.vulns)) * dir;
        if (rankDiff !== 0) return rankDiff;
        const riskScoreA =
          (a.isHighRiskPort ? 2 : 0) + (a.hasWeakPassword ? 1 : 0) + a.vulns.length;
        const riskScoreB =
          (b.isHighRiskPort ? 2 : 0) + (b.hasWeakPassword ? 1 : 0) + b.vulns.length;
        if (riskScoreA !== riskScoreB) return (riskScoreA - riskScoreB) * dir;
        return a.discoveredHoursAgo - b.discoveredHoursAgo;
      }
      if (sortKey === 'source') {
        return (a.discoveredHoursAgo - b.discoveredHoursAgo) * dir;
      }
      return 0;
    });
  }, [
    baseMatchedAssets,
    severityFilter,
    activeRiskFacetCount,
    onlyHighRiskPort,
    onlyKeyVuln,
    onlyWeakPassword,
    riskMatchMode,
    sortKey,
    sortOrder,
  ]);

  const totalPages = Math.max(1, Math.ceil(filteredAssets.length / pageSize));
  const pagedAssets = useMemo(() => {
    const safePage = Math.min(page, totalPages);
    const start = (safePage - 1) * pageSize;
    return filteredAssets.slice(start, start + pageSize);
  }, [filteredAssets, page, pageSize, totalPages]);

  useEffect(() => {
    const el = tableFitRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const updateFitRows = (availableHeight: number) => {
      if (window.innerWidth < 1024) {
        setPageSize((prev) => (prev === 5 ? prev : 5));
        return;
      }
      const fit = Math.max(2, Math.min(12, Math.floor((availableHeight - 42) / 60)));
      setPageSize((prev) => (prev === fit ? prev : fit));
    };
    updateFitRows(el.clientHeight);
    const observer = new ResizeObserver((entries) => {
      for (const entry of entries) updateFitRows(entry.contentRect.height);
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    setPage(1);
  }, [
    searchQuery,
    severityFilter,
    sourceFilter,
    timeFilter,
    remediationFilter,
    onlyHighRiskPort,
    onlyKeyVuln,
    onlyWeakPassword,
    riskMatchMode,
  ]);

  const pendingCount = useMemo(
    () => assets.filter((a) => a.remediationStatus === 'pending').length,
    [assets]
  );

  const hasActiveFilter = Boolean(
    searchQuery.trim() ||
      severityFilter !== 'all' ||
      sourceFilter !== 'all' ||
      timeFilter !== 'all' ||
      remediationFilter !== 'all' ||
      onlyHighRiskPort ||
      onlyKeyVuln ||
      onlyWeakPassword
  );

  const resetFilters = () => {
    setSearchQuery('');
    setSeverityFilter('all');
    setSourceFilter('all');
    setTimeFilter('all');
    setRemediationFilter('all');
    setOnlyHighRiskPort(false);
    setOnlyKeyVuln(false);
    setOnlyWeakPassword(false);
  };

  const handleSort = (key: string) => {
    if (sortKey === key) {
      setSortOrder((prev) => (prev === 'desc' ? 'asc' : 'desc'));
    } else {
      setSortKey(key);
      setSortOrder('desc');
    }
  };

  const handleToggleRow = (id: string) => {
    setSelectedRowKeys((prev) =>
      prev.includes(id) ? prev.filter((k) => k !== id) : [...prev, id]
    );
  };

  const handleToggleAllVisible = () => {
    const visibleIds = pagedAssets.map((r) => r.id);
    const allChecked = visibleIds.length > 0 && visibleIds.every((id) => selectedRowKeys.includes(id));
    if (allChecked) {
      setSelectedRowKeys((prev) => prev.filter((id) => !visibleIds.includes(id)));
    } else {
      setSelectedRowKeys((prev) => Array.from(new Set([...prev, ...visibleIds])));
    }
  };

  // Deduplicated merge (1.2.6)
  const mergeExposureFindings = (incoming: ExposureAssetRecord[]) => {
    let addedCount = 0;
    let mergedCount = 0;
    setAssets((prev) => {
      const next = [...prev];
      incoming.forEach((candidate) => {
        const idx = next.findIndex((row) => {
          const sameInternal =
            row.internalIp === candidate.internalIp &&
            row.internalPort === candidate.internalPort;
          if (!sameInternal) return false;
          if (!hasPublicEndpoint(row) || !hasPublicEndpoint(candidate)) return true;
          return (
            row.externalIp === candidate.externalIp &&
            row.externalPort === candidate.externalPort
          );
        });
        if (idx >= 0) {
          mergedCount += 1;
          const existing = next[idx];
          next[idx] = {
            ...existing,
            externalIp: existing.externalIp || candidate.externalIp,
            externalPort: existing.externalPort ?? candidate.externalPort,
            source: existing.source === candidate.source ? existing.source : 'merged',
            discoveredAt: '刚刚更新',
            discoveredHoursAgo: 0,
            natBypass: existing.natBypass || candidate.natBypass,
            hasWeakPassword: existing.hasWeakPassword || candidate.hasWeakPassword,
            weakPasswordNote: existing.weakPasswordNote || candidate.weakPasswordNote,
            probeTag: candidate.probeTag || existing.probeTag,
          };
        } else {
          addedCount += 1;
          next.unshift(candidate);
        }
      });
      return next;
    });
    return { addedCount, mergedCount };
  };

  // Manual passive sync
  const handleSyncPassiveAlerts = () => {
    if (syncingPassive) return;
    setSyncingPassive(true);
    setTimeout(() => setSyncingPassive(false), 450);

    if (passiveStatus === 'error') {
      pushToast('error', '被动同步失败', 'NDR 服务异常，暂无法收取暴露告警。');
      return;
    }
    if (passiveStatus === 'no-traffic') {
      pushToast('warning', '未检测到新告警', 'NDR 暂无流量接入，请核查镜像配置。');
      return;
    }
    const { addedCount, mergedCount } = mergeExposureFindings([
      {
        id: `EXP-P-${Date.now().toString().slice(-4)}`,
        internalIp: '10.24.55.18',
        internalPort: 8080,
        assetName: 'jenkins-ci-master-01',
        protocol: 'HTTP / Jetty',
        component: 'Jenkins 2.414.1',
        isHighRiskPort: true,
        highRiskPortReason: 'CI/CD 控制台端口直接暴露公网',
        isHighRiskComponent: true,
        hasWeakPassword: false,
        source: 'passive',
        discoveredAt: '刚刚',
        discoveredHoursAgo: 0,
        severity: 'key-vuln',
        priorityBoosted: true,
        remediationStatus: 'pending',
        pentestStatus: 'idle',
        vulns: [
          {
            cve: 'CVE-2024-23897',
            title: 'Jenkins CLI 任意文件读取漏洞',
            cvss: 9.8,
            severity: 'key-vuln',
            component: 'Jenkins 2.414.1',
            hasExp: true,
            description: 'Jenkins 内置 args4j 命令行解析器会将 @ 前缀参数替换为文件内容，攻击者可匿名读取服务器密钥及配置文件。',
            fixAdvice: '升级至 >= 2.442 并收回公网 8080 端口映射',
          },
        ],
        dispatchLogs: [],
      },
    ]);
    pushToast('success', '被动暴露告警已同步', `新增 ${addedCount} 条 · 合并 ${mergedCount} 条`);
  };

  // NTA capture check
  const handleVerifyNta = (simulateFail = false) => {
    setEasmNtaProbeStatus('checking');
    setTimeout(() => {
      if (simulateFail) {
        setEasmNtaProbeStatus('failed');
        setEasmNtaChecked(false);
        pushToast('error', 'NTA 未捕获测试标记', '请核查内网旁路抓包位置。');
      } else {
        setEasmNtaProbeStatus('verified');
        setEasmNtaChecked(true);
        pushToast('success', 'NTA 流量采集就绪');
      }
    }, 500);
  };

  const openEasmAuthDrawer = () => {
    setDiscoveryMenuOpen(false);
    setSelectedAssetId(null);
    setEasmTasksDrawerOpen(false);
    setAllTasksDrawerOpen(false);
    setPentestModalOpen(false);
    setEasmSubmitAttempted(false);
    setEasmApiError(null);
    setEasmDrawerOpen(true);
  };

  const openEasmTasksDrawer = () => {
    setDiscoveryMenuOpen(false);
    setSelectedAssetId(null);
    setEasmDrawerOpen(false);
    setPentestModalOpen(false);
    setManualAddModalOpen(false);
    setEasmTasksDrawerOpen(true);
  };

  const applyManualPortDefaults = (
    assetObj: (typeof assetList)[number] | null,
    portKey: string
  ) => {
    if (!assetObj) {
      setManualProtocol('');
      setManualComponent('');
      return;
    }
    const bundle = buildAssetDetailBundle(assetObj, vulnRecords, assetVulns);
    const matched = bundle.ports.find((p) => `${p.port}:${p.protocol}` === portKey);
    if (matched) {
      setManualProtocol(`${matched.protocol} / ${matched.service.toUpperCase()}`);
      setManualComponent(matched.version);
    } else {
      setManualProtocol('');
      setManualComponent('');
    }
  };

  const openManualAddModal = () => {
    setDiscoveryMenuOpen(false);
    setSelectedAssetId(null);
    setEasmDrawerOpen(false);
    setEasmTasksDrawerOpen(false);
    setAllTasksDrawerOpen(false);
    setPentestModalOpen(false);

    const defaultAsset = assetList.find((a) => a.ports.length > 0) ?? assetList[0] ?? null;
    const defaultBundle = defaultAsset
      ? buildAssetDetailBundle(defaultAsset, vulnRecords, assetVulns)
      : null;
    const firstPort = defaultBundle?.ports[0] ?? null;
    const firstPortKey = firstPort ? `${firstPort.port}:${firstPort.protocol}` : '';

    setManualAssetId(defaultAsset?.id ?? '');
    setManualPortKey(firstPortKey);
    setManualProtocol(
      firstPort ? `${firstPort.protocol} / ${firstPort.service.toUpperCase()}` : ''
    );
    setManualComponent(firstPort ? firstPort.version : '');
    setManualExternalIp('');
    setManualExternalPort('');
    setManualNatBypass(false);
    setManualHasWeakPwd(false);
    setManualWeakPwdNote('');
    setManualSubmitAttempted(false);
    setManualFormError(null);
    setManualAddModalOpen(true);
  };

  const handleManualAssetChange = (nextAssetId: string) => {
    setManualAssetId(nextAssetId);
    setManualFormError(null);
    const nextAsset = assetList.find((a) => a.id === nextAssetId) ?? null;
    if (!nextAsset || nextAsset.ports.length === 0) {
      setManualPortKey('');
      setManualProtocol('');
      setManualComponent('');
      return;
    }
    const nextBundle = buildAssetDetailBundle(nextAsset, vulnRecords, assetVulns);
    const firstPort = nextBundle.ports[0];
    const nextPortKey = firstPort ? `${firstPort.port}:${firstPort.protocol}` : '';
    setManualPortKey(nextPortKey);
    applyManualPortDefaults(nextAsset, nextPortKey);
  };

  const handleManualPortChange = (nextPortKey: string) => {
    setManualPortKey(nextPortKey);
    setManualFormError(null);
    applyManualPortDefaults(selectedManualAsset, nextPortKey);
  };

  const handleSubmitManualExposure = () => {
    setManualSubmitAttempted(true);
    setManualFormError(null);

    if (!selectedManualAsset) {
      setManualFormError('请选择已有的资产 IP');
      return;
    }
    if (!selectedManualPort) {
      setManualFormError('请选择该资产下已有的端口作为内网端口');
      return;
    }

    const extIp = manualExternalIp.trim();
    const extPortRaw = manualExternalPort.trim();
    const hasExtIp = Boolean(extIp);
    const hasExtPort = Boolean(extPortRaw);

    if (hasExtIp !== hasExtPort) {
      setManualFormError('公网 IP 与公网端口需同时填写，或均留空仅录入内网端口暴露');
      return;
    }
    if (hasExtIp && !isValidIpv4Address(extIp)) {
      setManualFormError('公网 IP 格式无效，请输入合法的 IPv4 地址');
      return;
    }
    let parsedExtPort: number | undefined;
    if (hasExtPort) {
      const n = Number(extPortRaw);
      if (!/^\d+$/.test(extPortRaw) || n < 1 || n > 65535) {
        setManualFormError('公网端口需为 1–65535 之间的整数');
        return;
      }
      parsedExtPort = n;
    }

    const duplicate = assets.some((row) => {
      if (
        row.internalIp !== selectedManualAsset.ip ||
        row.internalPort !== selectedManualPort.port
      ) {
        return false;
      }
      if (!hasExtIp && !hasPublicEndpoint(row)) return true;
      return row.externalIp === extIp && row.externalPort === parsedExtPort;
    });

    if (duplicate) {
      setManualFormError('该资产 IP 与内网端口的暴露映射已存在，请勿重复添加');
      return;
    }

    const componentText = manualComponent.trim() || selectedManualPort.version;
    const protocolText =
      manualProtocol.trim() ||
      `${selectedManualPort.protocol} / ${selectedManualPort.service.toUpperCase()}`;

    const mappedVulns: ExposureVulnDetail[] = selectedManualPort.vulnerabilities.map((v) => ({
      cve: v.cveId,
      title: v.title,
      cvss: v.cvss ?? (v.level === 'key-vuln' ? 9.2 : v.level === 'urgent' ? 8.3 : v.level === 'high' ? 7.4 : 5.5),
      severity: v.level,
      component: componentText,
      fixAdvice: `收敛 :${selectedManualPort.port} 外部访问面并修复 ${v.cveId}`,
    }));

    const isHighRiskPort =
      HIGH_RISK_EXPOSURE_PORTS.has(selectedManualPort.port) ||
      selectedManualPort.vulnerabilities.some(
        (v) => v.level === 'key-vuln' || v.level === 'urgent'
      );

    const topVuln = getTopVuln(mappedVulns);
    const derivedSeverity: VulnLevel = topVuln
      ? topVuln.severity
      : isHighRiskPort
      ? 'high'
      : 'low';

    const newRecord: ExposureAssetRecord = {
      id: `EXP-M-${Date.now().toString().slice(-4)}`,
      ...(hasExtIp && parsedExtPort
        ? {
            externalIp: extIp,
            externalPort: parsedExtPort,
            natBypass: manualNatBypass || parsedExtPort !== selectedManualPort.port,
          }
        : {}),
      internalIp: selectedManualAsset.ip,
      internalPort: selectedManualPort.port,
      assetName: selectedManualAsset.name,
      protocol: protocolText,
      component: componentText,
      isHighRiskPort,
      highRiskPortReason: isHighRiskPort
        ? `手动登记高危服务端口 :${selectedManualPort.port}（${selectedManualPort.service}）暴露风险`
        : undefined,
      isHighRiskComponent: mappedVulns.some(
        (v) => v.severity === 'key-vuln' || v.severity === 'urgent' || v.severity === 'high'
      ),
      hasWeakPassword: manualHasWeakPwd,
      weakPasswordVulnName: manualHasWeakPwd
        ? `${selectedManualPort.service} 人工排查弱口令风险`
        : undefined,
      weakPasswordNote: manualHasWeakPwd
        ? manualWeakPwdNote.trim() || '手动新增暴露面时同步标记存在弱口令风险，建议立即改密并收敛。'
        : undefined,
      source: 'manual',
      discoveredAt: '刚刚',
      discoveredHoursAgo: 0,
      severity: derivedSeverity,
      priorityBoosted: derivedSeverity === 'key-vuln' || derivedSeverity === 'urgent',
      remediationStatus: 'pending',
      pentestStatus: 'idle',
      vulns: mappedVulns,
      dispatchLogs: [],
    };

    setAssets((prev) => [newRecord, ...prev]);
    setManualAddModalOpen(false);
    setPage(1);
    pushToast(
      'success',
      '已手动添加暴露面',
      `${
        hasExtIp && parsedExtPort
          ? `${extIp}:${parsedExtPort} → ${newRecord.internalIp}:${newRecord.internalPort}`
          : `${newRecord.internalIp}:${newRecord.internalPort}`
      } · 来源：手动新增`
    );
  };

  const runEasmTaskLifecycle = (taskId: string, ipRange: string, probeTag: string) => {
    setTimeout(() => {
      setScanTasks((prev) =>
        prev.map((t) =>
          t.id === taskId
            ? { ...t, progress: 38, stageText: `发送带标记探测包 (${probeTag})` }
            : t
        )
      );
    }, 2000);

    setTimeout(() => {
      setScanTasks((prev) =>
        prev.map((t) =>
          t.id === taskId
            ? { ...t, progress: 76, stageText: 'NTA 捕获标记并反推内外映射' }
            : t
        )
      );
    }, 4400);

    setTimeout(() => {
      const sampleExtIp = ipRange.split('/')[0] || '203.0.113.10';
      const newFindings: ExposureAssetRecord[] = [
        {
          id: `EXP-E-${Date.now().toString().slice(-4)}`,
          externalIp: sampleExtIp,
          externalPort: 9000,
          internalIp: '172.16.32.77',
          internalPort: 9000,
          assetName: 'minio-oss-gateway-02',
          protocol: 'HTTP / S3 API',
          component: 'MinIO RELEASE.2023-03-20',
          isHighRiskPort: true,
          highRiskPortReason: '对象存储 API 经双向 NAT 映射暴露公网',
          isHighRiskComponent: true,
          hasWeakPassword: false,
          source: 'easm',
          discoveredAt: '刚刚',
          discoveredHoursAgo: 0,
          natBypass: true,
          probeTag,
          severity: 'high',
          priorityBoosted: true,
          remediationStatus: 'pending',
          pentestStatus: 'idle',
          vulns: [
            {
              cve: 'CVE-2023-28432',
              title: 'MinIO 集群环境变量信息泄露漏洞',
              cvss: 7.5,
              severity: 'high',
              component: 'MinIO RELEASE.2023-03-20',
              description: 'Bootstrap Verify 接口在集群部署模式下返回全量环境变量，包含 MINIO_ROOT_PASSWORD 等敏感凭据。',
              fixAdvice: '升级 MinIO 并收回公网 NAT 映射',
            },
          ],
          dispatchLogs: [],
        },
        {
          ...INITIAL_EXPOSURE_ASSETS[0],
          source: 'easm',
          probeTag,
          natBypass: true,
        },
      ];

      const { addedCount, mergedCount } = mergeExposureFindings(newFindings);

      setScanTasks((prev) =>
        prev.map((t) =>
          t.id === taskId
            ? {
                ...t,
                status: 'completed',
                progress: 100,
                foundCount: newFindings.length,
                mergedCount: addedCount + mergedCount,
                stageText: `已完成：新增 ${addedCount} 条 · 去重合并 ${mergedCount} 条`,
              }
            : t
        )
      );

      pushToast('success', 'EASM 扫描已入库', `新增 ${addedCount} 条 · 合并 ${mergedCount} 条`);
    }, 6800);
  };

  const handleSubmitEasmScan = (forceRetry = false) => {
    setEasmSubmitAttempted(true);
    setEasmApiError(null);

    const ipValid = isValidIpOrCidrList(easmIpRange);
    const customPortValid = easmPortMode !== 'custom' || isValidPortSpec(easmCustomPorts);
    const ntaReady = easmNtaChecked && easmNtaProbeStatus === 'verified';

    if (!ipValid || !customPortValid || !ntaReady || !easmManualConfirmed) {
      pushToast('warning', '请完成授权三条件校验与手动确认');
      return;
    }

    setEasmSubmitting(true);
    const taskId = `EASM-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${Math.floor(
      10 + Math.random() * 89
    )}`;
    const probeTag = `EASM-NTA-${Math.floor(1000 + Math.random() * 9000)}`;
    const portLabel =
      easmPortMode === 'all'
        ? '1–65535 全端口'
        : easmPortMode === 'top100'
        ? 'Top 100 高危端口'
        : easmCustomPorts;

    setTimeout(() => {
      setEasmSubmitting(false);

      if (easmSimulateFailure && !forceRetry) {
        const errMsg = 'EASM 接口返回 HTTP 503，调度节点握手超时。';
        setEasmApiError(errMsg);
        setScanTasks((prev) => [
          {
            id: taskId,
            ipRange: easmIpRange.trim(),
            portMode: easmPortMode,
            portLabel,
            probeTag,
            ntaVerified: true,
            status: 'failed',
            progress: 0,
            stageText: '接口异常，已触发告警',
            startedAt: '刚刚',
            foundCount: 0,
            mergedCount: 0,
            errorMessage: errMsg,
          },
          ...prev,
        ]);
        pushToast('error', 'EASM 扫描发起失败（已告警）', '可在「EASM 扫描任务」抽屉中查看报错并重试。');
        return;
      }

      setScanTasks((prev) => [
        {
          id: taskId,
          ipRange: easmIpRange.trim(),
          portMode: easmPortMode,
          portLabel,
          probeTag,
          ntaVerified: true,
          status: 'running',
          progress: 12,
          stageText: '已下发至 EASM 平台，分配探针中',
          startedAt: '刚刚',
          foundCount: 0,
          mergedCount: 0,
        },
        ...prev,
      ]);
      setEasmDrawerOpen(false);
      setEasmTasksExpanded(true);
      setEasmDockVisible(true);
      setEasmDockExpanded(false);
      pushToast('info', `EASM 任务 ${taskId} 已发起`, '可在上方 EASM 扫描任务列表中实时查看进度。');
      runEasmTaskLifecycle(taskId, easmIpRange.trim(), probeTag);
    }, 500);
  };

  const handleRetryEasmTask = (task: EasmScanTask) => {
    setScanTasks((prev) =>
      prev.map((t) =>
        t.id === task.id
          ? {
              ...t,
              status: 'running',
              progress: 15,
              errorMessage: undefined,
              stageText: '正在重试调度 EASM 扫描',
            }
          : t
      )
    );
    setEasmTasksExpanded(true);
    setEasmDockVisible(true);
    pushToast('info', `重试任务 ${task.id}`);
    runEasmTaskLifecycle(task.id, task.ipRange, task.probeTag);
  };


  const handleVulnRuleDispatch = (
    asset: ExposureAssetRecord,
    vuln: ExposureVulnDetail,
    mode: 'alert' | 'block'
  ) => {
    const key = `${asset.id}:${vuln.cve}`;
    const nowTime = new Date().toTimeString().slice(0, 8);
    const nextActionType: RemediationActionType =
      mode === 'block' ? 'block-enforced' : 'monitor-dispatched';
    const modeLabel = mode === 'block' ? '阻断规则' : '告警规则';

    setItemRuleActions((prev) => ({ ...prev, [key]: mode }));
    setAssets((prev) =>
      prev.map((row) =>
        row.id === asset.id
          ? {
              ...row,
              priorityBoosted: mode === 'block' ? true : row.priorityBoosted,
              remediationStatus:
                row.remediationStatus === 'block-enforced' && mode === 'alert'
                  ? row.remediationStatus
                  : nextActionType,
              dispatchLogs: [
                {
                  id: `rule-${Date.now()}`,
                  time: nowTime,
                  actionType: nextActionType,
                  action: `关键漏洞下发${modeLabel}（${vuln.cve}）`,
                  target: mode === 'block' ? '微隔离 / NDR 联动引擎' : 'NDR 威胁检测引擎',
                  status: 'success',
                  message: `已针对 ${formatAssetEndpoint(asset)} 上的 ${vuln.cve} 下发${modeLabel}。`,
                },
                ...row.dispatchLogs,
              ],
            }
          : row
      )
    );
    pushToast('success', `已下发${modeLabel}`, `${vuln.cve} · ${formatAssetEndpoint(asset)}`);
  };

  const createAssetTicket = (ip: string) => {
    const incidentAsset = resolveIncidentAsset(ip, vulnRecords, assetVulns, undefined, assets);
    if (!incidentAsset) return;
    return createOrUpdateIpIncident({ ...incidentAsset, sourceModule: '暴露面' }).ticket;
  };

  const openAssetTicket = (ip: string) => {
    const ticket = createAssetTicket(ip);
    if (!ticket) return;
    setSelectedTicketId(ticket.id);
    onOpenIncident?.();
  };

  const handleSingleRiskTicket = (asset: ExposureAssetRecord, riskItem: IncidentRiskItem) => {
    const incidentAsset = resolveIncidentAsset(asset.internalIp, vulnRecords, assetVulns, undefined, assets);
    if (!incidentAsset) return;
    const { assetIp, hostname, owner, businessUnit } = incidentAsset;
    const { ticket } = createSingleRiskIncident({
      assetIp,
      hostname,
      owner,
      businessUnit,
      riskItem,
      sourceModule: '暴露面',
    });
    setSelectedTicketId(ticket.id);
    onOpenIncident?.();
  };

  const handleWeakPasswordTicket = (asset: ExposureAssetRecord) => {
    const riskItem = exposureWeakToIncident(asset);
    if (riskItem) {
      handleSingleRiskTicket(asset, { ...riskItem, notified: Boolean(weakPwdNotified[asset.id]) });
    }
  };

  const renderVulnTicketButton = (asset: ExposureAssetRecord, vuln: ExposureVulnDetail) => (
    <AegisButton
      variant="outline"
      size="table"
      onClick={() => {
        if (vuln.severity === 'key-vuln') {
          const risk = exposureVulnToIncident(asset, vuln);
          const ruleAction = itemRuleActions[`${asset.id}:${vuln.cve}`];
          handleSingleRiskTicket(asset, {
            ...risk,
            ruleAction: ruleAction ?? 'none',
            status: ruleAction ? 'ruled' : 'open',
          });
        } else {
          openAssetTicket(asset.internalIp);
        }
      }}
    >
      {vuln.severity === 'key-vuln' ? '生成单项工单' : '生成整机工单'}
    </AegisButton>
  );

  const handleWeakPasswordNotify = (asset: ExposureAssetRecord) => {
    const nowTime = new Date().toTimeString().slice(0, 8);
    setWeakPwdNotified((prev) => ({ ...prev, [asset.id]: true }));
    setAssets((prev) =>
      prev.map((row) =>
        row.id === asset.id
          ? {
              ...row,
              dispatchLogs: [
                {
                  id: `pwd-${Date.now()}`,
                  time: nowTime,
                  action: '发送弱口令整改通知',
                  target: '资产运维责任人',
                  status: 'success',
                  message: `已通知 ${asset.assetName}（${formatAssetEndpoint(asset)}）立即修改弱口令凭据。`,
                },
                ...row.dispatchLogs,
              ],
            }
          : row
      )
    );
    pushToast('success', '已发送弱口令整改通知', `${asset.assetName} · ${formatAssetEndpoint(asset)}`);
  };

  const handleHighRiskPortConverge = (asset: ExposureAssetRecord) => {
    const nowTime = new Date().toTimeString().slice(0, 8);
    const targetPort = hasPublicEndpoint(asset) ? asset.externalPort : asset.internalPort;
    const targetDesc = hasPublicEndpoint(asset)
      ? `${asset.externalIp}:${asset.externalPort} → ${asset.internalIp}:${asset.internalPort} 公网映射`
      : `${asset.internalIp}:${asset.internalPort} 高危暴露端口`;
    setPortConverged((prev) => ({ ...prev, [asset.id]: true }));
    setAssets((prev) =>
      prev.map((row) =>
        row.id === asset.id
          ? {
              ...row,
              remediationStatus:
                row.remediationStatus === 'pending' ? 'block-enforced' : row.remediationStatus,
              dispatchLogs: [
                {
                  id: `port-${Date.now()}`,
                  time: nowTime,
                  actionType: 'block-enforced',
                  action: `高危端口暴露收敛（:${targetPort}）`,
                  target: '边界防火墙 / 安全组',
                  status: 'success',
                  message: `已发起 ${targetDesc}收敛策略。`,
                },
                ...row.dispatchLogs,
              ],
            }
          : row
      )
    );
    pushToast('success', '已发起高危端口收敛', formatAssetEndpoint(asset));
  };


  const handleBatchCreateAssetTickets = () => {
    const selected = new Set(selectedRowKeys);
    const ips = new Set(
      assets.filter((asset) => selected.has(asset.id)).map((asset) => asset.internalIp)
    );
    const tickets = [...ips].map(createAssetTicket).filter((ticket) => ticket !== undefined);
    if (tickets.length === 0) return;

    setSelectedTicketId(tickets.length === 1 ? tickets[0].id : null);
    setSelectedRowKeys([]);
    onOpenIncident?.();
  };

  // Batch remediation from table selection
  const handleBatchRemediation = (actionType: Exclude<RemediationActionType, 'vuln-ticket'>) => {
    if (selectedRowKeys.length === 0) return;
    const nowTime = new Date().toTimeString().slice(0, 8);
    const labelMap = {
      'monitor-dispatched': '批量下发专项监控',
      'block-enforced': '批量联动阻断策略',
    };
    setAssets((prev) =>
      prev.map((row) =>
        selectedRowKeys.includes(row.id)
          ? {
              ...row,
              priorityBoosted: actionType === 'block-enforced' ? true : row.priorityBoosted,
              remediationStatus: actionType,
              dispatchLogs: [
                {
                  id: `log-b-${Date.now()}-${row.id}`,
                  time: nowTime,
                  actionType,
                  action: labelMap[actionType],
                  target: '批量闭环编排',
                  status: 'success',
                  message: `已对 ${formatAssetEndpoint(row)} 完成处置下发。`,
                },
                ...row.dispatchLogs,
              ],
            }
          : row
      )
    );
    pushToast('success', `${labelMap[actionType]}完成`, `已处置 ${selectedRowKeys.length} 条暴露资产`);
    setSelectedRowKeys([]);
  };

  // Continuous automated pentest
  const handleTriggerPentest = () => {
    if (!pentestCrossNetReady || !pentestIdentityCode.trim()) {
      pushToast('warning', '请确认跨网通道与客户身份标识');
      return;
    }
    const target = assets.find((a) => a.id === pentestTargetAssetId);
    if (!target) return;

    setPentestRunning(true);
    setAssets((prev) =>
      prev.map((a) => (a.id === target.id ? { ...a, pentestStatus: 'running' } : a))
    );
    pushToast('info', '已调度 EASM 深度渗透测试', formatAssetEndpoint(target));

    setTimeout(() => {
      setPentestRunning(false);
      setPentestModalOpen(false);
      const deepVuln: ExposureVulnDetail = {
        cve: 'CVE-2025-31108',
        title: 'API 鉴权旁路导致敏感配置导出',
        cvss: 8.8,
        severity: 'urgent',
        component: target.component,
        description: '接口路径大小写归一化差异可绕过网关鉴权中间件，允许未授权用户读取内部运行配置。',
        fixAdvice: '修复网关路由校验绕过并强制校验 JWT',
      };

      setAssets((prev) =>
        prev.map((a) =>
          a.id === target.id
            ? {
                ...a,
                pentestStatus: 'completed',
                remediationStatus:
                  a.remediationStatus === 'pending' ? 'pentest-verified' : a.remediationStatus,
                priorityBoosted: true,
                pentestSummary: `深渗回写：发现深层鉴权旁路（${deepVuln.cve}），已更新台账。`,
                vulns: a.vulns.some((v) => v.cve === deepVuln.cve)
                  ? a.vulns
                  : [deepVuln, ...a.vulns],
                dispatchLogs: [
                  {
                    id: `log-pt-${Date.now()}`,
                    time: new Date().toTimeString().slice(0, 8),
                    action: '深度渗透测试结果回写',
                    target: 'EASM 渗透平台',
                    status: 'success',
                    message: `验证存在 ${deepVuln.cve} 深层利用路径并同步台账。`,
                  },
                  ...a.dispatchLogs,
                ],
              }
            : a
        )
      );
      pushToast('success', '深度渗透结果已回写台账', `${target.internalIp}:${target.internalPort} 新增 1 条可验证漏洞`);
    }, 1600);
  };

  const openAssetDrawer = (assetId: string) => {
    setDiscoveryMenuOpen(false);
    setEasmDrawerOpen(false);
    setEasmTasksDrawerOpen(false);
    setPentestModalOpen(false);
    setDrawerTab('vulns');
    setSelectedAssetId(assetId);
  };

  const passiveMeta = PASSIVE_STATUS_META[passiveStatus];
  const PassiveIcon = passiveMeta.icon;
  const runningTasks = useMemo(
    () => scanTasks.filter((t) => t.status === 'running'),
    [scanTasks]
  );
  const runningTasksCount = runningTasks.length;
  const failedTasksCount = scanTasks.filter((t) => t.status === 'failed').length;
  const completedTasksCount = scanTasks.filter((t) => t.status === 'completed').length;
  const orderedScanTasks = useMemo(() => {
    const running = scanTasks.filter((t) => t.status === 'running');
    const rest = scanTasks.filter((t) => t.status !== 'running');
    return [...running, ...rest];
  }, [scanTasks]);
  const MAX_INLINE_SCAN_TASKS = 6;
  const inlineScanTasks = useMemo(
    () => orderedScanTasks.slice(0, MAX_INLINE_SCAN_TASKS),
    [orderedScanTasks],
  );
  const filteredTaskHistory = useMemo(() => {
    const q = taskHistorySearch.trim().toLowerCase();
    return orderedScanTasks.filter((t) => {
      if (taskHistoryStatus !== 'all' && t.status !== taskHistoryStatus) return false;
      if (!q) return true;
      return (
        t.ipRange.toLowerCase().includes(q) ||
        t.portLabel.toLowerCase().includes(q) ||
        t.stageText.toLowerCase().includes(q) ||
        (t.errorMessage || '').toLowerCase().includes(q)
      );
    });
  }, [orderedScanTasks, taskHistorySearch, taskHistoryStatus]);
  const taskHistoryPageSize = 8;
  const taskHistoryTotalPages = Math.max(1, Math.ceil(filteredTaskHistory.length / taskHistoryPageSize));
  const pagedTaskHistory = useMemo(() => {
    const safePage = Math.min(taskHistoryPage, taskHistoryTotalPages);
    const start = (safePage - 1) * taskHistoryPageSize;
    return filteredTaskHistory.slice(start, start + taskHistoryPageSize);
  }, [filteredTaskHistory, taskHistoryPage, taskHistoryTotalPages]);

  useEffect(() => {
    setTaskHistoryPage(1);
  }, [taskHistorySearch, taskHistoryStatus]);

  const showPortHoverTooltip = (el: HTMLElement, text: string) => {
    const rect = el.getBoundingClientRect();
    setHoveredPortTooltip({
      text,
      top: rect.bottom + 6,
      left: Math.max(12, Math.min(rect.left, window.innerWidth - 340)),
    });
  };
  const filteredDrawerTasks = useMemo(
    () =>
      scanTasks.filter((t) =>
        easmTaskFilter === 'all' ? true : t.status === easmTaskFilter
      ),
    [scanTasks, easmTaskFilter]
  );
  const hasOverlayOpen =
    Boolean(selectedAsset) ||
    easmDrawerOpen ||
    easmTasksDrawerOpen ||
    allTasksDrawerOpen ||
    pentestModalOpen ||
    manualAddModalOpen;

  return (
    <div className="flex min-w-0 flex-col gap-4 lg:min-h-0 lg:flex-1 lg:overflow-hidden">
      <div className="shrink-0">
      <PageHeader
        title="互联网暴露面"
        subtitle="外部可达资产发现、双向 NAT 补盲与风险闭环处置"
        actions={
          <div className="flex items-center gap-2">
            <AegisButton
              variant="default"
              leftIcon={<Plus className="w-3.5 h-3.5" />}
              onClick={openManualAddModal}
            >
              手动添加暴露面
            </AegisButton>
            <div className="relative" ref={discoveryMenuRef}>
              <AegisButton
                variant="primary"
                leftIcon={<Radar className="w-3.5 h-3.5" />}
                rightIcon={
                  <ChevronDown
                    className={`w-3.5 h-3.5 transition-transform duration-150 ${
                      discoveryMenuOpen ? 'rotate-180' : ''
                    }`}
                  />
                }
                aria-expanded={discoveryMenuOpen}
                aria-haspopup="menu"
                onClick={() => setDiscoveryMenuOpen((prev) => !prev)}
              >
                暴露面发现
              </AegisButton>

              <AnimatePresence>
                {discoveryMenuOpen && (
                  <motion.div
                    role="menu"
                    aria-label="选择暴露面发现方式"
                    initial={prefersReducedMotion ? false : { opacity: 0, y: -4, scale: 0.98 }}
                    animate={{ opacity: 1, y: 0, scale: 1 }}
                    exit={prefersReducedMotion ? undefined : { opacity: 0, y: -4, scale: 0.98 }}
                    transition={{ duration: 0.14, ease: [0.16, 1, 0.3, 1] }}
                    className="absolute right-0 top-full mt-2 z-50 w-[340px] sm:w-[368px] rounded-2xl bg-white/96 dark:bg-[#141D2F]/96 backdrop-blur-2xl border border-slate-200/90 dark:border-white/[0.12] shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_18px_44px_-12px_rgba(15,23,42,0.20)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.10),0_22px_50px_-12px_rgba(0,0,0,0.82)] p-2 divide-y divide-slate-200/70 dark:divide-white/[0.07]"
                  >
                    {/* 方式 1：被动流量分析 */}
                    <button
                      type="button"
                      role="menuitem"
                      onClick={() => {
                        setDiscoveryMenuOpen(false);
                        handleSyncPassiveAlerts();
                      }}
                      className="w-full text-left p-3 rounded-xl hover:bg-slate-900/[0.035] dark:hover:bg-white/[0.05] transition-colors flex items-start gap-3"
                    >
                      <span className="mt-0.5 w-8 h-8 rounded-xl bg-slate-100 dark:bg-white/[0.06] text-slate-700 dark:text-slate-200 flex items-center justify-center shrink-0">
                        <Network className="w-4 h-4" />
                      </span>
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[13px] font-semibold text-slate-900 dark:text-white">
                            被动流量分析
                          </span>
                          <span className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-600 dark:text-emerald-400 shrink-0">
                            <span className={`w-1.5 h-1.5 rounded-full ${passiveMeta.dotClass}`} />
                            {passiveMeta.shortLabel} · 拉取告警
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                          默认开启，实时监听外部 IP 访问内部 IP 流量并自动标记暴露。
                        </p>
                      </div>
                    </button>

                    {/* 方式 2：EASM 主动扫描（直接进入配置抽屉，杜绝弹框套弹框） */}
                    <div className="pt-1.5">
                      <button
                        type="button"
                        role="menuitem"
                        onClick={openEasmAuthDrawer}
                        className="w-full text-left p-3 rounded-xl hover:bg-violet-500/[0.07] dark:hover:bg-violet-500/[0.12] transition-colors flex items-start gap-3 group"
                      >
                        <span className="mt-0.5 w-8 h-8 rounded-xl bg-violet-500/12 text-violet-600 dark:text-violet-300 flex items-center justify-center shrink-0">
                          <Radar className="w-4 h-4" />
                        </span>
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-[13px] font-semibold text-slate-900 dark:text-white">
                              EASM 主动扫描
                            </span>
                            <span className="inline-flex items-center gap-1 text-[11px] font-medium text-violet-600 dark:text-violet-300 shrink-0">
                              <Lock className="w-3 h-3" />
                              配置并手动授权
                              <ArrowRight className="w-3 h-3 transition-transform group-hover:translate-x-0.5" />
                            </span>
                          </div>
                          <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                            针对双向 NAT 盲区补盲，严禁自动触发；点击展开右侧配置抽屉。
                          </p>
                        </div>
                      </button>
                    </div>
                  </motion.div>
                )}
              </AnimatePresence>
            </div>
          </div>
        }
      />
      </div>

      <section aria-label="监测状态与扫描任务" className="shrink-0 space-y-2.5">
        <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_auto] gap-2.5 items-stretch">
          <div
            className={`rounded-2xl border px-4 py-2 flex flex-wrap items-center justify-between gap-x-4 gap-y-2 backdrop-blur-xl shadow-[inset_0_1px_0_rgba(255,255,255,0.9)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)] transition-colors duration-200 ${passiveMeta.pillClass}`}
          >
        <div className="flex items-center gap-2 min-w-0 flex-1">
          <span className={`w-2 h-2 rounded-full shrink-0 ${passiveMeta.dotClass}`} />
          <PassiveIcon className={`w-3.5 h-3.5 shrink-0 ${passiveMeta.textClass}`} />
          <AnimatePresence mode="wait" initial={false}>
            <motion.span
              key={passiveStatus}
              initial={prefersReducedMotion ? false : { opacity: 0, y: 2 }}
              animate={{ opacity: 1, y: 0 }}
              exit={prefersReducedMotion ? undefined : { opacity: 0, y: -2 }}
              transition={{ duration: 0.14 }}
              className={`text-xs font-medium truncate ${passiveMeta.textClass}`}
              title={passiveMeta.message}
            >
              {passiveMeta.message}
            </motion.span>
          </AnimatePresence>

          {/* 极简三态切换小圆点组 + 同步刷新图标 */}
          <div className="hidden sm:inline-flex items-center gap-1 ml-1 pl-2.5 border-l border-slate-200/80 dark:border-white/10 shrink-0">
            {(
              [
                { id: 'healthy', label: '绿灯', dot: 'bg-emerald-500' },
                { id: 'no-traffic', label: '黄灯', dot: 'bg-amber-500' },
                { id: 'error', label: '红灯', dot: 'bg-rose-500' },
              ] as { id: PassiveNdrStatus; label: string; dot: string }[]
            ).map((s) => (
              <button
                key={s.id}
                type="button"
                title={`切换状态预览：${s.label}`}
                onClick={() => setPassiveStatus(s.id)}
                className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md text-[11px] transition-colors ${
                  passiveStatus === s.id
                    ? 'bg-slate-900/[0.08] dark:bg-white/15 text-slate-900 dark:text-white font-semibold'
                    : 'text-slate-400 hover:text-slate-700 dark:hover:text-slate-200'
                }`}
              >
                <span className={`w-1.5 h-1.5 rounded-full ${s.dot}`} />
                <span>{s.label}</span>
              </button>
            ))}
            <button
              type="button"
              onClick={handleSyncPassiveAlerts}
              title="手动拉取被动暴露告警"
              className="ml-0.5 p-1 rounded-md text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white hover:bg-slate-900/5 dark:hover:bg-white/10 transition-colors"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${syncingPassive ? 'animate-spin text-violet-600 dark:text-violet-400' : ''}`} />
            </button>
          </div>
        </div>

        {/* 右侧：双向 NAT 盲区上下文触发器（悬停展开解释，点击直达 EASM 扫描） */}
        {showNatNotice ? (
          <div
            className="relative flex items-center gap-1.5 pl-3 border-l border-slate-200/80 dark:border-white/10 shrink-0"
            onMouseEnter={() => setNatTooltipOpen(true)}
            onMouseLeave={() => setNatTooltipOpen(false)}
          >
            <button
              type="button"
              onClick={openEasmAuthDrawer}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-violet-700 dark:text-violet-300 hover:text-violet-800 dark:hover:text-violet-200 transition-colors whitespace-nowrap"
            >
              <Globe className="w-3.5 h-3.5" />
              <span>双向 NAT 盲区 · EASM 补盲</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              aria-label="收起双向 NAT 提示"
              onClick={() => setShowNatNotice(false)}
              className="p-0.5 rounded text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 transition-colors"
            >
              <X className="w-3 h-3" />
            </button>

            <AnimatePresence>
              {natTooltipOpen && (
                <motion.div
                  initial={prefersReducedMotion ? false : { opacity: 0, y: 4 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={prefersReducedMotion ? undefined : { opacity: 0, y: 4 }}
                  transition={{ duration: 0.14 }}
                  className="absolute right-0 top-full mt-2 z-30 w-72 p-3 rounded-xl bg-white/95 dark:bg-slate-900/95 backdrop-blur-xl border border-slate-200/90 dark:border-white/12 shadow-lg text-[11px] text-slate-600 dark:text-slate-300 leading-relaxed pointer-events-none"
                >
                  边界存在双向 NAT 时，外部源 IP 被转换为内网地址，被动流量监听无法识别；点击可直接配置并手动授权 EASM 主动扫描补盲。
                </motion.div>
              )}
            </AnimatePresence>
          </div>
        ) : (
          <button
            type="button"
            onClick={() => setShowNatNotice(true)}
            className="text-[11px] text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 pl-3 border-l border-slate-200/80 dark:border-white/10 shrink-0"
          >
            显示 NAT 提示
          </button>
        )}
          </div>

          <div
            title="跨网持续评估接入状态 · 最后评估时间：2026-12-03 14:26"
            className="rounded-2xl bg-white/82 dark:bg-[#172136]/75 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] px-3.5 py-2 flex items-center justify-between xl:justify-start gap-2.5 text-xs whitespace-nowrap shrink-0"
          >
            <div className="flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
              <span className="font-medium text-slate-700 dark:text-slate-200">持续评估服务</span>
              <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
                ·
              </span>
              <span className="font-semibold text-emerald-700 dark:text-emerald-400">已接入</span>
            </div>
            <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
              |
            </span>
            <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
              最近评估 2026-12-03 14:26
            </span>
          </div>
        </div>

        <article
          id="exposure-easm-tasks"
          className="rounded-2xl bg-white/82 dark:bg-[#172136]/75 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] overflow-hidden"
        >
          <header
            className={`px-4 py-2 flex items-center justify-between gap-3 ${
              easmTasksExpanded ? 'border-b border-slate-200/70 dark:border-white/[0.07]' : ''
            }`}
          >
            <div className="flex items-center gap-2 min-w-0">
              <Radar
                className={`w-3.5 h-3.5 shrink-0 ${
                  runningTasksCount > 0
                    ? 'animate-spin text-violet-600 dark:text-violet-400'
                    : 'text-slate-500 dark:text-slate-400'
                }`}
                style={runningTasksCount > 0 ? { animationDuration: '2.6s' } : undefined}
              />
              <h2 className="text-xs font-semibold text-slate-900 dark:text-white whitespace-nowrap">
                EASM 扫描任务
              </h2>
              <span className="text-slate-300 dark:text-slate-600 hidden sm:inline" aria-hidden="true">
                ·
              </span>
              <p className="hidden sm:block text-[11px] text-slate-500 dark:text-slate-400 tabular-nums truncate">
                共 {scanTasks.length} 个 · {runningTasksCount} 进行中 · {completedTasksCount} 已完成 ·{' '}
                {failedTasksCount} 异常
              </p>
            </div>
            <div className="flex items-center gap-3 shrink-0">
              {scanTasks.length > 3 && (
                <button
                  type="button"
                  onClick={() => setAllTasksDrawerOpen(true)}
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-violet-600 dark:text-violet-400 hover:underline whitespace-nowrap"
                >
                  <span>全部记录 ({scanTasks.length})</span>
                  <ArrowUpRight className="w-3 h-3" />
                </button>
              )}
              <button
                type="button"
                onClick={() => setEasmTasksExpanded((prev) => !prev)}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200 transition-colors whitespace-nowrap"
              >
                <span>{easmTasksExpanded ? '收起' : '展开'}</span>
                {easmTasksExpanded ? (
                  <ChevronUp className="w-3.5 h-3.5" />
                ) : (
                  <ChevronDown className="w-3.5 h-3.5" />
                )}
              </button>
            </div>
          </header>

          {easmTasksExpanded &&
            (inlineScanTasks.length === 0 ? (
              <p className="px-4 py-4 text-center text-xs text-slate-500 dark:text-slate-400">
                暂无 EASM 扫描任务
              </p>
            ) : (
              <>
                <div
                  onScroll={() => setHoveredPortTooltip(null)}
                  className="max-h-[122px] overflow-y-auto workspace-scroll divide-y divide-slate-200/70 dark:divide-white/[0.07]"
                >
                  {inlineScanTasks.map((task) => {
                    const statusMeta =
                      task.status === 'completed'
                        ? {
                            label: '已完成',
                            dot: 'bg-emerald-500',
                            cls: 'text-emerald-700 dark:text-emerald-400',
                          }
                        : task.status === 'running'
                          ? {
                              label: '进行中',
                              dot: 'bg-violet-500',
                              cls: 'text-violet-700 dark:text-violet-300',
                            }
                          : {
                              label: '异常中断',
                              dot: 'bg-rose-500',
                              cls: 'text-rose-600 dark:text-rose-400',
                            };
                    return (
                      <div
                        key={task.id}
                        className="min-h-[40px] px-4 py-2 flex flex-wrap lg:flex-nowrap items-center justify-between gap-x-4 gap-y-1.5 hover:bg-slate-900/[0.015] dark:hover:bg-white/[0.02] transition-colors"
                      >
                        <div className="flex flex-wrap sm:flex-nowrap items-center gap-x-2.5 gap-y-1 min-w-0 flex-1">
                          <span
                            className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap shrink-0 ${statusMeta.cls}`}
                          >
                            <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${statusMeta.dot}`} />
                            {statusMeta.label}
                          </span>
                          <span className="font-mono text-xs font-semibold text-slate-900 dark:text-white whitespace-nowrap shrink-0">
                            {task.ipRange}
                          </span>
                          <div className="inline-flex items-center gap-1 min-w-0 max-w-[220px] sm:max-w-[250px] shrink-0">
                            <span className="text-[11px] text-slate-400 dark:text-slate-500 shrink-0">
                              端口
                            </span>
                            <span
                              tabIndex={0}
                              onMouseEnter={(e) => showPortHoverTooltip(e.currentTarget, task.portLabel)}
                              onMouseLeave={() => setHoveredPortTooltip(null)}
                              onFocus={(e) => showPortHoverTooltip(e.currentTarget, task.portLabel)}
                              onBlur={() => setHoveredPortTooltip(null)}
                              className="truncate text-xs font-mono text-slate-600 dark:text-slate-300 cursor-default hover:text-slate-900 dark:hover:text-white transition-colors"
                            >
                              {task.portLabel}
                            </span>
                          </div>
                          <span className="hidden md:inline text-slate-300 dark:text-slate-600 shrink-0" aria-hidden="true">
                            ·
                          </span>
                          <p
                            title={task.errorMessage || task.stageText}
                            className={`text-xs truncate min-w-0 flex-1 ${
                              task.status === 'failed'
                                ? 'text-rose-600 dark:text-rose-400'
                                : 'text-slate-500 dark:text-slate-400'
                            }`}
                          >
                            {task.errorMessage || task.stageText}
                          </p>
                        </div>
                        <div className="flex items-center gap-3 shrink-0 ml-auto">
                          <div className="flex items-center gap-2 shrink-0">
                            <div className="w-16 h-1.5 rounded-full bg-slate-200/80 dark:bg-slate-800 overflow-hidden shrink-0">
                              <div
                                className={`h-full rounded-full transition-all duration-300 ${
                                  task.status === 'failed'
                                    ? 'bg-rose-500'
                                    : task.status === 'completed'
                                      ? 'bg-emerald-500'
                                      : 'bg-violet-600 dark:bg-violet-400'
                                }`}
                                style={{ width: `${task.progress}%` }}
                              />
                            </div>
                            <span className="font-mono text-[11px] font-semibold text-slate-700 dark:text-slate-200 tabular-nums w-8 text-right shrink-0">
                              {task.progress}%
                            </span>
                          </div>
                          {task.status === 'failed' && (
                            <AegisButton
                              variant="danger"
                              size="table"
                              leftIcon={<RotateCcw className="w-3 h-3" />}
                              onClick={() => handleRetryEasmTask(task)}
                            >
                              重试
                            </AegisButton>
                          )}
                          {task.status === 'completed' && task.foundCount > 0 && (
                            <button
                              type="button"
                              onClick={() => setSourceFilter('easm')}
                              className="text-[11px] font-medium text-violet-600 dark:text-violet-400 hover:underline whitespace-nowrap shrink-0"
                            >
                              定位资产
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
                {scanTasks.length > MAX_INLINE_SCAN_TASKS && (
                  <div className="px-4 py-1.5 border-t border-slate-200/60 dark:border-white/[0.06] bg-slate-50/50 dark:bg-white/[0.015] flex items-center justify-between text-[11px] text-slate-500 dark:text-slate-400">
                    <span>
                      当前仅展示最近 {MAX_INLINE_SCAN_TASKS} 条活动任务，历史归档共 {scanTasks.length} 条
                    </span>
                    <button
                      type="button"
                      onClick={() => setAllTasksDrawerOpen(true)}
                      className="font-medium text-violet-600 dark:text-violet-400 hover:underline whitespace-nowrap"
                    >
                      在任务记录抽屉中查看全部 →
                    </button>
                  </div>
                )}
              </>
            ))}
        </article>
      </section>

      {/* 2. 统一风险研判与闭环主工作区（筛选 + 可展开研判列表 + 分页） */}
      <div className="flex min-h-0 flex-1 flex-col gap-3">
        {/* 结构化过滤工具栏：第一行精准检索与维度下拉，第二行多选复选排查与未闭环快筛 */}
        <div className="shrink-0 rounded-2xl bg-white/82 dark:bg-[#172136]/75 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] p-3 space-y-2.5">
          {/* 第一行：搜索 + 漏洞等级 / 闭环状态 / 来源 / 时间 */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex-1 min-w-[220px]">
              <AegisInput
                prefixIcon={<Search className="w-3.5 h-3.5" />}
                placeholder="搜索公网 / 内网 IP、端口、资产名、CVE 或组件..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
            </div>

            <div className="w-36 shrink-0">
              <AegisSelect
                variant="standard"
                value={severityFilter}
                onChange={(v) => setSeverityFilter(v as SeverityFilterValue)}
                options={[
                  { value: 'all', label: `全部漏洞 (${facetCounts.severityCounts.all})` },
                  { value: 'key-vuln', label: `关键漏洞 (${facetCounts.severityCounts['key-vuln']})` },
                  { value: 'urgent', label: `紧急漏洞 (${facetCounts.severityCounts.urgent})` },
                  { value: 'high', label: `高危漏洞 (${facetCounts.severityCounts.high})` },
                  { value: 'medium', label: `中危漏洞 (${facetCounts.severityCounts.medium})` },
                  { value: 'low', label: `低危漏洞 (${facetCounts.severityCounts.low})` },
                  { value: 'none', label: `无漏洞 (${facetCounts.severityCounts.none})` },
                ]}
              />
            </div>

            <div className="w-32 shrink-0">
              <AegisSelect
                variant="standard"
                value={remediationFilter}
                onChange={(v) => setRemediationFilter(v as 'all' | RemediationStatus)}
                options={[
                  { value: 'all', label: '全部闭环状态' },
                  { value: 'pending', label: '待处置' },
                  { value: 'vuln-ticket', label: '已转工单' },
                  { value: 'monitor-dispatched', label: '监控中' },
                  { value: 'block-enforced', label: '已阻断' },
                  { value: 'pentest-verified', label: '已验证' },
                ]}
              />
            </div>

            <div className="w-28 shrink-0">
              <AegisSelect
                variant="standard"
                value={sourceFilter}
                onChange={(v) => setSourceFilter(v as 'all' | DiscoverySource)}
                options={[
                  { value: 'all', label: '全部来源' },
                  { value: 'passive', label: '被动流量' },
                  { value: 'easm', label: 'EASM 扫描' },
                  { value: 'merged', label: '去重合并' },
                  { value: 'manual', label: '手动新增' },
                ]}
              />
            </div>

            <div className="w-28 shrink-0">
              <AegisSelect
                variant="standard"
                value={timeFilter}
                onChange={(v) => setTimeFilter(v as 'all' | '24h' | '7d' | '30d')}
                options={[
                  { value: 'all', label: '全部时间' },
                  { value: '24h', label: '近 24 小时' },
                  { value: '7d', label: '近 7 天' },
                  { value: '30d', label: '近 30 天' },
                ]}
              />
            </div>
          </div>

          {/* 第二行：显式复选框式两高一弱排查 + 未闭环快筛 + 静默计数 */}
          <div className="pt-2.5 border-t border-slate-200/70 dark:border-white/[0.06] flex flex-wrap items-center justify-between gap-2.5">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <span className="text-[11px] font-medium text-slate-400 dark:text-slate-500 whitespace-nowrap mr-0.5">
                两高一弱排查
              </span>

              {[
                {
                  id: 'high-port',
                  label: '高危端口',
                  count: facetCounts.highRiskPort,
                  active: onlyHighRiskPort,
                  toggle: () => setOnlyHighRiskPort((v) => !v),
                },
                {
                  id: 'key-vuln',
                  label: '关键漏洞',
                  count: facetCounts.keyVuln,
                  active: onlyKeyVuln,
                  toggle: () => setOnlyKeyVuln((v) => !v),
                },
                {
                  id: 'weak-pwd',
                  label: '弱口令',
                  count: facetCounts.weakPassword,
                  active: onlyWeakPassword,
                  toggle: () => setOnlyWeakPassword((v) => !v),
                },
              ].map((facet) => (
                <button
                  key={facet.id}
                  type="button"
                  role="checkbox"
                  aria-checked={facet.active}
                  onClick={facet.toggle}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs transition-colors whitespace-nowrap shrink-0 ${
                    facet.active
                      ? 'bg-violet-50/90 dark:bg-violet-500/15 border-violet-300 dark:border-violet-500/40 text-violet-800 dark:text-violet-200 font-medium'
                      : 'bg-slate-50/70 dark:bg-white/[0.03] border-slate-200/80 dark:border-white/[0.08] text-slate-600 dark:text-slate-300 hover:border-slate-300 dark:hover:border-white/[0.16]'
                  }`}
                >
                  <span
                    className={`w-3.5 h-3.5 rounded-[4px] border flex items-center justify-center shrink-0 transition-colors ${
                      facet.active
                        ? 'bg-violet-600 border-violet-600 text-white'
                        : 'border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-800'
                    }`}
                  >
                    {facet.active && <Check className="w-2.5 h-2.5 stroke-[2.5]" />}
                  </span>
                  <span>{facet.label}</span>
                  <span
                    className={`font-mono text-[11px] tabular-nums ${
                      facet.active
                        ? 'text-violet-600 dark:text-violet-300'
                        : 'text-slate-400 dark:text-slate-500'
                    }`}
                  >
                    {facet.count}
                  </span>
                </button>
              ))}

              {activeRiskFacetCount >= 2 && (
                <button
                  type="button"
                  onClick={() => setRiskMatchMode((m) => (m === 'any' ? 'all' : 'any'))}
                  title="切换多项排查条件的交/并集匹配逻辑"
                  className="px-2 py-1 rounded-lg border border-dashed border-violet-300 dark:border-violet-500/40 text-[11px] font-medium text-violet-700 dark:text-violet-300 hover:bg-violet-50/70 dark:hover:bg-violet-500/10 transition-colors whitespace-nowrap shrink-0"
                >
                  {riskMatchMode === 'any' ? '逻辑：满足任一' : '逻辑：同时满足'}
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                role="checkbox"
                aria-checked={remediationFilter === 'pending'}
                onClick={() =>
                  setRemediationFilter((prev) => (prev === 'pending' ? 'all' : 'pending'))
                }
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs transition-colors whitespace-nowrap shrink-0 ${
                  remediationFilter === 'pending'
                    ? 'bg-amber-50/90 dark:bg-amber-500/15 border-amber-300 dark:border-amber-500/40 text-amber-800 dark:text-amber-200 font-medium'
                    : 'bg-slate-50/70 dark:bg-white/[0.03] border-slate-200/80 dark:border-white/[0.08] text-slate-600 dark:text-slate-300 hover:border-slate-300 dark:hover:border-white/[0.16]'
                }`}
              >
                <span
                  className={`w-3.5 h-3.5 rounded-[4px] border flex items-center justify-center shrink-0 transition-colors ${
                    remediationFilter === 'pending'
                      ? 'bg-amber-600 border-amber-600 text-white'
                      : 'border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-800'
                  }`}
                >
                  {remediationFilter === 'pending' && <Check className="w-2.5 h-2.5 stroke-[2.5]" />}
                </span>
                <span>仅看待处置</span>
                <span
                  className={`font-mono text-[11px] tabular-nums ${
                    remediationFilter === 'pending'
                      ? 'text-amber-700 dark:text-amber-300'
                      : 'text-slate-400 dark:text-slate-500'
                  }`}
                >
                  {pendingCount}
                </span>
              </button>

              {hasActiveFilter && (
                <div className="flex items-center gap-2 pl-2.5 border-l border-slate-200/80 dark:border-white/[0.08] text-[11px] shrink-0">
                  <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                    命中 {filteredAssets.length}/{assets.length}
                  </span>
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="font-medium text-violet-600 dark:text-violet-400 hover:underline whitespace-nowrap"
                  >
                    重置
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>

        {/* 批量选中悬浮操作条 */}
        <AnimatePresence>
          {selectedRowKeys.length > 0 && (
            <motion.div
              initial={prefersReducedMotion ? false : { opacity: 0, y: -6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={prefersReducedMotion ? undefined : { opacity: 0, y: -6 }}
              transition={{ duration: 0.16 }}
              className="shrink-0 rounded-xl border border-violet-300/80 dark:border-violet-500/35 bg-violet-50/75 dark:bg-violet-500/[0.1] backdrop-blur-xl px-4 py-2 flex flex-wrap items-center justify-between gap-3"
            >
              <span className="text-xs font-medium text-slate-800 dark:text-slate-100 tabular-nums">
                已勾选 <strong className="font-mono">{selectedRowKeys.length}</strong> 项暴露资产
              </span>
              <div className="flex flex-wrap items-center gap-2">
                <AegisButton
                  variant="danger"
                  leftIcon={<Ban className="w-3.5 h-3.5" />}
                  onClick={() => handleBatchRemediation('block-enforced')}
                >
                  批量联动阻断
                </AegisButton>
                <AegisButton
                  variant="default"
                  leftIcon={<BellRing className="w-3.5 h-3.5" />}
                  onClick={() => handleBatchRemediation('monitor-dispatched')}
                >
                  批量专项监控
                </AegisButton>
                <AegisButton
                  variant="default"
                  leftIcon={<Wrench className="w-3.5 h-3.5" />}
                  onClick={handleBatchCreateAssetTickets}
                >
                  批量生成整机工单
                </AegisButton>
                <AegisButton variant="text" onClick={() => setSelectedRowKeys([])}>
                  取消选择
                </AegisButton>
              </div>
            </motion.div>
          )}
        </AnimatePresence>

        {filteredAssets.length === 0 ? (
          <div className="flex min-h-0 flex-1 flex-col justify-center">
          <AegisEmptyState
            variant="glass"
            title="暂无匹配的暴露资产与风险记录"
            description="当前搜索词或风险排查过滤条件未命中任何暴露映射，可一键恢复全量台账。"
            actionLabel="重置全部筛选"
            onAction={resetFilters}
          />
          </div>
        ) : (
          <div className="flex min-h-0 flex-1 flex-col gap-3">
            <div ref={tableFitRef} className="flex min-h-0 flex-1 flex-col">
            <AegisTable
              variant="expandable"
              fillHeight
              defaultExpandedKeys={[]}
              className="[&_th]:px-2.5 [&_td]:px-2.5 [&_th]:py-2.5 [&_td]:py-2.5 [&_th]:align-middle [&_td]:align-middle [&_th:first-child]:pl-3 [&_td:first-child]:pl-3 [&_th:last-child]:pr-3.5 [&_td:last-child]:pr-3.5"
              selectable
              selectedKeys={selectedRowKeys}
              onToggleRow={handleToggleRow}
              onToggleAll={handleToggleAllVisible}
              sortKey={sortKey}
              sortOrder={sortOrder}
              onSort={handleSort}
              rowKey={(r) => r.id}
              data={pagedAssets}
              emptyText="暂无匹配的暴露面映射记录"
              columns={[
                {
                  key: 'target',
                  header: '暴露映射',
                  render: (r) =>
                    hasPublicEndpoint(r) ? (
                      <div className="min-w-0 whitespace-nowrap">
                        <div className="leading-5 font-mono text-xs font-semibold text-slate-900 dark:text-white tabular-nums">
                          {r.externalIp}:{r.externalPort}
                        </div>
                        <div className="mt-0.5 leading-4 flex items-center gap-1 font-mono text-[11px] tabular-nums">
                          <CornerDownRight
                            className="w-3 h-3 text-slate-400/75 dark:text-slate-500 shrink-0"
                            aria-hidden="true"
                          />
                          <span className="text-slate-500 dark:text-slate-400">{r.internalIp}</span>
                          <span className="text-slate-400 dark:text-slate-500">:</span>
                          <span className="font-semibold text-violet-600 dark:text-violet-400">
                            {r.internalPort}
                          </span>
                        </div>
                      </div>
                    ) : (
                      <div
                        className="min-w-0 whitespace-nowrap"
                        title={
                          r.source === 'manual'
                            ? '手动录入内网端口暴露，暂未填写公网入口 IP'
                            : '被动流量仅观测内网侧暴露，无公网出口 IP 信息'
                        }
                      >
                        <div className="leading-5 font-mono text-xs font-semibold tabular-nums">
                          <span className="text-slate-900 dark:text-white">{r.internalIp}</span>
                          <span className="text-slate-400 dark:text-slate-500">:</span>
                          <span className="text-violet-600 dark:text-violet-400">
                            {r.internalPort}
                          </span>
                        </div>
                        <div className="mt-0.5 leading-4 text-[11px] text-slate-400 dark:text-slate-500">
                          内网资产 · 无公网 IP
                        </div>
                      </div>
                    ),
                },
                {
                  key: 'componentProtocol',
                  header: '组件 / 协议',
                  render: (r) => (
                    <div className="min-w-0 max-w-[180px]">
                      <div
                        title={r.component}
                        className="leading-5 text-xs font-medium text-slate-800 dark:text-slate-100 truncate"
                      >
                        {r.component}
                      </div>
                      <p
                        title={`${r.protocol} · ${r.assetName}`}
                        className="mt-0.5 leading-4 text-[11px] truncate"
                      >
                        <span className="font-mono font-medium text-slate-500 dark:text-slate-400">
                          {r.protocol}
                        </span>
                        <span className="mx-1 text-slate-300 dark:text-slate-600" aria-hidden="true">
                          ·
                        </span>
                        <span className="font-mono text-slate-400 dark:text-slate-500">
                          {r.assetName}
                        </span>
                      </p>
                    </div>
                  ),
                },
                {
                  key: 'source',
                  header: '来源 / 发现时间',
                  sortable: true,
                  render: (r) => (
                    <div className="min-w-0 whitespace-nowrap">
                      <div className="leading-5 text-xs font-medium text-slate-800 dark:text-slate-200">
                        {SOURCE_LABEL[r.source]}
                      </div>
                      <p
                        title={
                          r.natBypass
                            ? `${r.discoveredAt} · 双向 NAT 穿透`
                            : r.source === 'manual'
                            ? `${r.discoveredAt} · 人工手动新增`
                            : r.source === 'passive'
                            ? `${r.discoveredAt} · 仅内网被动流量识别（无公网 IP）`
                            : r.discoveredAt
                        }
                        className="mt-0.5 leading-4 text-[11px] text-slate-400 dark:text-slate-500 tabular-nums"
                      >
                        <span className="font-mono">{r.discoveredAt}</span>
                        {r.natBypass ? (
                          <>
                            <span className="mx-1 text-slate-300 dark:text-slate-600" aria-hidden="true">
                              ·
                            </span>
                            <span className="text-slate-500 dark:text-slate-400">NAT</span>
                          </>
                        ) : r.source === 'manual' ? (
                          <>
                            <span className="mx-1 text-slate-300 dark:text-slate-600" aria-hidden="true">
                              ·
                            </span>
                            <span className="text-slate-400 dark:text-slate-500">人工录入</span>
                          </>
                        ) : r.source === 'passive' ? (
                          <>
                            <span className="mx-1 text-slate-300 dark:text-slate-600" aria-hidden="true">
                              ·
                            </span>
                            <span className="text-slate-400 dark:text-slate-500">仅内网</span>
                          </>
                        ) : null}
                      </p>
                    </div>
                  ),
                },
                {
                  key: 'riskCheck',
                  header: '两高一弱命中项',
                  render: (r) => {
                    const hits: { label: string; cls: string }[] = [];
                    if (r.isHighRiskPort) {
                      hits.push({
                        label: '高危端口',
                        cls: 'text-orange-600 dark:text-orange-400 font-medium',
                      });
                    }
                    if (hasKeyVulnLevel(r)) {
                      hits.push({
                        label: '关键漏洞',
                        cls: 'text-rose-600 dark:text-rose-400 font-semibold',
                      });
                    }
                    if (r.hasWeakPassword) {
                      hits.push({
                        label: '弱口令',
                        cls: 'text-amber-600 dark:text-amber-400 font-medium',
                      });
                    }
                    const reasonTooltip =
                      [r.highRiskPortReason, r.weakPasswordNote].filter(Boolean).join('；') ||
                      (r.isHighRiskComponent ? '存在高危组件版本暴露' : '未命中高危端口与弱口令');

                    return hits.length > 0 ? (
                      <div
                        title={reasonTooltip}
                        className="leading-5 text-xs whitespace-nowrap"
                      >
                        {hits.map((hit, idx) => (
                          <React.Fragment key={hit.label}>
                            {idx > 0 && (
                              <span
                                className="mx-1.5 text-slate-300 dark:text-slate-600 font-normal"
                                aria-hidden="true"
                              >
                                /
                              </span>
                            )}
                            <span className={hit.cls}>{hit.label}</span>
                          </React.Fragment>
                        ))}
                      </div>
                    ) : (
                      <span
                        title={reasonTooltip}
                        className="leading-5 text-xs text-slate-400 dark:text-slate-500 whitespace-nowrap"
                      >
                        未命中
                      </span>
                    );
                  },
                },
                {
                  key: 'vulns',
                  header: '关联漏洞概况',
                  sortable: true,
                  render: (r) => {
                    const weakCount = r.hasWeakPassword ? 1 : 0;
                    const totalVulnCount = r.vulns.length + weakCount;
                    if (totalVulnCount === 0) {
                      return (
                        <div className="min-w-0 whitespace-nowrap">
                          <span className="leading-5 font-mono text-xs text-slate-400 dark:text-slate-500 tabular-nums">
                            0
                            <span className="ml-1 font-sans">个漏洞</span>
                          </span>
                        </div>
                      );
                    }

                    const levelOrder: VulnLevel[] = ['key-vuln', 'urgent', 'high', 'medium', 'low'];
                    const levelMeta: Record<VulnLevel, { label: string; cls: string }> = {
                      'key-vuln': { label: '关键', cls: 'text-rose-600 dark:text-rose-400 font-medium' },
                      urgent: { label: '紧急', cls: 'text-orange-600 dark:text-orange-400 font-medium' },
                      high: { label: '高危', cls: 'text-slate-500 dark:text-slate-400' },
                      medium: { label: '中危', cls: 'text-slate-400 dark:text-slate-500' },
                      low: { label: '低危', cls: 'text-slate-400 dark:text-slate-500' },
                    };
                    const counts = new Map<VulnLevel, number>();
                    r.vulns.forEach((v) => {
                      counts.set(v.severity, (counts.get(v.severity) ?? 0) + 1);
                    });
                    const breakdownItems: { key: string; text: string; cls: string }[] = levelOrder
                      .filter((lvl) => (counts.get(lvl) ?? 0) > 0)
                      .map((lvl) => ({
                        key: lvl,
                        text: `${levelMeta[lvl].label} ${counts.get(lvl)}`,
                        cls: levelMeta[lvl].cls,
                      }));
                    if (r.hasWeakPassword) {
                      breakdownItems.push({
                        key: 'weak-pwd',
                        text: '弱口令 1',
                        cls: 'text-amber-600 dark:text-amber-400 font-medium',
                      });
                    }
                    const breakdownTitle = breakdownItems.map((b) => b.text).join(' / ');

                    return (
                      <div className="min-w-0 max-w-[176px]">
                        <div className="leading-5 whitespace-nowrap tabular-nums">
                          <span className="font-mono text-xs font-semibold text-slate-900 dark:text-white">
                            {totalVulnCount}
                          </span>
                          <span className="ml-1 text-xs font-medium text-slate-600 dark:text-slate-300">
                            个漏洞
                          </span>
                        </div>
                        <p
                          title={`${breakdownTitle}（展开行查看全部漏洞明细）`}
                          className="mt-0.5 leading-4 text-[11px] tabular-nums truncate"
                        >
                          {breakdownItems.map((item, idx) => (
                            <React.Fragment key={item.key}>
                              {idx > 0 && (
                                <span
                                  className="mx-1 text-slate-300 dark:text-slate-600"
                                  aria-hidden="true"
                                >
                                  /
                                </span>
                              )}
                              <span className={item.cls}>{item.text}</span>
                            </React.Fragment>
                          ))}
                        </p>
                      </div>
                    );
                  },
                },
                {
                  key: 'remediation',
                  header: '闭环状态',
                  render: (r) => renderRemediationCell(r),
                },
              ]}
              rowActions={(a) => [
                {
                  id: 'detail',
                  label: '详情',
                  tone: 'primary',
                  onClick: () => openAssetDrawer(a.id),
                },
              ]}
              renderExpanded={(a) => {
                const sortedVulns = sortVulnsForDisplay(a.vulns);
                const totalExpandedVulns = sortedVulns.length + (a.hasWeakPassword ? 1 : 0);
                const isPortConverged = Boolean(portConverged[a.id]);
                const isWeakNotified = Boolean(weakPwdNotified[a.id]);

                return (
                  <div className="space-y-3">
                    {(a.isHighRiskPort || a.highRiskPortReason) && (
                      <div className="rounded-xl border border-rose-200/75 dark:border-rose-500/20 bg-rose-500/[0.03] dark:bg-rose-500/[0.05] px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-3">
                        <div className="min-w-0 flex items-center gap-2 text-xs">
                          <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-rose-600 dark:text-rose-400" />
                          <span className="font-medium text-rose-700 dark:text-rose-300 shrink-0">
                            高危端口
                            <span className="ml-1 font-mono text-rose-600/85 dark:text-rose-400">
                              :{a.internalPort}
                            </span>
                          </span>
                          <span className="text-rose-300 dark:text-rose-500/40" aria-hidden="true">
                            |
                          </span>
                          <span className="text-slate-600 dark:text-slate-300">
                            {a.highRiskPortReason || '高危服务端口直接暴露互联网'}
                          </span>
                        </div>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleHighRiskPortConverge(a);
                          }}
                          className={`h-7 px-3 rounded-lg border text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                            isPortConverged
                              ? 'border-emerald-200 dark:border-emerald-500/30 bg-emerald-500/[0.08] text-emerald-700 dark:text-emerald-400'
                              : 'border-rose-200/90 dark:border-rose-500/25 bg-white/85 dark:bg-white/[0.04] text-rose-600 dark:text-rose-400 hover:bg-rose-500/[0.09] hover:border-rose-300 dark:hover:border-rose-400/45'
                          }`}
                        >
                          {isPortConverged ? '已发起收敛' : '收敛'}
                        </button>
                      </div>
                    )}

                    {totalExpandedVulns === 0 ? (
                      <div className="rounded-xl border border-slate-200/75 dark:border-white/[0.07] bg-white/70 dark:bg-[#131C2E]/70 px-4 py-3 text-xs text-slate-500 dark:text-slate-400">
                        当前资产暂无关联漏洞或弱口令风险。
                      </div>
                    ) : (
                      <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-white/85 dark:bg-[#131C2E]/85 overflow-hidden">
                        <div className="px-4 py-2 border-b border-slate-200/70 dark:border-white/[0.06] bg-slate-100/50 dark:bg-white/[0.025] flex flex-wrap items-center justify-between gap-2 text-[11px]">
                          <div className="flex items-center gap-2">
                            <span className="font-semibold text-slate-700 dark:text-slate-200">
                              全部漏洞明细
                            </span>
                            <span className="font-mono text-slate-400 dark:text-slate-500 tabular-nums">
                              共 {totalExpandedVulns} 项
                            </span>
                          </div>
                          <span className="text-slate-400 dark:text-slate-500">
                            关键漏洞已按含 EXP 优先排序
                          </span>
                        </div>

                        <div className="divide-y divide-slate-200/65 dark:divide-white/[0.06]">
                          {sortedVulns.map((v) => {
                            const ruleKey = `${a.id}:${v.cve}`;
                            const ruleState = itemRuleActions[ruleKey];
                            const isKeyVuln = v.severity === 'key-vuln';
                            const isRuleMenuOpen = activeRuleMenu?.key === ruleKey;

                            return (
                              <div
                                key={v.cve}
                                className="px-4 py-3 flex flex-wrap items-start justify-between gap-5 text-xs hover:bg-slate-50/70 dark:hover:bg-white/[0.02] transition-colors"
                              >
                                <div className="min-w-0 flex-1 space-y-2">
                                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                                    <span className="font-semibold text-[12.5px] text-slate-900 dark:text-white">
                                      {v.title}
                                    </span>
                                    <VulnLevelText level={v.severity} />
                                    {isKeyVuln && v.hasExp && (
                                      <span className="inline-flex items-center px-1.5 py-[1px] rounded-[5px] bg-rose-500/10 border border-rose-500/25 text-[10.5px] font-mono font-semibold text-rose-600 dark:text-rose-400">
                                        有 EXP
                                      </span>
                                    )}
                                    <span className="font-mono text-[11px] px-1.5 py-[1px] rounded bg-slate-100/90 dark:bg-white/[0.06] text-slate-600 dark:text-slate-300">
                                      {v.cve}
                                    </span>
                                  </div>

                                  <div className="grid grid-cols-[62px_1fr] gap-x-2 gap-y-1 text-[11.5px] leading-relaxed items-baseline">
                                    <span className="text-slate-400 dark:text-slate-500 select-none">
                                      漏洞描述
                                    </span>
                                    <p className="text-slate-600 dark:text-slate-300">
                                      {v.description ||
                                        `${v.component} 存在 ${v.title} 安全缺陷，可能被攻击者远程利用。`}
                                    </p>
                                    <span className="text-slate-400 dark:text-slate-500 select-none">
                                      修复建议
                                    </span>
                                    <p className="text-slate-500 dark:text-slate-400">
                                      {v.fixAdvice}
                                    </p>
                                  </div>
                                </div>

                                <div
                                  className="shrink-0 flex flex-wrap justify-end gap-1.5 pt-0.5"
                                  onClick={(e) => e.stopPropagation()}
                                >
                                  {isKeyVuln ? (
                                    <button
                                      type="button"
                                      data-rule-trigger={ruleKey}
                                      aria-expanded={isRuleMenuOpen}
                                      aria-haspopup="menu"
                                      onClick={(e) => {
                                        if (isRuleMenuOpen) {
                                          setActiveRuleMenu(null);
                                          return;
                                        }
                                        const rect = e.currentTarget.getBoundingClientRect();
                                        const menuWidth = 144;
                                        const estHeight = 84;
                                        const openUp =
                                          window.innerHeight - rect.bottom < estHeight + 12 &&
                                          rect.top > estHeight;
                                        setActiveRuleMenu({
                                          key: ruleKey,
                                          asset: a,
                                          vuln: v,
                                          top: openUp ? rect.top - 6 : rect.bottom + 6,
                                          left: Math.max(
                                            12,
                                            Math.min(
                                              rect.right - menuWidth,
                                              window.innerWidth - menuWidth - 12
                                            )
                                          ),
                                          openUp,
                                        });
                                      }}
                                      className={`inline-flex items-center justify-center gap-1 h-7 px-2.5 rounded-lg border text-[11px] font-medium transition-colors whitespace-nowrap ${
                                        ruleState === 'block'
                                          ? 'border-rose-300/80 dark:border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300'
                                          : ruleState === 'alert'
                                          ? 'border-amber-300/80 dark:border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300'
                                          : 'border-rose-200/90 dark:border-rose-500/25 bg-rose-500/[0.04] text-rose-600 dark:text-rose-400 hover:bg-rose-500/[0.11] hover:border-rose-300 dark:hover:border-rose-400/45'
                                      }`}
                                    >
                                      <span>
                                        {ruleState === 'block'
                                          ? '已下发阻断'
                                          : ruleState === 'alert'
                                          ? '已下发告警'
                                          : '下发规则'}
                                      </span>
                                      <ChevronDown
                                        className={`w-3 h-3 opacity-70 transition-transform duration-150 ${
                                          isRuleMenuOpen ? 'rotate-180' : ''
                                        }`}
                                      />
                                    </button>
                                  ) : null}
                                  {renderVulnTicketButton(a, v)}
                                </div>
                              </div>
                            );
                          })}

                          {a.hasWeakPassword && (
                            <div className="px-4 py-3 flex flex-wrap items-start justify-between gap-5 text-xs hover:bg-slate-50/70 dark:hover:bg-white/[0.02] transition-colors">
                              <div className="min-w-0 flex-1 space-y-2">
                                <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                                  <span className="font-semibold text-[12.5px] text-slate-900 dark:text-white">
                                    {a.weakPasswordVulnName ||
                                      `${a.component.split(' ')[0]} 服务弱口令认证漏洞`}
                                  </span>
                                  <span className="inline-flex items-center gap-1 text-xs font-medium text-amber-600 dark:text-amber-400 whitespace-nowrap">
                                    <KeyRound className="w-3.5 h-3.5 shrink-0" />
                                    <span>弱口令</span>
                                  </span>
                                </div>

                                <div className="grid grid-cols-[62px_1fr] gap-x-2 gap-y-1 text-[11.5px] leading-relaxed items-baseline">
                                  <span className="text-slate-400 dark:text-slate-500 select-none">
                                    漏洞描述
                                  </span>
                                  <p className="text-slate-600 dark:text-slate-300">
                                    {a.weakPasswordNote ||
                                      '口令认证强度不足或未启用强口令策略，存在被字典爆破及未授权接入风险。'}
                                  </p>
                                  <span className="text-slate-400 dark:text-slate-500 select-none">
                                    账号/密码
                                  </span>
                                  <div>
                                    <span className="font-mono font-medium text-slate-800 dark:text-slate-100 bg-slate-100/90 dark:bg-white/[0.06] px-1.5 py-[1px] rounded">
                                      {a.weakPasswordCredential || 'admin / 123456'}
                                    </span>
                                  </div>
                                </div>
                              </div>

                              <div
                                className="shrink-0 flex flex-wrap justify-end gap-1.5 pt-0.5"
                                onClick={(e) => e.stopPropagation()}
                              >
                                <AegisButton variant="outline" size="table" onClick={() => handleWeakPasswordTicket(a)}>
                                  生成单项工单
                                </AegisButton>
                                <button
                                  type="button"
                                  onClick={() => handleWeakPasswordNotify(a)}
                                  className={`inline-flex items-center justify-center gap-1 h-7 px-2.5 rounded-lg border text-[11px] font-medium transition-colors whitespace-nowrap ${
                                    isWeakNotified
                                      ? 'border-emerald-200 dark:border-emerald-500/30 bg-emerald-500/[0.08] text-emerald-700 dark:text-emerald-400'
                                      : 'border-amber-200/90 dark:border-amber-500/30 bg-amber-500/[0.05] text-amber-700 dark:text-amber-300 hover:bg-amber-500/[0.12] hover:border-amber-300'
                                  }`}
                                >
                                  {isWeakNotified ? '已通知' : '通知'}
                                </button>
                              </div>
                            </div>
                          )}
                        </div>
                      </div>
                    )}
                  </div>
                );
              }}
            />
            </div>

            <div className="shrink-0">
            <AegisPagination
              variant="capsule-bar"
              currentPage={Math.min(page, totalPages)}
              totalPages={totalPages}
              totalItems={filteredAssets.length}
              pageSize={pageSize}
              onPageChange={setPage}
              onPageSizeChange={(size) => {
                setPageSize(size);
                setPage(1);
              }}
            />
            </div>
          </div>
        )}
      </div>



      {/* DRAWER: EASM 手动授权三条件配置抽屉（无弹框套弹框） */}
      <AegisDrawer
        open={easmDrawerOpen}
        onClose={() => setEasmDrawerOpen(false)}
        size="md"
        title="授权发起 EASM 主动扫描"
        subtitle="严禁自动触发 · 须完成目标范围、端口及 NTA 采集三条件手动确认"
        footerLeft={
          <AegisSwitch
            size="sm"
            checked={easmSimulateFailure}
            onChange={setEasmSimulateFailure}
            label="模拟接口异常"
          />
        }
        footer={
          <>
            <AegisButton variant="default" onClick={() => setEasmDrawerOpen(false)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              loading={easmSubmitting}
              leftIcon={
                easmManualConfirmed ? (
                  <ShieldCheck className="w-3.5 h-3.5" />
                ) : (
                  <Lock className="w-3.5 h-3.5" />
                )
              }
              onClick={() => handleSubmitEasmScan(false)}
            >
              {easmManualConfirmed ? '确认授权并发起' : '请先完成授权勾选'}
            </AegisButton>
          </>
        }
      >
        {(() => {
          const ipValid = isValidIpOrCidrList(easmIpRange);
          const customPortValid =
            easmPortMode !== 'custom' || isValidPortSpec(easmCustomPorts);
          const ntaReady = easmNtaChecked && easmNtaProbeStatus === 'verified';
          const ipSegmentCount = easmIpRange
            .split(/[,，\s]+/)
            .map((s) => s.trim())
            .filter(Boolean).length;
          const portScopeSummary =
            easmPortMode === 'all'
              ? '全端口 1–65535'
              : easmPortMode === 'top100'
              ? 'Top 100 高危端口'
              : easmCustomPorts.trim() || '自定义端口';

          const readinessSteps = [
            { id: 'ip', label: '1. 目标范围', ok: ipValid },
            { id: 'port', label: '2. 扫描端口', ok: customPortValid },
            { id: 'nta', label: '3. NTA 采集', ok: ntaReady },
            { id: 'auth', label: '人工授权', ok: easmManualConfirmed },
          ];

          return (
            <div className="space-y-5">
              {/* 顶部四项实时就绪检查条 */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                {readinessSteps.map((step) => (
                  <div
                    key={step.id}
                    className={`px-2.5 py-2 rounded-xl border text-[11px] flex items-center gap-1.5 transition-colors ${
                      step.ok
                        ? 'border-emerald-200/85 dark:border-emerald-500/25 bg-emerald-50/55 dark:bg-emerald-500/[0.06] text-emerald-700 dark:text-emerald-300 font-medium'
                        : step.id === 'auth'
                        ? 'border-amber-200/90 dark:border-amber-500/30 bg-amber-50/55 dark:bg-amber-500/[0.06] text-amber-700 dark:text-amber-300 font-medium'
                        : 'border-slate-200/80 dark:border-white/[0.08] bg-slate-50/60 dark:bg-white/[0.02] text-slate-500 dark:text-slate-400'
                    }`}
                  >
                    {step.ok ? (
                      <CheckCircle2 className="w-3.5 h-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                    ) : (
                      <span
                        className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                          step.id === 'auth' ? 'bg-amber-500' : 'bg-slate-300 dark:bg-slate-600'
                        }`}
                      />
                    )}
                    <span className="truncate">{step.label}</span>
                  </div>
                ))}
              </div>

              {easmApiError && (
                <div className="p-3.5 rounded-xl border border-rose-300/85 dark:border-rose-500/35 bg-rose-50/75 dark:bg-rose-500/[0.08] flex flex-wrap items-center justify-between gap-3 text-xs text-rose-700 dark:text-rose-300">
                  <span>{easmApiError}</span>
                  <AegisButton
                    variant="danger"
                    size="table"
                    leftIcon={<RotateCcw className="w-3 h-3" />}
                    onClick={() => handleSubmitEasmScan(true)}
                  >
                    立即重试
                  </AegisButton>
                </div>
              )}

              <div className="divide-y divide-slate-200/75 dark:divide-white/[0.08]">
                {/* 条件 1：精确互联网 IP / CIDR 范围 */}
                <div className="pb-5 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                      1. 精确互联网 IP / CIDR 范围
                      <span className="text-rose-500 ml-0.5">*</span>
                    </span>
                    <div className="flex items-center gap-1.5 text-[11px]">
                      <button
                        type="button"
                        onClick={() => setEasmIpRange('203.0.113.10/29')}
                        className="px-2 py-0.5 rounded-md border border-slate-200/85 dark:border-white/10 text-slate-500 dark:text-slate-400 hover:text-violet-700 dark:hover:text-violet-300 hover:border-violet-400/50 transition-colors font-mono"
                      >
                        NAT 盲区段
                      </button>
                      <button
                        type="button"
                        onClick={() => setEasmIpRange('198.51.100.80/28')}
                        className="px-2 py-0.5 rounded-md border border-slate-200/85 dark:border-white/10 text-slate-500 dark:text-slate-400 hover:text-violet-700 dark:hover:text-violet-300 hover:border-violet-400/50 transition-colors font-mono"
                      >
                        办公出口段
                      </button>
                    </div>
                  </div>
                  <AegisInput
                    prefixIcon={<Globe className="w-3.5 h-3.5" />}
                    placeholder="例如：203.0.113.10/29, 198.51.100.42"
                    value={easmIpRange}
                    onChange={(e) => setEasmIpRange(e.target.value)}
                    status={easmSubmitAttempted && !ipValid ? 'error' : 'default'}
                    helperText={
                      easmSubmitAttempted && !ipValid
                        ? '请输入合法公网 IPv4 或 CIDR 网段'
                        : ipValid
                        ? `已校验 ${ipSegmentCount} 个公网目标范围 · 严禁输入 0.0.0.0/0 泛扫`
                        : undefined
                    }
                  />
                </div>

                {/* 条件 2：扫描端口范围（策略卡三选一） */}
                <div className="py-5 space-y-3">
                  <AegisRadioGroup
                    label="2. 扫描端口范围"
                    required
                    layout="card"
                    value={easmPortMode}
                    onChange={(v) => setEasmPortMode(v as 'top100' | 'all' | 'custom')}
                    options={[
                      {
                        value: 'top100',
                        label: '经典高危端口',
                        description: 'Top 100 · ~1 分钟',
                      },
                      {
                        value: 'all',
                        label: '全端口扫描',
                        description: '1–65535 · ~8 分钟',
                      },
                      {
                        value: 'custom',
                        label: '自定义端口',
                        description: '精确指定端口段',
                      },
                    ]}
                  />
                  {easmPortMode === 'custom' && (
                    <AegisInput
                      required
                      prefixIcon={<Hash className="w-3.5 h-3.5" />}
                      placeholder="例如：22, 80, 443, 3389, 8000-8100"
                      value={easmCustomPorts}
                      onChange={(e) => setEasmCustomPorts(e.target.value)}
                      status={easmSubmitAttempted && !customPortValid ? 'error' : 'default'}
                      helperText={
                        easmSubmitAttempted && !customPortValid
                          ? '端口格式无效（范围 1–65535）'
                          : undefined
                      }
                    />
                  )}
                </div>

                {/* 条件 3：NTA 流量采集校验 */}
                <div className="py-5 space-y-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                      3. NTA 流量采集校验
                      <span className="text-rose-500 ml-0.5">*</span>
                    </span>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <AegisButton
                        variant="default"
                        size="table"
                        loading={easmNtaProbeStatus === 'checking'}
                        onClick={() => handleVerifyNta(false)}
                      >
                        校验采集
                      </AegisButton>
                      <AegisButton
                        variant="text"
                        size="table"
                        onClick={() => handleVerifyNta(true)}
                      >
                        模拟失败
                      </AegisButton>
                    </div>
                  </div>

                  {/* 内联探针采集状态栏 */}
                  <div
                    className={`rounded-xl border px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs transition-colors ${
                      easmNtaProbeStatus === 'verified'
                        ? 'border-emerald-200/85 dark:border-emerald-500/25 bg-emerald-50/50 dark:bg-emerald-500/[0.05]'
                        : easmNtaProbeStatus === 'failed'
                        ? 'border-rose-300/85 dark:border-rose-500/35 bg-rose-50/60 dark:bg-rose-500/[0.08]'
                        : 'border-slate-200/85 dark:border-white/[0.08] bg-slate-50/75 dark:bg-white/[0.025]'
                    }`}
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <span
                        className={`w-2 h-2 rounded-full shrink-0 ${
                          easmNtaProbeStatus === 'verified'
                            ? 'bg-emerald-500'
                            : easmNtaProbeStatus === 'failed'
                            ? 'bg-rose-500'
                            : easmNtaProbeStatus === 'checking'
                            ? 'bg-violet-500 animate-pulse'
                            : 'bg-slate-400'
                        }`}
                      />
                      <span
                        className={`font-medium ${
                          easmNtaProbeStatus === 'verified'
                            ? 'text-emerald-700 dark:text-emerald-300'
                            : easmNtaProbeStatus === 'failed'
                            ? 'text-rose-700 dark:text-rose-300'
                            : 'text-slate-600 dark:text-slate-300'
                        }`}
                      >
                        {easmNtaProbeStatus === 'verified'
                          ? '采集就绪 · 内网旁路已验证可捕获探测标记'
                          : easmNtaProbeStatus === 'failed'
                          ? '未捕获探测标记 · 请核查镜像旁路位置'
                          : easmNtaProbeStatus === 'checking'
                          ? '正在检测 NTA 标记回传通道...'
                          : '待校验 NTA 采集连通性'}
                      </span>
                    </div>
                    <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 shrink-0">
                      X-Aegis-Probe: EASM-NTA-*
                    </span>
                  </div>

                  <AegisCheckbox
                    required
                    checked={easmNtaChecked}
                    onChange={setEasmNtaChecked}
                    status={easmSubmitAttempted && !ntaReady ? 'error' : 'default'}
                    helperText={
                      easmSubmitAttempted && !ntaReady
                        ? '须通过 NTA 采集校验并勾选确认'
                        : undefined
                    }
                    label="已核实 NTA 部署位置可捕获内网带标记流量"
                  />
                </div>

                {/* 最终人工授权签署区（独立警示样式，与普通技术校验显著区分） */}
                <div className="pt-5">
                  <div
                    onClick={() => setEasmManualConfirmed((prev) => !prev)}
                    className={`rounded-xl border p-4 space-y-3 transition-all cursor-pointer select-none ${
                      easmManualConfirmed
                        ? 'border-violet-500/60 dark:border-violet-400/50 bg-violet-50/75 dark:bg-violet-500/[0.10] shadow-[0_8px_22px_-12px_rgba(124,58,237,0.35)]'
                        : easmSubmitAttempted
                        ? 'border-rose-400 dark:border-rose-500/75 bg-rose-50/70 dark:bg-rose-500/[0.10]'
                        : 'border-amber-300/90 dark:border-amber-500/35 bg-amber-50/60 dark:bg-amber-500/[0.06] hover:border-amber-400 dark:hover:border-amber-400/55'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <span
                          className={`w-6 h-6 rounded-lg flex items-center justify-center shrink-0 ${
                            easmManualConfirmed
                              ? 'bg-violet-600 text-white'
                              : easmSubmitAttempted
                              ? 'bg-rose-500/15 text-rose-600 dark:text-rose-400'
                              : 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                          }`}
                        >
                          {easmManualConfirmed ? (
                            <ShieldCheck className="w-3.5 h-3.5" />
                          ) : (
                            <Lock className="w-3.5 h-3.5" />
                          )}
                        </span>
                        <span className="text-xs font-semibold text-slate-900 dark:text-white">
                          最终人工授权签署
                        </span>
                      </div>

                      <span
                        className={`text-[11px] font-medium ${
                          easmManualConfirmed
                            ? 'text-violet-700 dark:text-violet-300'
                            : easmSubmitAttempted
                            ? 'text-rose-600 dark:text-rose-400'
                            : 'text-amber-700 dark:text-amber-300'
                        }`}
                      >
                        {easmManualConfirmed
                          ? '已授权单次执行'
                          : easmSubmitAttempted
                          ? '未完成授权确认'
                          : '待人工勾选确认'}
                      </span>
                    </div>

                    <div onClick={(e) => e.stopPropagation()}>
                      <AegisCheckbox
                        required
                        checked={easmManualConfirmed}
                        onChange={setEasmManualConfirmed}
                        status={
                          easmSubmitAttempted && !easmManualConfirmed ? 'error' : 'default'
                        }
                        helperText={
                          easmSubmitAttempted && !easmManualConfirmed
                            ? '严禁未授权发起扫描，请手动勾选确认后提交'
                            : undefined
                        }
                        label="手动授权单次执行本次 EASM 主动扫描"
                        description={`作用域：${
                          easmIpRange.trim() || '未填写公网范围'
                        } · ${portScopeSummary} · 仅本次生效，严禁系统自动轮询`}
                      />
                    </div>
                  </div>
                </div>
              </div>
            </div>
          );
        })()}
      </AegisDrawer>

      {/* MODAL 3: 持续自动化渗透测试 */}
      <AegisModal
        open={pentestModalOpen}
        onClose={() => setPentestModalOpen(false)}
        variant="glass"
        size="standard"
        title="发起深度渗透测试"
        footer={
          <>
            <AegisButton variant="default" onClick={() => setPentestModalOpen(false)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              loading={pentestRunning}
              leftIcon={<Crosshair className="w-3.5 h-3.5" />}
              onClick={handleTriggerPentest}
            >
              {pentestRunning ? '执行中...' : '调度渗透测试'}
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <AegisSelect
            label="目标暴露资产"
            variant="searchable"
            value={pentestTargetAssetId}
            onChange={setPentestTargetAssetId}
            options={assets.map((a) => ({
              value: a.id,
              label: hasPublicEndpoint(a)
                ? `${a.externalIp}:${a.externalPort} → ${a.internalIp}:${a.internalPort}`
                : `${a.internalIp}:${a.internalPort}（${
                    a.source === 'manual' ? '手动新增' : '被动流量'
                  } · 无公网 IP）`,
              hint: a.component,
            }))}
          />

          <AegisInput
            required
            label="客户跨网身份授权标识"
            value={pentestIdentityCode}
            onChange={(e) => setPentestIdentityCode(e.target.value)}
            status={!pentestIdentityCode.trim() ? 'error' : 'default'}
            helperText={!pentestIdentityCode.trim() ? '请填写跨网协同身份标识' : undefined}
          />

          <AegisInput
            label="验证关注点（可选）"
            placeholder="如：接口鉴权绕过、反序列化链"
            value={pentestScopeNote}
            onChange={(e) => setPentestScopeNote(e.target.value)}
          />

          <AegisCheckbox
            required
            checked={pentestCrossNetReady}
            onChange={setPentestCrossNetReady}
            status={!pentestCrossNetReady ? 'error' : 'default'}
            helperText={!pentestCrossNetReady ? '需确认跨网协同通道就绪' : undefined}
            label="已核验跨网协同通道且仅针对授权暴露资产"
          />
        </div>
      </AegisModal>

      {/* DRAWER: 暴露资产详情与研判闭环工作台 */}
      {(() => {
        const sortedDrawerVulns = selectedAsset ? sortVulnsForDisplay(selectedAsset.vulns) : [];
        const keyDrawerVulnCount = sortedDrawerVulns.filter((v) => v.severity === 'key-vuln').length;
        const weakDrawerCount = selectedAsset?.hasWeakPassword ? 1 : 0;
        const totalDrawerVulns = sortedDrawerVulns.length + weakDrawerCount;

        const isDrawerPortConverged = selectedAsset ? Boolean(portConverged[selectedAsset.id]) : false;
        const isDrawerWeakNotified = selectedAsset ? Boolean(weakPwdNotified[selectedAsset.id]) : false;

        const copyValue = (text: string, which: 'ext' | 'int', label: string) => {
          if (typeof navigator !== 'undefined' && navigator.clipboard) {
            navigator.clipboard.writeText(text).catch(() => {});
          }
          setCopiedEndpoint(which);
          pushToast('success', `已复制${label}`, text);
          setTimeout(() => setCopiedEndpoint(null), 1600);
        };

        return (
          <AegisDrawer
            open={Boolean(selectedAsset)}
            onClose={() => {
              setActiveRuleMenu(null);
              setSelectedAssetId(null);
            }}
            size="lg"
            title={
              selectedAsset
                ? `${selectedAsset.assetName} · ${selectedAsset.component}`
                : '暴露面研判'
            }
            subtitle={
              selectedAsset
                ? `${selectedAsset.id} · ${selectedAsset.protocol} · ${SOURCE_LABEL[selectedAsset.source]} · 发现于 ${selectedAsset.discoveredAt}`
                : undefined
            }
            footerLeft={
              selectedAsset && (
                <div className="flex items-center gap-2 text-xs whitespace-nowrap">
                  <span className="text-slate-400 dark:text-slate-500">当前状态</span>
                  <span
                    className={`font-medium ${REMEDIATION_META[selectedAsset.remediationStatus].textClass}`}
                  >
                    {REMEDIATION_META[selectedAsset.remediationStatus].label}
                  </span>
                  <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
                    ·
                  </span>
                  <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
                    {totalDrawerVulns} 个漏洞
                  </span>
                </div>
              )
            }
            footer={
              selectedAsset && (
                <div className="flex flex-wrap items-center justify-end gap-2">
                  <AegisButton variant="primary" onClick={() => openAssetTicket(selectedAsset.internalIp)}>
                    生成整机工单
                  </AegisButton>
                  <AegisButton
                    variant="outline"
                    leftIcon={<Crosshair className="w-3.5 h-3.5" />}
                    onClick={() => {
                      setActiveRuleMenu(null);
                      setPentestTargetAssetId(selectedAsset.id);
                      setSelectedAssetId(null);
                      setPentestModalOpen(true);
                    }}
                  >
                    发起深度渗透
                  </AegisButton>
                  <AegisButton
                    variant="default"
                    onClick={() => {
                      setActiveRuleMenu(null);
                      setSelectedAssetId(null);
                    }}
                  >
                    关闭
                  </AegisButton>
                </div>
              )
            }
          >
            {selectedAsset && (
              <div className="space-y-5">
                {/* 暴露映射与四维风险概览卡片 */}
                <div className="rounded-xl bg-white/90 dark:bg-white/[0.025] border border-slate-200/85 dark:border-white/[0.08] overflow-hidden divide-y divide-slate-200/75 dark:divide-white/[0.07]">
                  <div className="px-4 py-3.5 grid grid-cols-[auto_1fr_auto] items-center gap-3">
                    <div className="min-w-0">
                      <span className="block text-[11px] text-slate-500 dark:text-slate-400">
                        公网入口
                      </span>
                      {hasPublicEndpoint(selectedAsset) ? (
                        <button
                          type="button"
                          onClick={() =>
                            copyValue(
                              `${selectedAsset.externalIp}:${selectedAsset.externalPort}`,
                              'ext',
                              '公网入口地址'
                            )
                          }
                          title="点击复制公网地址"
                          className="group mt-0.5 inline-flex items-center gap-1.5 font-mono text-[13.5px] font-semibold text-slate-900 dark:text-white tabular-nums hover:text-slate-700 dark:hover:text-slate-200 transition-colors"
                        >
                          <span>
                            {selectedAsset.externalIp}:{selectedAsset.externalPort}
                          </span>
                          {copiedEndpoint === 'ext' ? (
                            <Check className="w-3 h-3 text-emerald-500 shrink-0" />
                          ) : (
                            <Copy className="w-3 h-3 text-slate-400 dark:text-slate-500 group-hover:text-slate-600 dark:group-hover:text-slate-300 shrink-0 transition-colors" />
                          )}
                        </button>
                      ) : (
                        <div className="mt-0.5 text-[13px] font-medium text-slate-400 dark:text-slate-500">
                          {selectedAsset.source === 'manual' ? '未填写（手动录入）' : '未获取（被动流量）'}
                        </div>
                      )}
                    </div>

                    <div className="flex flex-col items-center justify-center px-2 min-w-[128px] gap-1">
                      <span
                        className={`text-[11px] font-semibold whitespace-nowrap ${
                          selectedAsset.remediationStatus === 'block-enforced'
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : !hasPublicEndpoint(selectedAsset)
                            ? 'text-slate-600 dark:text-slate-300'
                            : selectedAsset.natBypass
                            ? 'text-violet-700 dark:text-violet-300'
                            : 'text-rose-600 dark:text-rose-400'
                        }`}
                      >
                        {selectedAsset.remediationStatus === 'block-enforced'
                          ? '入向已阻断'
                          : !hasPublicEndpoint(selectedAsset)
                          ? selectedAsset.source === 'manual'
                            ? '手动录入暴露'
                            : '被动流量识别'
                          : selectedAsset.natBypass
                          ? 'NAT 穿透暴露'
                          : '公网直连暴露'}
                      </span>

                      {selectedAsset.remediationStatus === 'block-enforced' ? (
                        <div className="w-full flex items-center gap-1.5">
                          <span className="flex-1 border-t border-dashed border-emerald-400/75 dark:border-emerald-500/45" />
                          <Ban className="w-3 h-3 text-emerald-600 dark:text-emerald-400 shrink-0" />
                          <span className="flex-1 border-t border-dashed border-emerald-400/75 dark:border-emerald-500/45" />
                        </div>
                      ) : !hasPublicEndpoint(selectedAsset) ? (
                        <div className="w-full flex items-center">
                          <span className="flex-1 border-t border-dashed border-slate-300 dark:border-white/20" />
                          <ArrowRight className="w-3.5 h-3.5 shrink-0 -ml-1 text-slate-400 dark:text-slate-500" />
                        </div>
                      ) : (
                        <div className="w-full flex items-center">
                          <span
                            className={`h-[1.5px] flex-1 ${
                              selectedAsset.natBypass
                                ? 'bg-violet-300/90 dark:bg-violet-500/45'
                                : 'bg-rose-300/90 dark:bg-rose-500/45'
                            }`}
                          />
                          <ArrowRight
                            className={`w-3.5 h-3.5 shrink-0 -ml-1 ${
                              selectedAsset.natBypass
                                ? 'text-violet-500 dark:text-violet-400'
                                : 'text-rose-500 dark:text-rose-400'
                            }`}
                          />
                        </div>
                      )}

                      <span className="text-[10.5px] text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                        {selectedAsset.remediationStatus === 'block-enforced'
                          ? selectedAsset.probeTag
                            ? `已拦截 · ${selectedAsset.probeTag}`
                            : '已切断外部访问路径'
                          : !hasPublicEndpoint(selectedAsset)
                          ? selectedAsset.source === 'manual'
                            ? '人工标记内网暴露 · 无公网入口'
                            : '仅监测内网暴露 · 可用 EASM 补全'
                          : selectedAsset.natBypass
                          ? selectedAsset.probeTag
                            ? `探针 ${selectedAsset.probeTag}`
                            : '经 NAT 转发映射'
                          : selectedAsset.externalPort === selectedAsset.internalPort
                          ? '无转换 · 直通内网端口'
                          : '端口映射直通内网'}
                      </span>
                    </div>

                    <div className="min-w-0 text-right">
                      <span className="block text-[11px] text-slate-500 dark:text-slate-400">
                        内网映射资产
                      </span>
                      <button
                        type="button"
                        onClick={() =>
                          copyValue(
                            `${selectedAsset.internalIp}:${selectedAsset.internalPort}`,
                            'int',
                            '内网映射地址'
                          )
                        }
                        title="点击复制内网地址"
                        className="group mt-0.5 inline-flex items-center gap-1.5 font-mono text-[13.5px] font-semibold tabular-nums hover:opacity-85 transition-opacity"
                      >
                        {copiedEndpoint === 'int' ? (
                          <Check className="w-3 h-3 text-emerald-500 shrink-0" />
                        ) : (
                          <Copy className="w-3 h-3 text-slate-400 dark:text-slate-500 group-hover:text-slate-600 dark:group-hover:text-slate-300 shrink-0 transition-colors" />
                        )}
                        <span>
                          <span className="text-slate-800 dark:text-slate-100">
                            {selectedAsset.internalIp}
                          </span>
                          <span className="text-slate-400 dark:text-slate-500">:</span>
                          <span className="text-violet-600 dark:text-violet-400">
                            {selectedAsset.internalPort}
                          </span>
                        </span>
                      </button>
                    </div>
                  </div>

                  <div className="grid grid-cols-4 divide-x divide-slate-200/75 dark:divide-white/[0.07] bg-slate-50/70 dark:bg-white/[0.02] py-2.5 text-xs">
                    <div className="px-3.5 space-y-0.5 min-w-0">
                      <span className="text-[11px] text-slate-500 dark:text-slate-400">
                        通信协议
                      </span>
                      <p className="font-mono text-[12.5px] font-semibold text-slate-800 dark:text-slate-100 truncate">
                        {selectedAsset.protocol}
                      </p>
                    </div>
                    <div className="px-3.5 space-y-0.5 min-w-0">
                      <span className="text-[11px] text-slate-500 dark:text-slate-400">
                        高危端口
                      </span>
                      <p
                        className={`font-mono text-[12.5px] font-semibold truncate tabular-nums ${
                          selectedAsset.isHighRiskPort
                            ? 'text-rose-600 dark:text-rose-400'
                            : 'text-slate-500 dark:text-slate-400 font-sans font-medium'
                        }`}
                      >
                        {selectedAsset.isHighRiskPort
                          ? `:${selectedAsset.internalPort}`
                          : '正常'}
                      </p>
                    </div>
                    <div className="px-3.5 space-y-0.5 min-w-0">
                      <span className="text-[11px] text-slate-500 dark:text-slate-400">
                        关键漏洞
                      </span>
                      <p
                        className={`text-[12.5px] font-semibold truncate tabular-nums ${
                          keyDrawerVulnCount > 0
                            ? 'text-rose-600 dark:text-rose-400'
                            : 'text-slate-500 dark:text-slate-400 font-medium'
                        }`}
                      >
                        {keyDrawerVulnCount > 0 ? `命中 ${keyDrawerVulnCount} 项` : '未命中'}
                      </p>
                    </div>
                    <div className="px-3.5 space-y-0.5 min-w-0">
                      <span className="text-[11px] text-slate-500 dark:text-slate-400">
                        弱口令
                      </span>
                      <p
                        className={`text-[12.5px] font-semibold truncate ${
                          selectedAsset.hasWeakPassword
                            ? 'text-amber-600 dark:text-amber-400'
                            : 'text-slate-500 dark:text-slate-400 font-medium'
                        }`}
                      >
                        {selectedAsset.hasWeakPassword ? '命中风险' : '正常'}
                      </p>
                    </div>
                  </div>
                </div>

                {/* 分区导航标签 */}
                <AegisTabs
                  variant="underline"
                  value={drawerTab}
                  onChange={setDrawerTab}
                  ariaLabel="资产详情信息分组"
                  items={[
                    {
                      id: 'vulns',
                      label: '风险与漏洞',
                      count: totalDrawerVulns,
                    },
                    {
                      id: 'pentest',
                      label: '渗透验证',
                    },
                  ]}
                />

                {/* TAB A: 风险与漏洞（与表格下拉同构的细粒度治理） */}
                {drawerTab === 'vulns' && (
                  <div className="space-y-4">
                    {(selectedAsset.isHighRiskPort || selectedAsset.highRiskPortReason) && (
                      <div className="rounded-xl border border-rose-200/75 dark:border-rose-500/20 bg-rose-500/[0.03] dark:bg-rose-500/[0.05] px-4 py-3 flex items-center justify-between gap-4">
                        <div className="min-w-0 space-y-0.5">
                          <div className="flex items-center gap-1.5 text-xs font-medium text-rose-700 dark:text-rose-300">
                            <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-rose-600 dark:text-rose-400" />
                            <span>
                              高危端口暴露
                              <span className="ml-1 font-mono text-rose-600 dark:text-rose-400">
                                :{selectedAsset.internalPort}
                              </span>
                            </span>
                          </div>
                          <p className="text-[11.5px] text-slate-600 dark:text-slate-300 leading-relaxed">
                            {selectedAsset.highRiskPortReason || '高危服务端口直接暴露互联网'}
                          </p>
                        </div>
                        <div className="flex shrink-0 flex-wrap items-center justify-end gap-2">
                          {selectedAsset.isHighRiskPort && (
                            <AegisButton
                              variant="outline"
                              size="table"
                              onClick={() => handleSingleRiskTicket(selectedAsset, {
                                ...exposurePortToIncident(selectedAsset),
                                status: isDrawerPortConverged ? 'converged' : 'open',
                              })}
                            >
                              生成单项工单
                            </AegisButton>
                          )}
                          <button
                            type="button"
                            onClick={() => handleHighRiskPortConverge(selectedAsset)}
                            className={`h-7 px-3 rounded-lg border text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                              isDrawerPortConverged
                                ? 'border-emerald-200 dark:border-emerald-500/30 bg-emerald-500/[0.08] text-emerald-700 dark:text-emerald-400'
                                : 'border-rose-200/90 dark:border-rose-500/25 bg-white/85 dark:bg-white/[0.04] text-rose-600 dark:text-rose-400 hover:bg-rose-500/[0.09] hover:border-rose-300 dark:hover:border-rose-400/45'
                            }`}
                          >
                            {isDrawerPortConverged ? '已发起收敛' : '收敛'}
                          </button>
                        </div>
                      </div>
                    )}

                    {totalDrawerVulns === 0 ? (
                      <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] px-4 py-8 text-center space-y-2.5">
                        <p className="text-xs text-slate-500 dark:text-slate-400">
                          当前资产暂无关联漏洞或弱口令风险，可发起深度渗透验证确认深层可达性。
                        </p>
                        <AegisButton
                          variant="outline"
                          leftIcon={<Crosshair className="w-3.5 h-3.5" />}
                          onClick={() => setDrawerTab('pentest')}
                        >
                          查看渗透验证状态
                        </AegisButton>
                      </div>
                    ) : (
                      <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-white/85 dark:bg-white/[0.02] overflow-hidden">
                        <div className="px-4 py-2 border-b border-slate-200/70 dark:border-white/[0.06] bg-slate-100/50 dark:bg-white/[0.025] flex items-center justify-between text-[11px]">
                          <span className="font-semibold text-slate-700 dark:text-slate-200">
                            漏洞治理清单
                          </span>
                          <span className="text-slate-400 dark:text-slate-500 tabular-nums">
                            共 {totalDrawerVulns} 项 · 关键漏洞已按含 EXP 置顶
                          </span>
                        </div>

                        <div className="divide-y divide-slate-200/70 dark:divide-white/[0.06]">
                          {sortedDrawerVulns.map((v) => {
                                const ruleKey = `${selectedAsset.id}:${v.cve}`;
                                const ruleState = itemRuleActions[ruleKey];
                                const isKeyVuln = v.severity === 'key-vuln';
                                const isRuleMenuOpen = activeRuleMenu?.key === ruleKey;

                                return (
                                  <div key={v.cve} className="p-4 space-y-2.5">
                                    <div className="flex items-start justify-between gap-3">
                                      <div className="min-w-0 space-y-1">
                                        <p className="text-[13px] font-semibold text-slate-900 dark:text-white leading-snug">
                                          {v.title}
                                        </p>
                                        <div className="flex flex-wrap items-center gap-2 text-xs">
                                          <VulnLevelText level={v.severity} />
                                          {isKeyVuln && v.hasExp && (
                                            <span className="inline-flex items-center px-1.5 py-[1px] rounded-[5px] bg-rose-500/10 border border-rose-500/25 text-[10.5px] font-mono font-semibold text-rose-600 dark:text-rose-400">
                                              有 EXP
                                            </span>
                                          )}
                                          <span className="font-mono text-[11px] px-1.5 py-[1px] rounded bg-slate-100/90 dark:bg-white/[0.06] text-slate-600 dark:text-slate-300">
                                            {v.cve}
                                          </span>
                                        </div>
                                      </div>

                                      <div className="flex flex-wrap shrink-0 items-start justify-end gap-1.5 pt-0.5">
                                        {isKeyVuln ? (
                                          <button
                                            type="button"
                                            data-rule-trigger={ruleKey}
                                            aria-expanded={isRuleMenuOpen}
                                            aria-haspopup="menu"
                                            onClick={(e) => {
                                              if (isRuleMenuOpen) {
                                                setActiveRuleMenu(null);
                                                return;
                                              }
                                              const rect = e.currentTarget.getBoundingClientRect();
                                              const menuWidth = 144;
                                              const estHeight = 84;
                                              const openUp =
                                                window.innerHeight - rect.bottom < estHeight + 12 &&
                                                rect.top > estHeight;
                                              setActiveRuleMenu({
                                                key: ruleKey,
                                                asset: selectedAsset,
                                                vuln: v,
                                                top: openUp ? rect.top - 6 : rect.bottom + 6,
                                                left: Math.max(
                                                  12,
                                                  Math.min(
                                                    rect.right - menuWidth,
                                                    window.innerWidth - menuWidth - 12
                                                  )
                                                ),
                                                openUp,
                                              });
                                            }}
                                            className={`inline-flex items-center justify-center gap-1 h-7 px-2.5 rounded-lg border text-[11px] font-medium transition-colors whitespace-nowrap ${
                                              ruleState === 'block'
                                                ? 'border-rose-300/80 dark:border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300'
                                                : ruleState === 'alert'
                                                ? 'border-amber-300/80 dark:border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300'
                                                : 'border-rose-200/90 dark:border-rose-500/25 bg-rose-500/[0.04] text-rose-600 dark:text-rose-400 hover:bg-rose-500/[0.11] hover:border-rose-300 dark:hover:border-rose-400/45'
                                            }`}
                                          >
                                            <span>
                                              {ruleState === 'block'
                                                ? '已下发阻断'
                                                : ruleState === 'alert'
                                                ? '已下发告警'
                                                : '下发规则'}
                                            </span>
                                            <ChevronDown
                                              className={`w-3 h-3 opacity-70 transition-transform duration-150 ${
                                                isRuleMenuOpen ? 'rotate-180' : ''
                                              }`}
                                            />
                                          </button>
                                        ) : null}
                                        {renderVulnTicketButton(selectedAsset, v)}
                                      </div>
                                    </div>

                                    <div className="grid grid-cols-[64px_1fr] gap-x-2.5 gap-y-1 text-xs leading-relaxed items-baseline">
                                      <span className="text-[11px] text-slate-400 dark:text-slate-500 select-none">
                                        影响组件
                                      </span>
                                      <span className="font-mono text-[11.5px] text-slate-600 dark:text-slate-300">
                                        {v.component}
                                      </span>
                                      <span className="text-[11px] text-slate-400 dark:text-slate-500 select-none">
                                        漏洞描述
                                      </span>
                                      <p className="text-slate-600 dark:text-slate-300">
                                        {v.description ||
                                          `${v.component} 存在 ${v.title} 安全缺陷，可能被攻击者远程利用。`}
                                      </p>
                                      <span className="text-[11px] text-slate-400 dark:text-slate-500 select-none">
                                        修复建议
                                      </span>
                                      <p className="text-slate-500 dark:text-slate-400">
                                        {v.fixAdvice}
                                      </p>
                                    </div>
                                  </div>
                                );
                              })}

                              {selectedAsset.hasWeakPassword && (
                                <div className="p-4 space-y-2.5">
                                  <div className="flex items-start justify-between gap-3">
                                    <div className="min-w-0 space-y-1">
                                      <p className="text-[13px] font-semibold text-slate-900 dark:text-white leading-snug">
                                        {selectedAsset.weakPasswordVulnName ||
                                          `${selectedAsset.component.split(' ')[0]} 服务弱口令认证漏洞`}
                                      </p>
                                      <span className="inline-flex items-center gap-1 text-xs font-medium text-amber-600 dark:text-amber-400">
                                        <KeyRound className="w-3.5 h-3.5 shrink-0" />
                                        <span>弱口令</span>
                                      </span>
                                    </div>

                                    <div className="flex flex-wrap shrink-0 items-start justify-end gap-1.5 pt-0.5">
                                      <AegisButton variant="outline" size="table" onClick={() => handleWeakPasswordTicket(selectedAsset)}>
                                        生成单项工单
                                      </AegisButton>
                                      <button
                                        type="button"
                                        onClick={() => handleWeakPasswordNotify(selectedAsset)}
                                        className={`inline-flex items-center justify-center h-7 px-2.5 rounded-lg border text-[11px] font-medium transition-colors whitespace-nowrap ${
                                          isDrawerWeakNotified
                                            ? 'border-emerald-200 dark:border-emerald-500/30 bg-emerald-500/[0.08] text-emerald-700 dark:text-emerald-400'
                                            : 'border-amber-200/90 dark:border-amber-500/30 bg-amber-500/[0.05] text-amber-700 dark:text-amber-300 hover:bg-amber-500/[0.12] hover:border-amber-300'
                                        }`}
                                      >
                                        {isDrawerWeakNotified ? '已通知' : '通知'}
                                      </button>
                                    </div>
                                  </div>

                                  <div className="grid grid-cols-[64px_1fr] gap-x-2.5 gap-y-1 text-xs leading-relaxed items-baseline">
                                    <span className="text-[11px] text-slate-400 dark:text-slate-500 select-none">
                                      漏洞描述
                                    </span>
                                    <p className="text-slate-600 dark:text-slate-300">
                                      {selectedAsset.weakPasswordNote ||
                                        '口令认证强度不足或未启用强口令策略，存在被字典爆破及未授权接入风险。'}
                                    </p>
                                    <span className="text-[11px] text-slate-400 dark:text-slate-500 select-none">
                                      账号/密码
                                    </span>
                                    <div>
                                      <span className="font-mono text-[11.5px] font-medium text-slate-800 dark:text-slate-100 bg-slate-100/90 dark:bg-white/[0.06] px-1.5 py-[1px] rounded">
                                        {selectedAsset.weakPasswordCredential || 'admin / 123456'}
                                      </span>
                                    </div>
                                  </div>
                                </div>
                              )}
                            </div>
                          </div>
                    )}
                  </div>
                )}

                {/* TAB B: 深度渗透验证 */}
                {drawerTab === 'pentest' && (
                  <div className="space-y-4">
                    <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-white/80 dark:bg-white/[0.02] p-4 space-y-3">
                      <div className="flex items-center justify-between gap-3">
                        <div className="space-y-0.5">
                          <span className="text-[11px] text-slate-400 dark:text-slate-500">
                            自动化渗透验证状态
                          </span>
                          <p
                            className={`text-sm font-semibold ${
                              selectedAsset.pentestStatus === 'completed'
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : selectedAsset.pentestStatus === 'running'
                                ? 'text-violet-600 dark:text-violet-400'
                                : 'text-slate-700 dark:text-slate-200'
                            }`}
                          >
                            {selectedAsset.pentestStatus === 'completed'
                              ? '已完成深度渗透回写'
                              : selectedAsset.pentestStatus === 'running'
                              ? '跨网深度渗透验证执行中...'
                              : '尚未发起深度渗透验证'}
                          </p>
                        </div>

                        <AegisButton
                          variant="default"
                          disabled={selectedAsset.pentestStatus === 'running'}
                          leftIcon={<Crosshair className="w-3.5 h-3.5" />}
                          onClick={() => {
                            setPentestTargetAssetId(selectedAsset.id);
                            setSelectedAssetId(null);
                            setPentestModalOpen(true);
                          }}
                        >
                          {selectedAsset.pentestStatus === 'completed'
                            ? '重新验证'
                            : '发起深度渗透'}
                        </AegisButton>
                      </div>

                      <div className="pt-2.5 border-t border-slate-200/70 dark:border-white/[0.06] flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
                        <span>
                          目标映射：
                          <span className="font-mono text-slate-700 dark:text-slate-200">
                            {selectedAsset.internalIp}:
                            <span className="font-semibold text-violet-600 dark:text-violet-400">
                              {selectedAsset.internalPort}
                            </span>
                          </span>
                        </span>
                        <span>组件：{selectedAsset.component}</span>
                      </div>
                    </div>

                    {selectedAsset.pentestSummary ? (
                      <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/75 dark:bg-white/[0.02] p-4 space-y-1.5">
                        <h4 className="text-xs font-medium text-slate-500 dark:text-slate-400">
                          验证结果与利用链回写
                        </h4>
                        <p className="text-xs text-slate-700 dark:text-slate-200 leading-relaxed">
                          {selectedAsset.pentestSummary}
                        </p>
                      </div>
                    ) : (
                      <p className="text-xs text-slate-400 dark:text-slate-500 leading-relaxed">
                        通过跨网协同通道对内网真实服务实例发起可控 PoC 验证，可确认漏洞实际可达性并自动回写台账。
                      </p>
                    )}
                  </div>
                )}
              </div>
            )}
          </AegisDrawer>
        );
      })()}

      {/* DRAWER: 全部 EASM 扫描任务管理抽屉 */}
      <AegisDrawer
        open={easmTasksDrawerOpen}
        onClose={() => setEasmTasksDrawerOpen(false)}
        size="md"
        title="EASM 扫描任务"
        subtitle="展示全部主动补盲扫描任务，支持查看进度、重连异常任务与定位发现资产"
        footerLeft={
          <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            共 {scanTasks.length} 个任务 · {runningTasksCount} 进行中 · {failedTasksCount} 异常
          </span>
        }
        footer={
          <>
            <AegisButton variant="default" onClick={() => setEasmTasksDrawerOpen(false)}>
              关闭
            </AegisButton>
            <AegisButton
              variant="primary"
              leftIcon={<Plus className="w-3.5 h-3.5" />}
              onClick={openEasmAuthDrawer}
            >
              新建扫描
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <AegisTabs
            variant="segmented"
            value={easmTaskFilter}
            onChange={setEasmTaskFilter}
            ariaLabel="按任务状态筛选"
            items={[
              { id: 'all', label: '全部', count: scanTasks.length },
              { id: 'running', label: '进行中', count: runningTasksCount },
              { id: 'completed', label: '已完成', count: completedTasksCount },
              { id: 'failed', label: '异常', count: failedTasksCount },
            ]}
          />

          {filteredDrawerTasks.length === 0 ? (
            <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] py-10 px-4 text-center space-y-2.5">
              <p className="text-xs text-slate-500 dark:text-slate-400">
                当前筛选状态下暂无 EASM 扫描任务。
              </p>
              <AegisButton
                variant="outline"
                leftIcon={<Plus className="w-3.5 h-3.5" />}
                onClick={openEasmAuthDrawer}
              >
                新建 EASM 扫描
              </AegisButton>
            </div>
          ) : (
            <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-white/85 dark:bg-white/[0.02] divide-y divide-slate-200/70 dark:divide-white/[0.07] overflow-hidden">
              {filteredDrawerTasks.map((task) => {
                const step = task.progress >= 76 ? 3 : task.progress >= 38 ? 2 : 1;
                return (
                  <div key={task.id} className="p-4 space-y-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2.5 min-w-0 text-xs">
                        <span className="font-mono font-semibold text-slate-900 dark:text-white truncate">
                          {task.id}
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 font-medium shrink-0 ${
                            task.status === 'completed'
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : task.status === 'running'
                              ? 'text-violet-600 dark:text-violet-400'
                              : 'text-rose-600 dark:text-rose-400'
                          }`}
                        >
                          {task.status === 'running' && (
                            <Radar
                              className="w-3 h-3 animate-spin shrink-0"
                              style={{ animationDuration: '2.4s' }}
                            />
                          )}
                          <span>
                            {task.status === 'completed'
                              ? '已完成'
                              : task.status === 'running'
                              ? '进行中'
                              : '异常中断'}
                          </span>
                        </span>
                      </div>
                      <span className="text-[11px] font-mono text-slate-400 dark:text-slate-500 tabular-nums shrink-0">
                        {task.startedAt}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                      <span className="text-slate-800 dark:text-slate-200 font-medium">
                        {task.ipRange}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span>{task.portLabel}</span>
                      <span aria-hidden="true">·</span>
                      <span>{task.probeTag}</span>
                    </div>

                    {/* 三步执行轨迹 */}
                    <div className="flex items-center gap-1.5 text-[11px] text-slate-400 dark:text-slate-500">
                      <span className={step >= 1 ? 'text-slate-700 dark:text-slate-200 font-medium' : ''}>
                        1. 授权下发
                      </span>
                      <ArrowRight className="w-3 h-3 shrink-0" />
                      <span className={step >= 2 ? 'text-slate-700 dark:text-slate-200 font-medium' : ''}>
                        2. 标记发包
                      </span>
                      <ArrowRight className="w-3 h-3 shrink-0" />
                      <span className={step >= 3 ? 'text-slate-700 dark:text-slate-200 font-medium' : ''}>
                        3. NTA 反推
                      </span>
                      <span className="ml-auto font-mono font-semibold text-slate-800 dark:text-slate-200 tabular-nums">
                        {task.progress}%
                      </span>
                    </div>

                    <div className="h-1.5 w-full rounded-full bg-slate-200/80 dark:bg-slate-800 overflow-hidden">
                      <div
                        className={`h-full rounded-full transition-all duration-500 ${
                          task.status === 'failed'
                            ? 'bg-rose-500'
                            : task.status === 'completed'
                            ? 'bg-emerald-500'
                            : 'bg-violet-600 dark:bg-violet-400'
                        }`}
                        style={{ width: `${task.progress}%` }}
                      />
                    </div>

                    <div className="flex items-center justify-between gap-2 pt-0.5">
                      <p
                        className={`text-[11px] leading-relaxed ${
                          task.status === 'failed'
                            ? 'text-rose-600 dark:text-rose-400'
                            : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        {task.errorMessage || task.stageText}
                      </p>

                      {task.status === 'failed' && (
                        <AegisButton
                          variant="danger"
                          size="table"
                          leftIcon={<RotateCcw className="w-3 h-3" />}
                          onClick={() => handleRetryEasmTask(task)}
                        >
                          重试
                        </AegisButton>
                      )}

                      {task.status === 'completed' && task.foundCount > 0 && (
                        <button
                          type="button"
                          onClick={() => {
                            setSourceFilter('easm');
                            setEasmTasksDrawerOpen(false);
                          }}
                          className="inline-flex items-center gap-1 text-[11px] font-medium text-violet-600 dark:text-violet-400 hover:text-violet-700 dark:hover:text-violet-300 whitespace-nowrap shrink-0"
                        >
                          <span>定位资产</span>
                          <ChevronUp className="w-3 h-3 rotate-90" />
                        </button>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </AegisDrawer>

      {/* 右下角：仅展示进行中的 EASM 扫描任务（支持多任务并发叠放） */}
      <AnimatePresence>
        {runningTasks.length > 0 && easmDockVisible && !hasOverlayOpen && (
          <div className="fixed bottom-5 right-5 z-[750] max-w-[calc(100vw-2.5rem)]">
            <AnimatePresence mode="wait" initial={false}>
              {!easmDockExpanded ? (
                <motion.section
                  key="easm-running-compact"
                  aria-label="进行中的 EASM 扫描任务"
                  initial={prefersReducedMotion ? false : { opacity: 0, y: 12, scale: 0.96 }}
                  animate={{ opacity: 1, y: 0, scale: 1 }}
                  exit={prefersReducedMotion ? undefined : { opacity: 0, y: 8, scale: 0.96 }}
                  transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
                  className="w-[360px] max-w-[calc(100vw-2.5rem)] rounded-2xl bg-white/94 dark:bg-[#141D2F]/96 backdrop-blur-2xl border border-slate-200/90 dark:border-white/[0.12] shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_14px_36px_-10px_rgba(15,23,42,0.2)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.10),0_20px_44px_-10px_rgba(0,0,0,0.78)] overflow-hidden"
                >
                  <header className="px-3.5 py-2.5 border-b border-slate-200/75 dark:border-white/[0.08] flex items-center justify-between gap-2 bg-gradient-to-r from-violet-500/[0.05] to-transparent">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="w-6 h-6 rounded-lg bg-violet-500/12 text-violet-600 dark:text-violet-300 flex items-center justify-center shrink-0">
                        <Radar
                          className="w-3.5 h-3.5 animate-spin"
                          style={{ animationDuration: '2.4s' }}
                        />
                      </span>
                      <div className="flex items-baseline gap-1.5 min-w-0">
                        <h3 className="text-xs font-semibold text-slate-900 dark:text-white truncate">
                          EASM 扫描进行中
                        </h3>
                        <span className="font-mono text-[11px] font-medium text-violet-600 dark:text-violet-400 tabular-nums shrink-0">
                          {runningTasks.length > 1
                            ? `${runningTasks.length} 个并发`
                            : '1 个任务'}
                        </span>
                      </div>
                    </div>

                    <div className="flex items-center gap-0.5 shrink-0">
                      <button
                        type="button"
                        onClick={openEasmTasksDrawer}
                        className="px-2 py-1 rounded-md text-[11px] font-medium text-violet-600 dark:text-violet-400 hover:bg-violet-500/10 transition-colors whitespace-nowrap"
                      >
                        全部任务
                      </button>
                      <button
                        type="button"
                        aria-label="展开扫描详情"
                        title="展开详情"
                        onClick={() => setEasmDockExpanded(true)}
                        className="p-1.5 rounded-lg text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/10 transition-colors"
                      >
                        <Maximize2 className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        aria-label="暂时收起悬浮窗"
                        title="暂时收起"
                        onClick={() => setEasmDockVisible(false)}
                        className="p-1 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-900/5 dark:hover:bg-white/10 transition-colors"
                      >
                        <X className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </header>

                  <div className="max-h-[216px] overflow-y-auto workspace-scroll divide-y divide-slate-200/70 dark:divide-white/[0.06]">
                    {runningTasks.map((task) => {
                      const step = task.progress >= 76 ? 3 : task.progress >= 38 ? 2 : 1;
                      return (
                        <div key={task.id} className="px-3.5 py-2.5 space-y-1.5">
                          <div className="flex items-center justify-between gap-2">
                            <div className="min-w-0 flex items-center gap-1.5 text-xs">
                              <span className="font-mono font-semibold text-slate-900 dark:text-white truncate">
                                {task.ipRange}
                              </span>
                              <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
                                ·
                              </span>
                              <span className="font-mono text-[10.5px] text-slate-400 dark:text-slate-500 shrink-0">
                                {task.probeTag}
                              </span>
                            </div>
                            <span className="font-mono text-[11.5px] font-semibold text-violet-600 dark:text-violet-400 tabular-nums shrink-0">
                              {task.progress}%
                            </span>
                          </div>

                          <div className="h-1 w-full rounded-full bg-slate-200/80 dark:bg-slate-800 overflow-hidden">
                            <div
                              className="h-full rounded-full bg-violet-600 dark:bg-violet-400 transition-all duration-500"
                              style={{ width: `${task.progress}%` }}
                            />
                          </div>

                          <div className="flex items-center justify-between gap-2 text-[11px]">
                            <span className="text-slate-500 dark:text-slate-400 truncate">
                              {task.stageText}
                            </span>
                            <span className="font-mono text-[10.5px] text-slate-400 dark:text-slate-500 tabular-nums shrink-0">
                              步骤 {step}/3
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </motion.section>
              ) : (
                <motion.section
                  key="easm-running-expanded"
                  aria-label="进行中的 EASM 扫描详情面板"
                  initial={prefersReducedMotion ? false : { opacity: 0, y: 14, scale: 0.96 }}
                  animate={{ opacity: 1, y: 0, scale: 1 }}
                  exit={prefersReducedMotion ? undefined : { opacity: 0, y: 10, scale: 0.96 }}
                  transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
                  className="w-[calc(100vw-2.5rem)] sm:w-[440px] rounded-2xl bg-white/94 dark:bg-[#141D2F]/96 backdrop-blur-2xl border border-slate-200/90 dark:border-white/[0.12] shadow-[inset_0_1px_0_rgba(255,255,255,0.95),0_20px_50px_-12px_rgba(15,23,42,0.22)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.10),0_24px_56px_-12px_rgba(0,0,0,0.82)] overflow-hidden flex flex-col"
                >
                  <header className="px-4 py-3 border-b border-slate-200/75 dark:border-white/[0.08] flex items-center justify-between gap-2 bg-gradient-to-r from-violet-500/[0.05] to-transparent">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="w-7 h-7 rounded-lg bg-violet-500/12 text-violet-600 dark:text-violet-300 flex items-center justify-center shrink-0">
                        <Radar
                          className="w-3.5 h-3.5 animate-spin"
                          style={{ animationDuration: '2.4s' }}
                        />
                      </span>
                      <div className="min-w-0">
                        <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white truncate">
                          进行中的 EASM 扫描 ({runningTasks.length})
                        </h3>
                        <p className="text-[11px] text-slate-400 dark:text-slate-500">
                          {runningTasks.length > 1
                            ? '多任务并发探针探测与 NTA 标记反推中'
                            : '实时探针探测与 NTA 标记反推中'}
                        </p>
                      </div>
                    </div>

                    <div className="flex items-center gap-1 shrink-0">
                      <AegisButton
                        variant="default"
                        size="table"
                        onClick={openEasmTasksDrawer}
                      >
                        全部任务
                      </AegisButton>
                      <button
                        type="button"
                        aria-label="收起为精简浮窗"
                        title="收起为精简浮窗"
                        onClick={() => setEasmDockExpanded(false)}
                        className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-900/5 dark:hover:bg-white/10 transition-colors"
                      >
                        <Minimize2 className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        aria-label="暂时收起悬浮窗"
                        title="暂时收起"
                        onClick={() => {
                          setEasmDockExpanded(false);
                          setEasmDockVisible(false);
                        }}
                        className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-900/5 dark:hover:bg-white/10 transition-colors"
                      >
                        <X className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </header>

                  <div className="max-h-[48vh] overflow-y-auto workspace-scroll divide-y divide-slate-200/70 dark:divide-white/[0.07]">
                    {runningTasks.map((task) => {
                      const step = task.progress >= 76 ? 3 : task.progress >= 38 ? 2 : 1;
                      return (
                        <div key={task.id} className="p-4 space-y-2.5">
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex items-center gap-2 min-w-0 text-xs">
                              <span className="font-mono font-semibold text-slate-900 dark:text-white truncate">
                                {task.id}
                              </span>
                              <span className="text-[11px] font-medium text-violet-600 dark:text-violet-400 shrink-0">
                                扫描中
                              </span>
                            </div>
                            <span className="text-[11px] font-mono text-slate-400 tabular-nums shrink-0">
                              {task.startedAt}
                            </span>
                          </div>

                          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] font-mono text-slate-500 dark:text-slate-400">
                            <span className="text-slate-800 dark:text-slate-200 font-medium">
                              {task.ipRange}
                            </span>
                            <span aria-hidden="true">·</span>
                            <span>{task.portLabel}</span>
                            <span aria-hidden="true">·</span>
                            <span>{task.probeTag}</span>
                          </div>

                          <div className="flex items-center gap-1.5 text-[11px] text-slate-400 dark:text-slate-500">
                            <span className={step >= 1 ? 'text-slate-700 dark:text-slate-200 font-medium' : ''}>
                              1. 授权下发
                            </span>
                            <ArrowRight className="w-3 h-3 shrink-0" />
                            <span className={step >= 2 ? 'text-slate-700 dark:text-slate-200 font-medium' : ''}>
                              2. 标记发包
                            </span>
                            <ArrowRight className="w-3 h-3 shrink-0" />
                            <span className={step >= 3 ? 'text-slate-700 dark:text-slate-200 font-medium' : ''}>
                              3. NTA 反推
                            </span>
                            <span className="ml-auto font-mono font-semibold text-violet-600 dark:text-violet-400 tabular-nums">
                              {task.progress}%
                            </span>
                          </div>

                          <div className="h-1.5 w-full rounded-full bg-slate-200/80 dark:bg-slate-800 overflow-hidden">
                            <div
                              className="h-full rounded-full bg-violet-600 dark:bg-violet-400 transition-all duration-500"
                              style={{ width: `${task.progress}%` }}
                            />
                          </div>

                          <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                            {task.stageText}
                          </p>
                        </div>
                      );
                    })}
                  </div>
                </motion.section>
              )}
            </AnimatePresence>
          </div>
        )}
      </AnimatePresence>

      {activeRuleMenu &&
        typeof document !== 'undefined' &&
        createPortal(
          <div
            ref={ruleMenuRef}
            role="menu"
            style={{
              position: 'fixed',
              top: activeRuleMenu.top,
              left: activeRuleMenu.left,
              transform: activeRuleMenu.openUp ? 'translateY(-100%)' : undefined,
            }}
            className="z-[950] w-[144px] rounded-xl border border-slate-200/90 dark:border-white/[0.12] bg-white/95 dark:bg-[#151F33]/95 backdrop-blur-xl shadow-[0_12px_32px_-12px_rgba(15,23,42,0.22)] dark:shadow-[0_16px_40px_-14px_rgba(0,0,0,0.7)] p-1.5 space-y-0.5"
            onClick={(e) => e.stopPropagation()}
          >
            {(
              [
                {
                  mode: 'alert' as const,
                  label: '下发告警规则',
                  activeClass: 'text-amber-700 dark:text-amber-300 bg-amber-500/10',
                },
                {
                  mode: 'block' as const,
                  label: '下发阻断规则',
                  activeClass: 'text-rose-600 dark:text-rose-400 bg-rose-500/10',
                },
              ] as const
            ).map((opt) => {
              const selected = itemRuleActions[activeRuleMenu.key] === opt.mode;
              return (
                <button
                  key={opt.mode}
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    handleVulnRuleDispatch(activeRuleMenu.asset, activeRuleMenu.vuln, opt.mode);
                    setActiveRuleMenu(null);
                  }}
                  className={`w-full flex items-center justify-between px-2.5 py-1.5 rounded-lg text-xs font-medium transition-colors ${
                    selected
                      ? opt.activeClass
                      : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100/80 dark:hover:bg-white/[0.06]'
                  }`}
                >
                  <span>{opt.label}</span>
                  {selected && <Check className="w-3 h-3 shrink-0" />}
                </button>
              );
            })}
          </div>,
          document.body
        )}

      <AegisDrawer
        open={allTasksDrawerOpen}
        onClose={() => setAllTasksDrawerOpen(false)}
        size="lg"
        title="EASM 扫描任务记录"
        subtitle={`共 ${scanTasks.length} 条主动补盲扫描记录 · 支持检索与状态筛选`}
        footerLeft={
          <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            进行中 {runningTasksCount} · 已完成 {completedTasksCount} · 异常 {failedTasksCount}
          </span>
        }
        footer={
          <div className="flex items-center gap-2">
            <AegisButton variant="default" onClick={() => setAllTasksDrawerOpen(false)}>
              关闭
            </AegisButton>
            <AegisButton
              variant="primary"
              leftIcon={<Plus className="w-3.5 h-3.5" />}
              onClick={openEasmAuthDrawer}
            >
              新建 EASM 扫描
            </AegisButton>
          </div>
        }
      >
        <div className="space-y-4">
          <div className="space-y-2.5">
            <AegisInput
              prefixIcon={<Search className="w-3.5 h-3.5" />}
              placeholder="搜索网段、端口或描述信息..."
              value={taskHistorySearch}
              onChange={(e) => setTaskHistorySearch(e.target.value)}
            />
            <div className="flex flex-wrap items-center justify-between gap-2">
              <AegisTabs
                variant="segmented"
                value={taskHistoryStatus}
                onChange={(v) => setTaskHistoryStatus(v as 'all' | EasmScanTask['status'])}
                ariaLabel="筛选扫描任务状态"
                items={[
                  { id: 'all', label: '全部', count: scanTasks.length },
                  { id: 'running', label: '进行中', count: runningTasksCount },
                  { id: 'completed', label: '已完成', count: completedTasksCount },
                  { id: 'failed', label: '异常', count: failedTasksCount },
                ]}
              />
              <span className="text-[11px] font-mono text-slate-400 dark:text-slate-500 tabular-nums">
                命中 {filteredTaskHistory.length} 条
              </span>
            </div>
          </div>
          {pagedTaskHistory.length === 0 ? (
            <AegisEmptyState
              variant="glass"
              title="暂无匹配的扫描任务记录"
              description="当前筛选条件未命中历史扫描任务。"
              actionLabel="重置筛选"
              onAction={() => {
                setTaskHistorySearch('');
                setTaskHistoryStatus('all');
              }}
            />
          ) : (
            <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] overflow-hidden divide-y divide-slate-200/70 dark:divide-white/[0.07] bg-white/80 dark:bg-white/[0.02]">
              {pagedTaskHistory.map((task) => (
                <div
                  key={task.id}
                  className="px-4 py-3.5 space-y-2 hover:bg-slate-900/[0.012] dark:hover:bg-white/[0.02]"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span className="text-xs font-medium text-slate-700 dark:text-slate-200">
                        {task.status === 'completed' ? '已完成' : task.status === 'running' ? '进行中' : '异常中断'}
                      </span>
                      <span className="font-mono text-[13px] font-semibold text-slate-900 dark:text-white truncate">
                        {task.ipRange}
                      </span>
                    </div>
                    <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                      {task.progress}% · {task.startedAt}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-300 break-words">
                    端口 {task.portLabel}
                  </p>
                  <div className="flex items-start justify-between gap-3">
                    <p
                      className={`text-xs leading-relaxed ${
                        task.status === 'failed' ? 'text-rose-600 dark:text-rose-400' : 'text-slate-500'
                      }`}
                    >
                      {task.errorMessage || task.stageText}
                    </p>
                    {task.status === 'failed' && (
                      <AegisButton
                        variant="danger"
                        size="table"
                        leftIcon={<RotateCcw className="w-3 h-3" />}
                        onClick={() => handleRetryEasmTask(task)}
                      >
                        重试
                      </AegisButton>
                    )}
                    {task.status === 'completed' && task.foundCount > 0 && (
                      <button
                        type="button"
                        onClick={() => {
                          setSourceFilter('easm');
                          setAllTasksDrawerOpen(false);
                        }}
                        className="text-[11px] font-medium text-violet-600 dark:text-violet-400 hover:underline whitespace-nowrap shrink-0"
                      >
                        定位资产
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
          {filteredTaskHistory.length > taskHistoryPageSize && (
            <AegisPagination
              variant="minimal"
              currentPage={taskHistoryPage}
              totalPages={taskHistoryTotalPages}
              pageSize={taskHistoryPageSize}
              totalItems={filteredTaskHistory.length}
              onPageChange={setTaskHistoryPage}
            />
          )}
        </div>
      </AegisDrawer>

      {hoveredPortTooltip &&
        typeof document !== 'undefined' &&
        createPortal(
          <div
            role="tooltip"
            style={{
              position: 'fixed',
              top: hoveredPortTooltip.top,
              left: hoveredPortTooltip.left,
            }}
            className="z-[960] max-w-xs rounded-xl border border-slate-200/90 dark:border-white/[0.12] bg-white/96 dark:bg-[#141D2F]/96 backdrop-blur-xl shadow-lg px-3 py-2 pointer-events-none space-y-1"
          >
            <p className="text-[10px] font-medium text-slate-400 dark:text-slate-500">全部扫描端口</p>
            <p className="font-mono text-[11px] text-slate-800 dark:text-slate-100 leading-relaxed break-words">
              {hoveredPortTooltip.text}
            </p>
          </div>,
          document.body,
        )}

      {/* MODAL: 手动添加暴露面（仅限从已有资产 IP 与已有端口中选择） */}
      <AegisModal
        open={manualAddModalOpen}
        onClose={() => setManualAddModalOpen(false)}
        size="wide"
        title="手动添加暴露面"
        subtitle="仅支持选择资产台账中已登记的资产 IP 及该资产下已存在的端口作为内网端口"
        icon={<Plus className="w-4 h-4 text-violet-600 dark:text-violet-300" />}
        footerLeft={
          <span className="text-[11px] text-slate-400 dark:text-slate-500">
            来源将标记为「手动新增」
          </span>
        }
        footer={
          <>
            <AegisButton variant="default" onClick={() => setManualAddModalOpen(false)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              leftIcon={<Plus className="w-3.5 h-3.5" />}
              disabled={!selectedManualAsset || !selectedManualPort}
              onClick={handleSubmitManualExposure}
            >
              确认添加
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          {manualFormError && (
            <div className="rounded-xl border border-rose-200/90 dark:border-rose-500/30 bg-rose-50/85 dark:bg-rose-500/10 px-3.5 py-2.5 flex items-center gap-2 text-xs text-rose-700 dark:text-rose-300">
              <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
              <span>{manualFormError}</span>
            </div>
          )}

          {/* 必选：已有资产 IP + 已有内网端口 */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <AegisSelect
              required
              label="资产 IP（仅限已有资产）"
              variant="searchable"
              placeholder="搜索并选择已有资产 IP..."
              value={manualAssetId}
              onChange={handleManualAssetChange}
              options={manualAssetOptions}
              status={manualSubmitAttempted && !selectedManualAsset ? 'error' : 'default'}
              helperText={
                manualSubmitAttempted && !selectedManualAsset
                  ? '请选择已有的资产 IP'
                  : selectedManualAsset
                  ? `${selectedManualAsset.name} · ${selectedManualAsset.systemName || selectedManualAsset.subnet}`
                  : undefined
              }
            />

            <AegisSelect
              required
              label="内网端口（仅限该资产已有端口）"
              variant="searchable"
              placeholder={
                selectedManualAsset
                  ? manualPortOptions.length > 0
                    ? '选择该资产已有端口...'
                    : '该资产暂无可用端口'
                  : '请先选择资产 IP'
              }
              disabled={!selectedManualAsset || manualPortOptions.length === 0}
              value={manualPortKey}
              onChange={handleManualPortChange}
              options={manualPortOptions}
              status={
                (manualSubmitAttempted && !selectedManualPort) ||
                (selectedManualAsset && manualPortOptions.length === 0)
                  ? 'error'
                  : 'default'
              }
              helperText={
                selectedManualAsset && manualPortOptions.length === 0
                  ? '当前资产暂未登记开放端口，请先在资产台账补充端口'
                  : selectedManualPort
                  ? `${selectedManualPort.serviceType} · ${selectedManualPort.convergenceStatus} · 关联 ${selectedManualPort.vulnerabilities.length} 个漏洞`
                  : undefined
              }
            />
          </div>

          {/* 选定资产端口后的联动摘要 */}
          {selectedManualAsset && selectedManualPort && (
            <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/75 dark:bg-white/[0.025] px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="flex flex-wrap items-center gap-2 min-w-0">
                <span className="font-mono font-semibold text-slate-900 dark:text-white tabular-nums">
                  {selectedManualAsset.ip}:{selectedManualPort.port}
                </span>
                <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
                  ·
                </span>
                <span className="text-slate-600 dark:text-slate-300 truncate">
                  {selectedManualAsset.name}
                </span>
                {selectedManualPort.exposures.length > 0 && (
                  <>
                    <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
                      ·
                    </span>
                    <span className="text-rose-600 dark:text-rose-400 font-medium">
                      已暴露
                    </span>
                  </>
                )}
              </div>
              <div className="flex items-center gap-2 font-mono text-[11px] tabular-nums shrink-0">
                <span
                  className={
                    selectedManualPort.vulnerabilities.length > 0
                      ? 'text-rose-600 dark:text-rose-400 font-medium'
                      : 'text-slate-400'
                  }
                >
                  自动带入 {selectedManualPort.vulnerabilities.length} 个漏洞
                </span>
              </div>
            </div>
          )}

          {/* 选填：公网映射入口 */}
          <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] p-3.5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                公网映射入口（选填）
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500">
                留空则仅登记内网侧暴露
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <AegisInput
                label="公网 IP"
                placeholder="例如 203.0.113.88"
                value={manualExternalIp}
                onChange={(e) => {
                  setManualExternalIp(e.target.value);
                  setManualFormError(null);
                }}
              />
              <AegisInput
                label="公网端口"
                placeholder="1–65535，例如 443"
                value={manualExternalPort}
                onChange={(e) => {
                  setManualExternalPort(e.target.value.replace(/[^\d]/g, ''));
                  setManualFormError(null);
                }}
              />
            </div>

            {(manualExternalIp.trim() || manualExternalPort.trim()) && (
              <AegisCheckbox
                checked={manualNatBypass}
                onChange={setManualNatBypass}
                label="存在双向 NAT / 端口转发映射"
              />
            )}
          </div>

          {/* 协议与组件信息（默认带入所选端口指纹） */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <AegisInput
              label="通信协议"
              placeholder="例如 TCP / REDIS"
              value={manualProtocol}
              onChange={(e) => setManualProtocol(e.target.value)}
            />
            <AegisInput
              label="服务组件 / 版本"
              placeholder="例如 Redis 7.2.4"
              value={manualComponent}
              onChange={(e) => setManualComponent(e.target.value)}
            />
          </div>

          {/* 弱口令人工标记（可选） */}
          <div className="space-y-2">
            <AegisCheckbox
              checked={manualHasWeakPwd}
              onChange={setManualHasWeakPwd}
              label="同时标记存在弱口令风险"
            />
            {manualHasWeakPwd && (
              <AegisInput
                placeholder="弱口令说明（可选），如：默认管理口令未修改"
                value={manualWeakPwdNote}
                onChange={(e) => setManualWeakPwdNote(e.target.value)}
              />
            )}
          </div>
        </div>
      </AegisModal>

      <AegisToastViewport
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
