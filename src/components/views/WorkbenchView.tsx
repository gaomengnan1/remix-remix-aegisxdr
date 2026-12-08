import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  BellRing,
  ClipboardList,
  Cpu,
  Database,
  FileWarning,
  FlaskConical,
  Gauge,
  Globe,
  KeyRound,
  Radar,
  ScanSearch,
  Server,
  ShieldAlert,
  ShieldBan,
  Target,
} from 'lucide-react';
import {
  getAccessGraph,
  getPortConvergeTarget,
  resolvePortConvergeId,
  type AccessAnalyzeGraph,
} from '../../data/assetAccessGraph';
import {
  ATTACK_SURFACE_ROWS,
  getVulnLinkedRule,
  HIGH_RISK_PORTS,
  HIGH_RISK_VULNS,
  HighRiskVulnRow,
  INITIAL_LIVE_BLOCKS,
  LATEST_VULN_INTEL,
  LIVE_BLOCK_POOL,
  LiveBlockRecord,
  NEW_ASSETS,
  NEW_SERVICES,
  OVERVIEW_STATS,
  POLICY_BLOCK_LOGS,
  WEAK_PASSWORDS,
} from '../../data/workbenchData';
import { useRiskDiscovery } from '../../context/RiskDiscoveryContext';
import { PrimaryMenuId, SecondaryMenuId } from '../../types/navigation';
import { ScanScheduleMode, ScanTabType, ScanTaskRecord } from '../../types/aegis';
import { VulnLevelText } from '../common/SecurityPrimitives';
import {
  AegisButton,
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
import { TrafficTrendPanel } from './workbench/TrafficTrendPanel';
import { VulnRuleDeployModal } from './workbench/VulnRuleDeployModal';
import { useThreatEngine } from '../../context/ThreatEngineContext';
import { ScanTaskModals } from './scan-task/ScanTaskModals';
import { DEFAULT_PORT_LIST, formatDateTime, SCAN_CATEGORIES } from './scan-task/scanTaskMeta';

const PANEL_BODY_MAX_H = 'max-h-[220px]';
const ROW_H = 'h-[52px]';

type SectionId = 'overview' | 'daily' | 'governance';

interface WorkbenchViewProps {
  onNavigate: (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => void;
}

const SECTIONS: {
  id: SectionId;
  label: string;
  desc: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  { id: 'overview', label: '数据概览', desc: '资产 · 流量 · Agent · 暴露', icon: Gauge },
  { id: 'daily', label: '日常运营', desc: '扫描 · 情报 · 验证 · 发现', icon: ClipboardList },
  { id: 'governance', label: '常态风险治理', desc: '两高一弱 · 攻击面', icon: ShieldAlert },
];

type PanelTone = 'violet' | 'amber' | 'rose' | 'emerald' | 'sky' | 'slate';

const PANEL_TONE: Record<
  PanelTone,
  { bar: string; chip: string; icon: string; count: string }
> = {
  violet: {
    bar: 'from-violet-500/80 to-violet-500/10',
    chip: 'bg-violet-500/10 text-violet-600 dark:text-violet-300',
    icon: 'text-violet-600 dark:text-violet-300',
    count: 'bg-violet-600 text-white',
  },
  amber: {
    bar: 'from-amber-500/80 to-amber-500/10',
    chip: 'bg-amber-500/10 text-amber-700 dark:text-amber-300',
    icon: 'text-amber-600 dark:text-amber-300',
    count: 'bg-amber-500 text-white',
  },
  rose: {
    bar: 'from-rose-500/80 to-rose-500/10',
    chip: 'bg-rose-500/10 text-rose-600 dark:text-rose-300',
    icon: 'text-rose-600 dark:text-rose-300',
    count: 'bg-rose-600 text-white',
  },
  emerald: {
    bar: 'from-emerald-500/80 to-emerald-500/10',
    chip: 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300',
    icon: 'text-emerald-600 dark:text-emerald-300',
    count: 'bg-emerald-600 text-white',
  },
  sky: {
    bar: 'from-sky-500/80 to-sky-500/10',
    chip: 'bg-sky-500/10 text-sky-700 dark:text-sky-300',
    icon: 'text-sky-600 dark:text-sky-300',
    count: 'bg-sky-600 text-white',
  },
  slate: {
    bar: 'from-slate-400/80 to-slate-400/10',
    chip: 'bg-slate-500/10 text-slate-600 dark:text-slate-300',
    icon: 'text-slate-500 dark:text-slate-300',
    count: 'bg-slate-600 text-white',
  },
};

function Panel({
  title,
  count,
  hint,
  action,
  icon: Icon,
  tone = 'slate',
  children,
  className = '',
  bodyClassName = PANEL_BODY_MAX_H,
  fill = false,
}: {
  title: string;
  count?: number;
  hint?: string;
  action?: React.ReactNode;
  icon?: React.ComponentType<{ className?: string }>;
  tone?: PanelTone;
  children: React.ReactNode;
  className?: string;
  bodyClassName?: string;
  /** 铺满父级高度，内容区随之拉伸 */
  fill?: boolean;
}) {
  const t = PANEL_TONE[tone];
  return (
    <section
      className={`relative overflow-hidden rounded-2xl bg-white/90 dark:bg-slate-900/85 border border-slate-200/90 dark:border-slate-800 shadow-[0_1px_0_rgba(15,23,42,0.03)] ${
        fill ? 'h-full flex flex-col' : ''
      } ${className}`}
    >
      <div className={`absolute inset-y-0 left-0 w-1 bg-gradient-to-b ${t.bar}`} />
      <div className={`p-5 pl-5 ${fill ? 'flex-1 min-h-0 flex flex-col' : ''}`}>
        <div className="flex items-start justify-between gap-3 mb-3.5 shrink-0">
          <div className="min-w-0 flex items-start gap-2.5">
            {Icon ? (
              <span className={`mt-0.5 inline-flex h-8 w-8 items-center justify-center rounded-xl ${t.chip}`}>
                <Icon className={`w-4 h-4 ${t.icon}`} />
              </span>
            ) : null}
            <div className="min-w-0">
              <div className="flex items-center gap-2 min-w-0">
                <h3 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display truncate">
                  {title}
                </h3>
                {typeof count === 'number' ? (
                  <span
                    className={`inline-flex min-w-[1.5rem] h-5 items-center justify-center rounded-full px-1.5 text-[11px] font-mono tabular-nums font-semibold ${t.count}`}
                  >
                    {count}
                  </span>
                ) : null}
              </div>
              {hint ? <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">{hint}</p> : null}
            </div>
          </div>
          {action}
        </div>
        <div
          className={`rounded-xl bg-slate-50/70 dark:bg-slate-950/25 border border-slate-100/90 dark:border-slate-800/80 px-2.5 overflow-y-auto workspace-scroll ${
            fill ? 'flex-1 min-h-0' : ''
          } ${bodyClassName}`}
        >
          {children}
        </div>
      </div>
    </section>
  );
}

function BriefRow({
  title,
  meta,
  trailing,
  actions,
}: {
  title: React.ReactNode;
  meta?: React.ReactNode;
  trailing?: React.ReactNode;
  actions?: React.ReactNode;
}) {
  return (
    <div
      className={`flex items-center gap-3 px-1.5 ${ROW_H} overflow-hidden rounded-lg border-b border-slate-100/90 dark:border-slate-800/80 last:border-0 hover:bg-white/80 dark:hover:bg-slate-900/50 transition-colors`}
    >
      <div className="min-w-0 flex-1 overflow-hidden">
        <div className="text-[13px] text-slate-800 dark:text-slate-100 truncate leading-5">{title}</div>
        {meta ? <div className="mt-0.5 text-[11px] text-slate-400 truncate leading-4">{meta}</div> : null}
      </div>
      {trailing ? <div className="shrink-0 max-w-[148px] overflow-hidden">{trailing}</div> : null}
      {actions ? <div className="flex items-center gap-1.5 shrink-0">{actions}</div> : null}
    </div>
  );
}

function PanelEmpty({ text }: { text: string }) {
  return (
    <div className="flex h-[168px] flex-col items-center justify-center gap-2 text-center px-4">
      <div className="w-10 h-10 rounded-2xl border border-dashed border-slate-300 dark:border-slate-600 bg-white/60 dark:bg-slate-900/40" />
      <p className="text-[13px] text-slate-400">{text}</p>
    </div>
  );
}

/** CVE / 名称缺失时的统一展示 */
function VulnIdentity({ cve, title }: { cve?: string; title?: string }) {
  const hasCve = Boolean(cve?.trim());
  const hasTitle = Boolean(title?.trim());
  return (
    <span className="inline-flex items-center gap-2 min-w-0">
      {hasCve ? (
        <span className="font-mono text-xs text-violet-600 dark:text-violet-300 shrink-0">{cve}</span>
      ) : (
        <span className="inline-flex items-center rounded-md border border-dashed border-slate-300 dark:border-slate-600 px-1.5 py-0.5 text-[11px] font-mono text-slate-400 shrink-0">
          编号缺失
        </span>
      )}
      {hasTitle ? (
        <span className="truncate">{title}</span>
      ) : (
        <span className="truncate text-slate-400 italic">名称未知</span>
      )}
    </span>
  );
}

function SectionTitle({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3 mb-4">
      <div>
        <h2 className="text-xl font-semibold text-slate-900 dark:text-white font-display">{title}</h2>
        <p className="mt-1 text-[13px] text-slate-500 dark:text-slate-400">{subtitle}</p>
      </div>
      {actions ? <div className="flex items-center gap-2">{actions}</div> : null}
    </div>
  );
}

export function WorkbenchView({ onNavigate }: WorkbenchViewProps) {
  const { pendingVerifyVulns, setPendingVerifyVulns, setVulnIntelTargetTab, setScanTasks } =
    useRiskDiscovery();
  const { addWhitelistIp, whitelist } = useThreatEngine();
  const whitelistSet = useMemo(() => new Set(whitelist.map((w) => w.ip)), [whitelist]);
  const scrollRef = useRef<HTMLDivElement>(null);
  const [activeSection, setActiveSection] = useState<SectionId>('overview');
  const [handledWeak, setHandledWeak] = useState<string[]>([]);
  const [toasts, setToasts] = useState<AegisToastItem[]>([]);
  const [blockEnabled, setBlockEnabled] = useState(true);
  const [liveBlocks, setLiveBlocks] = useState<LiveBlockRecord[]>(INITIAL_LIVE_BLOCKS);
  const liveScrollRef = useRef<HTMLDivElement>(null);
  const overviewSideRef = useRef<HTMLDivElement>(null);
  const [overviewSideHeight, setOverviewSideHeight] = useState<number | null>(null);
  const [analyzeGraph, setAnalyzeGraph] = useState<AccessAnalyzeGraph | null>(null);
  const [analyzeOpen, setAnalyzeOpen] = useState(false);
  const [convergeTargetId, setConvergeTargetId] = useState<string | null>(null);
  const [convergeOpen, setConvergeOpen] = useState(false);
  const [sourceEgressRow, setSourceEgressRow] = useState<(typeof POLICY_BLOCK_LOGS)[number] | null>(
    null
  );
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
    const convergeId =
      typeof input === 'string'
        ? input
        : resolvePortConvergeId(input);
    const target = getPortConvergeTarget(convergeId);
    if (!target) {
      pushToast('warning', '暂无收敛分析数据', fallbackName);
      return;
    }
    setConvergeTargetId(convergeId);
    setConvergeOpen(true);
  };

  const openIngestAsset = (row: (typeof NEW_ASSETS)[number]) => {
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

  const openIngestService = (row: (typeof NEW_SERVICES)[number]) => {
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

  useEffect(() => {
    if (!blockEnabled) return;
    const el = liveScrollRef.current;
    if (!el) return;
    el.scrollTo({ top: 0, behavior: 'smooth' });
  }, [liveBlocks, blockEnabled]);

  const pendingActive = useMemo(
    () => pendingVerifyVulns.filter((v) => v.status === '待验证' || v.status === '验证中'),
    [pendingVerifyVulns],
  );
  const pendingRows = useMemo(() => pendingActive.slice(0, 8), [pendingActive]);

  const goPendingVerifyAll = () => {
    setVulnIntelTargetTab('triage-queue');
    onNavigate('risk', 'vuln-intel');
  };
  const weakRows = useMemo(
    () => WEAK_PASSWORDS.filter((w) => w.status !== '已整改' && !handledWeak.includes(w.id)).slice(0, 4),
    [handledWeak],
  );
  const openVulnAll = HIGH_RISK_VULNS.filter((v) => v.status === '未处置' || v.status === '修复中');
  const openPortAll = HIGH_RISK_PORTS.filter((p) => p.status === '暴露中');
  const surfaceAll = ATTACK_SURFACE_ROWS.filter((r) => r.exposed || r.highRiskPort || r.keyVulnCount > 0);
  const openVulns = [...openVulnAll]
    .sort((a, b) => {
      const rank = (v: (typeof openVulnAll)[number]) => (!v.cve?.trim() || !v.title?.trim() ? 0 : 1);
      return rank(a) - rank(b);
    })
    .slice(0, 6);
  const openPorts = openPortAll.slice(0, 4);
  const topSurface = surfaceAll.slice(0, 5);

  useEffect(() => {
    const side = overviewSideRef.current;
    if (!side || typeof ResizeObserver === 'undefined') return;
    const apply = () => setOverviewSideHeight(Math.round(side.getBoundingClientRect().height));
    apply();
    const ro = new ResizeObserver(apply);
    ro.observe(side);
    return () => ro.disconnect();
  }, [pendingActive.length, weakRows.length, openPortAll.length]);

  useEffect(() => {
    const root = scrollRef.current;
    if (!root) return;

    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries
          .filter((e) => e.isIntersecting)
          .sort((a, b) => b.intersectionRatio - a.intersectionRatio);
        const top = visible[0]?.target.getAttribute('data-section') as SectionId | null;
        if (top) setActiveSection(top);
      },
      { root, rootMargin: '-12% 0px -55% 0px', threshold: [0.15, 0.35, 0.55] },
    );

    SECTIONS.forEach((section) => {
      const el = root.querySelector(`[data-section="${section.id}"]`);
      if (el) observer.observe(el);
    });

    return () => observer.disconnect();
  }, []);

  const jumpTo = (id: SectionId) => {
    const root = scrollRef.current;
    const el = root?.querySelector(`[data-section="${id}"]`) as HTMLElement | null;
    if (!root || !el) return;
    setActiveSection(id);
    root.scrollTo({ top: Math.max(0, el.offsetTop - 12), behavior: 'smooth' });
  };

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
    pushToast(
      'success',
      '已入库',
      row ? `${row.assetIp}:${row.assetPort}` : undefined,
    );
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
    setScanCreateOpen(false);
    pushToast(
      'success',
      `已创建${createCategory.label}`,
      `${created.name} · 可在扫描任务中启动`,
    );
  };

  const startEasmScan = () => {
    pushToast('success', '已打开暴露面', '可在风险治理中发起互联网暴露发现与补盲');
    onNavigate('risk-governance', 'exposure');
  };

  return (
    <div className="-mx-1 -mt-1 h-[calc(100vh-5.5rem)] min-h-[560px] flex overflow-hidden rounded-2xl border border-slate-200/80 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-950/40">
      <aside className="w-[200px] shrink-0 border-r border-slate-200/80 dark:border-slate-800 bg-white/70 dark:bg-slate-900/60 p-3 flex flex-col gap-1">
        <div className="px-2.5 pt-2 pb-3">
          <p className="text-[11px] uppercase tracking-wider text-slate-400">工作台</p>
          <p className="mt-1 text-sm font-semibold text-slate-900 dark:text-white font-display">单页运营视图</p>
        </div>
        {SECTIONS.map((item) => {
          const active = activeSection === item.id;
          const Icon = item.icon;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => jumpTo(item.id)}
              className={`text-left rounded-xl px-3 py-2.5 transition-colors ${
                active
                  ? 'bg-violet-600 text-white shadow-sm'
                  : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
              }`}
            >
              <div className="flex items-center gap-2">
                <Icon className={`w-4 h-4 ${active ? 'text-white' : 'text-slate-400'}`} />
                <span className="text-[13px] font-medium">{item.label}</span>
              </div>
              <p className={`mt-1 text-[11px] leading-snug ${active ? 'text-violet-100' : 'text-slate-400'}`}>
                {item.desc}
              </p>
            </button>
          );
        })}
        <div className="mt-auto px-2.5 py-3 text-[11px] text-slate-400 leading-relaxed">
          全页铺开关键信息；左侧点击可快速定位到对应区块。
        </div>
      </aside>

      <div ref={scrollRef} className="flex-1 min-w-0 overflow-y-auto workspace-scroll p-5 space-y-8">
        {/* ===== 数据概览 ===== */}
        <section data-section="overview" className="scroll-mt-3 space-y-4">
          <SectionTitle title="数据概览" subtitle="关键态势速览，点击指标可下钻业务页" />

          <div className="grid grid-cols-2 xl:grid-cols-4 gap-3">
            {[
              {
                label: '风险评级资产',
                value: OVERVIEW_STATS.riskRatedAssets.total,
                hint: `严重 ${OVERVIEW_STATS.riskRatedAssets.byRating[0].count} · 高危 ${OVERVIEW_STATS.riskRatedAssets.byRating[1].count}`,
                icon: Server,
                go: () => onNavigate('assets', 'asset-list'),
              },
              {
                label: '漏洞总数',
                value: OVERVIEW_STATS.vulnTotal,
                hint: `关键 ${OVERVIEW_STATS.vulnByLevel[0].count} · 紧急 ${OVERVIEW_STATS.vulnByLevel[1].count}`,
                icon: ShieldAlert,
                go: () => onNavigate('risk-governance', 'two-high-one-weak'),
              },
              {
                label: '已装 Agent',
                value: OVERVIEW_STATS.agentInstalled,
                hint: `在线 ${OVERVIEW_STATS.agentOnline} · 覆盖 ${OVERVIEW_STATS.agentCoverage}%`,
                icon: Cpu,
                go: () => onNavigate('config', 'agent-management'),
              },
              {
                label: '暴露服务',
                value: OVERVIEW_STATS.exposedServices,
                hint: `公网 ${OVERVIEW_STATS.exposedPublic} · 高危端口 ${OVERVIEW_STATS.exposedHighRiskPorts}`,
                icon: Globe,
                go: () => onNavigate('risk-governance', 'attack-surface'),
              },
            ].map((card) => (
              <button
                key={card.label}
                type="button"
                onClick={card.go}
                className="text-left p-4 rounded-2xl bg-white dark:bg-slate-900/85 border border-slate-200/90 dark:border-slate-800 hover:border-violet-300 dark:hover:border-violet-700 transition-colors"
              >
                <div className="flex items-center justify-between text-[11px] text-slate-500">
                  <span>{card.label}</span>
                  <card.icon className="w-3.5 h-3.5 text-violet-500" />
                </div>
                <p className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900 dark:text-white">
                  {card.value.toLocaleString()}
                </p>
                <p className="mt-1 text-[11px] text-slate-400">{card.hint}</p>
              </button>
            ))}
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
            <div
              className="xl:col-span-8 min-h-0"
              style={overviewSideHeight ? { height: overviewSideHeight } : undefined}
            >
              <Panel
                className="h-full"
                fill
                title="实时阻断记录"
                count={blockEnabled ? liveBlocks.length : 0}
                hint="展示五元组与阻断时间，开启后自动滚动更新"
                icon={ShieldBan}
                tone="rose"
                bodyClassName="max-h-none"
                action={
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="text-[11px] text-slate-500 dark:text-slate-400">阻断开关</span>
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
                    <AegisButton
                      variant="ghost"
                      size="table"
                      onClick={() => onNavigate('risk-governance', 'block-logs-ndr')}
                    >
                      NDR阻断日志
                    </AegisButton>
                  </div>
                }
              >
                {!blockEnabled ? (
                  <PanelEmpty text="阻断已关闭，暂不接收实时记录" />
                ) : liveBlocks.length === 0 ? (
                  <PanelEmpty text="暂无阻断记录" />
                ) : (
                  <div ref={liveScrollRef} className="h-full overflow-y-auto workspace-scroll">
                    {liveBlocks.map((row) => (
                      <div
                        key={row.id}
                        className={`flex items-center gap-3 px-1.5 ${ROW_H} overflow-hidden border-b border-slate-100/90 dark:border-slate-800/80 last:border-0`}
                      >
                        <div className="min-w-0 flex-1 overflow-hidden">
                          <p className="text-[12px] font-mono text-slate-800 dark:text-slate-100 truncate leading-5">
                            {row.srcIp}:{row.srcPort}
                            <span className="text-slate-400 mx-1">→</span>
                            {row.dstIp}:{row.dstPort}
                            <span className="text-slate-400"> / {row.protocol}</span>
                          </p>
                          <p className="mt-0.5 text-[11px] text-slate-400 truncate leading-4">{row.reason}</p>
                        </div>
                        <span className="shrink-0 text-[11px] font-mono tabular-nums text-rose-600 dark:text-rose-400">
                          {row.blockedAt}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </Panel>
            </div>

            <div ref={overviewSideRef} className="xl:col-span-4 flex flex-col gap-4">
              <Panel
                title="今日待办焦点"
                count={pendingActive.length + openPortAll.length + weakRows.length}
                hint="点击跳到本页对应区块"
                icon={ClipboardList}
                tone="amber"
                bodyClassName="max-h-none"
              >
                <div className="space-y-1.5 py-1.5">
                  {[
                    { label: '待验证漏洞', value: pendingActive.length, go: goPendingVerifyAll },
                    {
                      label: '高危端口暴露中',
                      value: openPortAll.length,
                      go: () => jumpTo('governance'),
                    },
                    { label: '弱口令待整改', value: weakRows.length, go: () => jumpTo('governance') },
                    { label: '今日新服务', value: NEW_SERVICES.length, go: () => jumpTo('daily') },
                  ].map((item) => (
                    <button
                      key={item.label}
                      type="button"
                      onClick={item.go}
                      className="w-full flex items-center justify-between rounded-lg px-2.5 py-2 hover:bg-white dark:hover:bg-slate-900/60 transition-colors"
                    >
                      <span className="text-[13px] text-slate-700 dark:text-slate-200">{item.label}</span>
                      <span className="text-sm font-mono tabular-nums font-semibold text-slate-900 dark:text-white">
                        {item.value}
                      </span>
                    </button>
                  ))}
                </div>
              </Panel>

              <Panel
                title="资产风险评级"
                count={OVERVIEW_STATS.riskRatedAssets.total}
                hint="分布摘要"
                icon={Server}
                tone="violet"
                bodyClassName="max-h-none"
              >
                <div className="space-y-2.5 py-2 px-1.5">
                  {OVERVIEW_STATS.riskRatedAssets.byRating.map((item) => {
                    const max = Math.max(...OVERVIEW_STATS.riskRatedAssets.byRating.map((r) => r.count));
                    const bar =
                      item.tone === 'rose'
                        ? 'bg-rose-500'
                        : item.tone === 'amber'
                          ? 'bg-amber-500'
                          : item.tone === 'violet'
                            ? 'bg-violet-500'
                            : item.tone === 'emerald'
                              ? 'bg-emerald-500'
                              : 'bg-slate-400';
                    return (
                      <div key={item.rating} className="flex items-center gap-2.5">
                        <span className="w-8 text-[11px] text-slate-500">{item.rating}</span>
                        <div className="flex-1 h-1.5 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                          <div
                            className={`h-full rounded-full ${bar}`}
                            style={{ width: `${(item.count / max) * 100}%` }}
                          />
                        </div>
                        <span className="w-8 text-right text-[11px] font-mono tabular-nums">
                          {item.count}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </Panel>
            </div>
          </div>

          <TrafficTrendPanel />
        </section>

        {/* ===== 日常运营 ===== */}
        <section data-section="daily" className="scroll-mt-3 space-y-4">
          <SectionTitle
            title="日常运营"
            subtitle="可在此快捷处理关键待办；完整明细进入对应业务页"
            actions={
              <>
                <AegisButton variant="ghost" size="table" onClick={() => onNavigate('risk', 'vuln-intel')}>
                  漏洞情报
                </AegisButton>
                <AegisButton variant="ghost" size="table" onClick={() => onNavigate('risk-governance', 'alert-logs')}>
                  威胁告警
                </AegisButton>
              </>
            }
          />

          {/* 扫描动作区：靠前 */}
          <div className="rounded-2xl border border-violet-200/80 dark:border-violet-900/50 bg-gradient-to-r from-violet-50/90 via-white to-sky-50/80 dark:from-violet-950/40 dark:via-slate-900/80 dark:to-slate-900/80 p-4">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="min-w-0">
                <p className="text-[13px] font-semibold text-slate-900 dark:text-white">主动发现</p>
                <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                  启动漏洞扫描或进入暴露面发现，结果回流到资产与风险模块
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <AegisButton
                  variant="primary"
                  leftIcon={<ScanSearch className="w-3.5 h-3.5" />}
                  onClick={startScan}
                >
                  开始扫描
                </AegisButton>
                <AegisButton
                  variant="default"
                  leftIcon={<Target className="w-3.5 h-3.5" />}
                  onClick={startEasmScan}
                >
                  暴露面
                </AegisButton>
              </div>
            </div>
            <div className="mt-3 grid grid-cols-1 sm:grid-cols-2 gap-2">
              <div className="rounded-xl bg-white/80 dark:bg-slate-950/30 border border-slate-200/70 dark:border-slate-700/60 px-3 py-2.5">
                <p className="text-[11px] text-slate-500">漏洞 / 资产扫描</p>
                <p className="mt-0.5 text-[12px] text-slate-700 dark:text-slate-200">
                  针对纳管资产与已知网段发起检测任务
                </p>
              </div>
              <div className="rounded-xl bg-white/80 dark:bg-slate-950/30 border border-slate-200/70 dark:border-slate-700/60 px-3 py-2.5">
                <p className="text-[11px] text-slate-500">暴露面</p>
                <p className="mt-0.5 text-[12px] text-slate-700 dark:text-slate-200">
                  发现公网域名、IP、证书与暴露服务
                </p>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            <Panel
              title="待验证漏洞"
              count={pendingActive.length}
              hint="优先确认真实风险；无 POC 需在详情页入库"
              icon={Radar}
              tone="amber"
              action={
                <AegisButton variant="ghost" size="table" onClick={goPendingVerifyAll}>
                  全部
                </AegisButton>
              }
            >
              {pendingRows.length === 0 ? (
                <p className="text-sm text-slate-400 py-6 text-center">暂无待验证项</p>
              ) : (
                pendingRows.map((row) => (
                  <div
                    key={row.id}
                    className="flex items-center gap-3 px-1.5 py-2.5 overflow-hidden rounded-lg border-b border-slate-100/90 dark:border-slate-800/80 last:border-0 hover:bg-white/80 dark:hover:bg-slate-900/50 transition-colors"
                  >
                    <div className="min-w-0 flex-1 overflow-hidden space-y-1">
                      <div className="flex flex-wrap items-center gap-2 min-w-0 text-[13px] text-slate-800 dark:text-slate-100 leading-5">
                        <span className="truncate min-w-0">
                          <VulnIdentity cve={row.cve} title={row.title} />
                        </span>
                        <VulnLevelText level={row.level} showIcon={false} />
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-slate-400 leading-4">
                        <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                          {row.assetIp}:{row.assetPort}
                        </span>
                        <span>·</span>
                        <span className="inline-flex items-center gap-1 rounded-md bg-slate-100/90 dark:bg-slate-800/70 px-1.5 py-0.5 text-slate-600 dark:text-slate-300 max-w-full">
                          <span className="text-slate-400 shrink-0">影响</span>
                          <span className="truncate">{row.fingerprint}</span>
                          <span className="text-slate-400">/</span>
                          <span className="font-mono tabular-nums truncate">{row.version}</span>
                        </span>
                        <span
                          className={
                            row.hasPoc
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : 'text-slate-400'
                          }
                        >
                          {row.hasPoc ? '有POC' : '无POC'}
                        </span>
                        <span className="font-mono tabular-nums text-slate-400">
                          {row.discoveredAt}
                        </span>
                      </div>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <AegisButton
                        variant="ghost"
                        size="table"
                        leftIcon={<FlaskConical className="w-3 h-3" />}
                        disabled={!row.hasPoc || row.status === '验证中'}
                        title={row.hasPoc ? '发起 POC 验证' : '无 POC，暂不支持验证'}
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
                ))
              )}
            </Panel>

            <Panel
              title="最新漏洞情报"
              count={LATEST_VULN_INTEL.length}
              hint="高影响情报优先关注；「在野」表示已在真实网络被利用"
              icon={FileWarning}
              tone="violet"
              action={
                <AegisButton variant="ghost" size="table" onClick={() => onNavigate('risk', 'vuln-intel')}>
                  情报库
                </AegisButton>
              }
            >
              {LATEST_VULN_INTEL.slice(0, 7).map((row) => (
                <BriefRow
                  key={row.id}
                  title={<VulnIdentity cve={row.cve} title={row.title} />}
                  meta={`${row.publishedAt} · 影响 ${row.affectedAssets} 台`}
                  trailing={
                    row.exploitedInWild ? (
                      <span className="text-[11px] text-rose-600 dark:text-rose-400 font-medium shrink-0">
                        在野
                      </span>
                    ) : null
                  }
                />
              ))}
            </Panel>

            <Panel
              title="策略阻断日志"
              count={POLICY_BLOCK_LOGS.length}
              hint="今日关键阻断"
              icon={BellRing}
              tone="rose"
              action={
                <AegisButton
                  variant="ghost"
                  size="table"
                  onClick={() => onNavigate('risk-governance', 'block-logs-policy')}
                >
                  策略日志
                </AegisButton>
              }
            >
              {POLICY_BLOCK_LOGS.slice(0, 4).map((row) => {
                const whitelisted = whitelistSet.has(row.srcIp);
                return (
                  <BriefRow
                    key={row.id}
                    title={row.policyName}
                    meta={`${row.time} · ${row.srcIp} → ${row.dstIp}:${row.dstPort}`}
                    actions={
                      <>
                        <AegisButton
                          variant="ghost"
                          size="table"
                          onClick={() => setSourceEgressRow(row)}
                        >
                          分析
                        </AegisButton>
                        <AegisButton
                          variant={whitelisted ? 'ghost' : 'default'}
                          size="table"
                          disabled={whitelisted}
                          onClick={() =>
                            addWhitelistIp(
                              row.srcIp,
                              `策略阻断加白 · ${row.policyName}`,
                              '监控加白'
                            )
                          }
                        >
                          {whitelisted ? '已加白' : '加白'}
                        </AegisButton>
                      </>
                    }
                  />
                );
              })}
            </Panel>

            <Panel
              title="新资产 / 新服务"
              count={NEW_ASSETS.length + NEW_SERVICES.length}
              hint="近 24h 发现摘要"
              icon={Server}
              tone="emerald"
              action={
                <AegisButton variant="ghost" size="table" onClick={() => onNavigate('assets', 'asset-list')}>
                  资产列表
                </AegisButton>
              }
            >
              {NEW_ASSETS.slice(0, 2).map((row) => (
                <BriefRow
                  key={row.id}
                  title={row.name}
                  meta={`${row.ip} · ${row.source} · ${row.discoveredAt}`}
                  trailing={<span className="text-[11px] text-slate-500">新资产</span>}
                  actions={
                    <>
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
                    </>
                  }
                />
              ))}
              {NEW_SERVICES.filter((s) => s.highRiskPort || s.exposure === '公网暴露')
                .slice(0, 3)
                .map((row) => (
                  <BriefRow
                    key={row.id}
                    title={`${row.ip}:${row.port} ${row.service}`}
                    meta={`${row.hostname} · ${row.exposure}`}
                    trailing={
                      row.highRiskPort ? (
                        <span className="text-[11px] text-amber-600 font-medium">高危端口</span>
                      ) : (
                        <span className="text-[11px] text-rose-600 font-medium">公网</span>
                      )
                    }
                    actions={
                      <>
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
                      </>
                    }
                  />
                ))}
            </Panel>
          </div>
        </section>

        {/* ===== 常态风险治理 ===== */}
        <section data-section="governance" className="scroll-mt-3 space-y-4 pb-4">
          <SectionTitle
            title="常态风险治理"
            subtitle="两高一弱与攻击面关键项，完整治理进专项页"
            actions={
              <>
                <AegisButton variant="default" size="table" onClick={() => onNavigate('risk-governance', 'two-high-one-weak')}>
                  完整两高一弱
                </AegisButton>
                <AegisButton variant="ghost" size="table" onClick={() => onNavigate('risk-governance', 'attack-surface')}>
                  攻击面
                </AegisButton>
              </>
            }
          />

          <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
            <Panel
              title="高危漏洞"
              count={openVulnAll.length}
              hint="关键 / 紧急优先"
              icon={ShieldAlert}
              tone="rose"
              action={
                <AegisButton variant="ghost" size="table" onClick={() => onNavigate('risk-governance', 'two-high-one-weak')}>
                  全部
                </AegisButton>
              }
            >
              {openVulns.map((row) => {
                const hasRule = Boolean(getVulnLinkedRule(row.linkedRuleId));
                return (
                  <BriefRow
                    key={row.id}
                    title={<VulnIdentity cve={row.cve} title={row.title} />}
                    meta={`${row.assetIp}:${row.assetPort} · ${row.owner} · ${row.exposure}`}
                    trailing={
                      <div className="flex items-center gap-1.5 shrink-0">
                        <span
                          className={`text-[10px] px-1.5 py-0.5 rounded-full ${
                            hasRule
                              ? 'bg-emerald-600 text-white'
                              : 'bg-slate-300 text-slate-700 dark:bg-slate-600 dark:text-slate-100'
                          }`}
                        >
                          {hasRule ? '有规则' : '无规则'}
                        </span>
                        <VulnLevelText level={row.level} showIcon={false} />
                      </div>
                    }
                    actions={
                      <AegisButton
                        variant="primary"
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
                    }
                  />
                );
              })}
            </Panel>

            <Panel
              title="高危端口"
              count={openPortAll.length}
              hint="暴露中优先收敛"
              icon={ShieldBan}
              tone="amber"
              action={
                <AegisButton variant="ghost" size="table" onClick={() => onNavigate('risk-governance', 'two-high-one-weak')}>
                  全部
                </AegisButton>
              }
            >
              {openPorts.map((row) => (
                <BriefRow
                  key={row.id}
                  title={`${row.ip}:${row.port} ${row.service}`}
                  meta={`${row.hostname} · ${row.exposure} · 关联漏洞 ${row.linkedVulns}`}
                  trailing={<span className="text-[11px] text-rose-600 font-medium">{row.status}</span>}
                  actions={
                    <AegisButton
                      variant="primary"
                      size="table"
                      onClick={() => openConverge(row.id, `${row.ip}:${row.port}`)}
                    >
                      收敛
                    </AegisButton>
                  }
                />
              ))}
            </Panel>

            <Panel
              title="弱口令"
              count={weakRows.length}
              hint="可直接通知整改"
              icon={KeyRound}
              tone="violet"
              action={
                <AegisButton variant="ghost" size="table" onClick={() => onNavigate('risk-governance', 'two-high-one-weak')}>
                  全部
                </AegisButton>
              }
            >
              {weakRows.length === 0 ? (
                <p className="text-sm text-slate-400 py-6 text-center">暂无待整改弱口令</p>
              ) : (
                weakRows.map((row) => (
                  <BriefRow
                    key={row.id}
                    title={`${row.hostname} / ${row.account}`}
                    meta={`${row.assetIp} · ${row.service} · ${row.strength}`}
                    trailing={<span className="text-[11px] text-amber-600 font-medium">{row.status}</span>}
                    actions={
                      <AegisButton
                        variant="primary"
                        size="table"
                        onClick={() => {
                          setHandledWeak((prev) => [...prev, row.id]);
                          pushToast('success', '已下发整改通知');
                        }}
                      >
                        通知整改
                      </AegisButton>
                    }
                  />
                ))
              )}
            </Panel>

            <Panel
              title="攻击面治理"
              count={surfaceAll.length}
              hint="IP + 端口关键暴露"
              icon={Globe}
              tone="sky"
              action={
                <AegisButton
                  variant="ghost"
                  size="table"
                  onClick={() => onNavigate('risk-governance', 'attack-surface')}
                >
                  全部
                </AegisButton>
              }
            >
              {topSurface.map((row) => (
                <BriefRow
                  key={row.id}
                  title={`${row.ip}:${row.port} ${row.service}`}
                  meta={`漏洞 ${row.vulnCount} · 关键 ${row.keyVulnCount} · 弱口令 ${row.weakPasswordCount} · ${row.exposureLabel}`}
                  trailing={
                    <span className="text-[11px] text-slate-500 shrink-0">
                      {row.highRiskPort ? '高危端口' : row.exposed ? '已暴露' : '内网'}
                    </span>
                  }
                  actions={
                    <AegisButton
                      variant="primary"
                      size="table"
                      onClick={() =>
                        openConverge(
                          { id: row.id, ip: row.ip, port: row.port },
                          `${row.ip}:${row.port}`,
                        )
                      }
                    >
                      收敛
                    </AegisButton>
                  }
                />
              ))}
            </Panel>
          </div>
        </section>
      </div>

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
          pushToast(
            'success',
            `已下发规则（${action}）`,
            ruleName,
          )
        }
      />

      <AegisToastViewport
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
