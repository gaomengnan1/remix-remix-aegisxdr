import React, { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  CheckCircle2,
  Clock,
  Copy,
  Cpu,
  HardDrive,
  KeyRound,
  Maximize2,
  Minimize2,
  Network,
  Radar,
  RefreshCw,
  Server,
  ShieldCheck,
  Terminal,
  Trash2,
  Upload,
} from 'lucide-react';
import { useAuditLog } from '../../context/AuditLogContext';
import { useThreatEngine } from '../../context/ThreatEngineContext';
import { PrimaryMenuId, SecondaryMenuId } from '../../types/navigation';
import { useAegisToast } from '../aegis/AegisToast';
import { PageHeader } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisInput,
  AegisModal,
  AegisUpload,
  AegisUploadFileItem,
} from '../ui';

interface ConsoleEntry {
  id: string;
  kind: 'command' | 'output' | 'error' | 'muted';
  text: string;
}

const CARD_SURFACE =
  'rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] shadow-[0_1px_2px_rgba(15,23,42,0.04)]';

/** 内存环形水位仪表 */
function MemoryGauge({ percent }: { percent: number }) {
  const clamped = Math.max(0, Math.min(100, percent));
  const waterTop = 57 - (50 * clamped) / 100;
  return (
    <div className="relative w-12 h-12 shrink-0 flex items-center justify-center">
      <svg viewBox="0 0 64 64" className="w-12 h-12">
        <defs>
          <clipPath id="aegis-mem-water-clip">
            <circle cx="32" cy="32" r="24" />
          </clipPath>
        </defs>
        <circle
          cx="32"
          cy="32"
          r="27"
          fill="none"
          stroke="currentColor"
          strokeWidth="2.5"
          className="text-violet-500/35 dark:text-violet-400/40"
        />
        <g clipPath="url(#aegis-mem-water-clip)">
          <rect
            x="6"
            y={waterTop}
            width="52"
            height="54"
            className="fill-violet-500/20 dark:fill-violet-400/25"
          />
          <path
            d={`M 6 ${waterTop} Q 19 ${waterTop - 4}, 32 ${waterTop} T 58 ${waterTop} L 58 60 L 6 60 Z`}
            className="fill-violet-600/32 dark:fill-violet-400/35"
          />
        </g>
      </svg>
      <span className="absolute font-mono text-[10.5px] font-semibold tabular-nums text-slate-900 dark:text-white">
        {clamped}%
      </span>
    </div>
  );
}

/** CPU 弧形仪表盘 */
function CpuGauge({ percent }: { percent: number }) {
  const clamped = Math.max(0, Math.min(100, percent));
  const r = 24;
  const halfCirc = Math.PI * r;
  const activeLen = (halfCirc * clamped) / 100;
  const angle = -90 + (clamped / 100) * 180;

  return (
    <div className="relative w-14 h-10 shrink-0 flex items-end justify-center">
      <svg viewBox="0 0 80 48" className="w-14 h-9 overflow-visible">
        <path
          d="M 16 42 A 24 24 0 0 1 64 42"
          fill="none"
          stroke="currentColor"
          strokeWidth="5.5"
          strokeLinecap="round"
          className="text-slate-200/85 dark:text-white/[0.09]"
        />
        <path
          d="M 16 42 A 24 24 0 0 1 64 42"
          fill="none"
          stroke="currentColor"
          strokeWidth="5.5"
          strokeLinecap="round"
          strokeDasharray={`${activeLen} ${halfCirc}`}
          className="text-violet-600 dark:text-violet-400 transition-all duration-300"
        />
        <g transform={`translate(40, 42) rotate(${angle})`}>
          <polygon points="-2.2,0 0,-19 2.2,0" className="fill-violet-700 dark:fill-violet-300" />
          <circle cx="0" cy="0" r="3" className="fill-violet-700 dark:fill-violet-300" />
        </g>
      </svg>
    </div>
  );
}

const REACHABLE_HOSTS = new Set([
  '10.20.66.200',
  '10.10.12.50',
  '10.10.222.2',
  '10.42.0.10',
  '127.0.0.1',
  'localhost',
]);

const OPEN_PORTS_BY_HOST: Record<string, number[]> = {
  '10.20.66.200': [22, 80, 443, 8443],
  '10.10.12.50': [22, 443, 5432, 8443],
  '10.42.0.10': [22, 80, 443, 6379],
  '127.0.0.1': [443, 3000, 5432],
  localhost: [443, 3000, 5432],
};

function isValidTargetHost(host: string): boolean {
  const ipv4 =
    /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
  const hostname = /^[a-zA-Z0-9][a-zA-Z0-9.-]{0,62}$/;
  return ipv4.test(host) || hostname.test(host);
}

const PLATFORM_BASE_DATE_MS = new Date('2026-12-09T00:00:00').getTime();

/** 按平台基准日期计算授权剩余天数 */
function calcRemainDays(dateStr: string): number {
  const datePart = dateStr.trim().split(/\s+/)[0];
  const targetMs = new Date(`${datePart}T00:00:00`).getTime();
  if (Number.isNaN(targetMs)) return 0;
  return Math.max(0, Math.round((targetMs - PLATFORM_BASE_DATE_MS) / (1000 * 60 * 60 * 24)));
}

/** 计算授权生命周期视觉状态（颜色 + 文案 + 进度条） */
function getLicenseVisualState(valid: boolean, remainDays: number) {
  if (!valid || remainDays <= 0) {
    return {
      isWarning: true,
      isExpired: true,
      label: valid ? '已到期' : '未激活',
      statusTextClass: 'text-rose-600 dark:text-rose-400',
      daysTextClass: 'text-rose-600 dark:text-rose-400',
      barClass: 'bg-rose-500 dark:bg-rose-400',
      surfaceTintClass: 'bg-rose-50/40 dark:bg-rose-500/[0.04]',
      progressPct: 0,
    };
  }
  if (remainDays <= 30) {
    return {
      isWarning: true,
      isExpired: false,
      label: '即将到期',
      statusTextClass: 'text-amber-600 dark:text-amber-400',
      daysTextClass: 'text-amber-600 dark:text-amber-400',
      barClass: 'bg-amber-500 dark:bg-amber-400',
      surfaceTintClass: 'bg-amber-50/45 dark:bg-amber-500/[0.045]',
      progressPct: Math.max(6, Math.min(100, Math.round((remainDays / 365) * 100))),
    };
  }
  return {
    isWarning: false,
    isExpired: false,
    label: '已激活',
    statusTextClass: 'text-emerald-600 dark:text-emerald-400',
    daysTextClass: 'text-slate-900 dark:text-white',
    barClass: 'bg-emerald-500/85 dark:bg-emerald-400/85',
    surfaceTintClass: '',
    progressPct: Math.max(12, Math.min(100, Math.round((remainDays / 365) * 100))),
  };
}

interface SystemStatusViewProps {
  onNavigate?: (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => void;
}

export function SystemStatusView({ onNavigate }: SystemStatusViewProps) {
  const { pushToast } = useAegisToast();
  const { addLog } = useAuditLog();
  const { engineConfig, hawkStatus, updateHawkStatus } = useThreatEngine();
  const [ndrChecking, setNdrChecking] = useState(false);
  const [ndrOnline, setNdrOnline] = useState(true);
  const [hawkChecking, setHawkChecking] = useState(false);

  // 系统资源监控（系统内存 + CPU使用率）
  const [memoryPercent, setMemoryPercent] = useState(42);
  const [cpuPercent, setCpuPercent] = useState(25);

  // 1. 产品整体授权（独立上传）
  const [productLicense, setProductLicense] = useState({
    valid: true,
    company: '澜弧科技',
    serial: '4c4c4544-0057-5910-804c-b7c04f374a32',
    type: '正式授权',
    activatedAt: '2026-12-09',
    endAt: '2027-12-31',
  });

  // 2. mGuard（Agent 授权，独立上传）
  const [mguardLicense, setMguardLicense] = useState({
    valid: true,
    type: '正式授权',
    agentQuota: 1000,
    activatedAt: '2026-12-09',
    endAt: '2027-12-31',
  });

  // 三项授权统一实时计算剩余天数与健康态
  const productRemainDays = calcRemainDays(productLicense.endAt);
  const mguardRemainDays = calcRemainDays(mguardLicense.endAt);
  const hawkRemainDays = calcRemainDays(hawkStatus.licenseExpire);
  const productState = getLicenseVisualState(productLicense.valid, productRemainDays);
  const mguardState = getLicenseVisualState(mguardLicense.valid, mguardRemainDays);
  const hawkState = getLicenseVisualState(hawkStatus.licenseValid, hawkRemainDays);
  const warningLicenseCount = [productState, mguardState, hawkState].filter(
    (s) => s.isWarning
  ).length;
  const healthyLicenseCount = 3 - warningLicenseCount;
  const usedMemoryGb = ((128 * memoryPercent) / 100).toFixed(1);
  const onlineServiceCount = (ndrOnline ? 1 : 0) + (hawkStatus.serviceOnline ? 1 : 0);

  // 三个独立授权操作弹窗状态
  const [productModalOpen, setProductModalOpen] = useState(false);
  const [productFiles, setProductFiles] = useState<AegisUploadFileItem[]>([]);
  const [mguardModalOpen, setMguardModalOpen] = useState(false);
  const [mguardFiles, setMguardFiles] = useState<AegisUploadFileItem[]>([]);
  const [hawkLicenseModalOpen, setHawkLicenseModalOpen] = useState(false);
  const [hawkLicenseInput, setHawkLicenseInput] = useState('');

  // 故障排查控制台（支持拖拉放大）
  const [cmdInput, setCmdInput] = useState('');
  const [cmdRunning, setCmdRunning] = useState(false);
  const [cmdHistory, setCmdHistory] = useState<string[]>([]);
  const [historyCursor, setHistoryCursor] = useState(-1);
  const [consoleEntries, setConsoleEntries] = useState<ConsoleEntry[]>([]);
  const [consoleHeight, setConsoleHeight] = useState<number | null>(null);
  const [isResizingConsole, setIsResizingConsole] = useState(false);
  const [consoleExpanded, setConsoleExpanded] = useState(false);
  const [expandedSize, setExpandedSize] = useState<{ width: number; height: number }>({
    width: 920,
    height: 520,
  });

  const timersRef = useRef<number[]>([]);
  const consoleEndRef = useRef<HTMLDivElement>(null);
  const inlineConsoleRef = useRef<HTMLElement>(null);

  useEffect(() => {
    return () => {
      timersRef.current.forEach((id) => window.clearTimeout(id));
      timersRef.current = [];
    };
  }, []);

  useEffect(() => {
    consoleEndRef.current?.scrollIntoView({ block: 'nearest' });
  }, [consoleEntries, consoleExpanded]);

  useEffect(() => {
    if (!consoleExpanded) return;
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setConsoleExpanded(false);
    };
    window.addEventListener('keydown', handleEsc);
    return () => window.removeEventListener('keydown', handleEsc);
  }, [consoleExpanded]);

  const startInlineResize = (e: React.PointerEvent<HTMLElement>) => {
    e.preventDefault();
    const startY = e.clientY;
    const startHeight =
      consoleHeight ?? Math.round(inlineConsoleRef.current?.getBoundingClientRect().height ?? 320);
    setIsResizingConsole(true);

    const onMove = (ev: PointerEvent) => {
      const next = Math.round(Math.max(260, Math.min(760, startHeight + (ev.clientY - startY))));
      setConsoleHeight(next);
    };
    const onUp = () => {
      setIsResizingConsole(false);
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
    };
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
  };

  const startExpandedResize = (
    e: React.PointerEvent<HTMLElement>,
    direction: 'both' | 'vertical'
  ) => {
    e.preventDefault();
    const startX = e.clientX;
    const startY = e.clientY;
    const initialW = expandedSize.width;
    const initialH = expandedSize.height;
    setIsResizingConsole(true);

    const onMove = (ev: PointerEvent) => {
      const maxW = Math.max(600, window.innerWidth - 48);
      const maxH = Math.max(360, window.innerHeight - 64);
      const nextH = Math.round(Math.max(280, Math.min(maxH, initialH + (ev.clientY - startY))));
      const nextW =
        direction === 'both'
          ? Math.round(Math.max(520, Math.min(maxW, initialW + (ev.clientX - startX) * 1.4)))
          : initialW;
      setExpandedSize({ width: nextW, height: nextH });
    };
    const onUp = () => {
      setIsResizingConsole(false);
      window.removeEventListener('pointermove', onMove);
      window.removeEventListener('pointerup', onUp);
    };
    window.addEventListener('pointermove', onMove);
    window.addEventListener('pointerup', onUp);
  };

  const scheduleTimeout = (fn: () => void, ms: number) => {
    const id = window.setTimeout(() => {
      timersRef.current = timersRef.current.filter((t) => t !== id);
      fn();
    }, ms);
    timersRef.current.push(id);
  };

  const copyText = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      pushToast({ tone: 'success', title: `${label}已复制`, description: text });
    } catch {
      pushToast({
        tone: 'warning',
        title: '无法写入剪贴板',
        description: '请检查浏览器剪贴板权限。',
      });
    }
  };

  const handleRefreshMetrics = () => {
    const nextMem = Math.round(38 + Math.random() * 10);
    const nextCpu = Math.round(20 + Math.random() * 14);
    setMemoryPercent(nextMem);
    setCpuPercent(nextCpu);
    pushToast({
      tone: 'success',
      title: '系统监控数据已刷新',
      description: `系统内存 ${nextMem}% · CPU 使用率 ${nextCpu}%`,
    });
  };

  const appendConsoleLine = (kind: ConsoleEntry['kind'], text: string) => {
    setConsoleEntries((prev) => [
      ...prev.slice(-80),
      {
        id: `log-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        kind,
        text,
      },
    ]);
  };

  const executeConsoleCommand = (rawInput: string) => {
    const trimmed = rawInput.trim();
    if (!trimmed || cmdRunning) return;

    setCmdHistory((prev) => [trimmed, ...prev.filter((item) => item !== trimmed)].slice(0, 20));
    setHistoryCursor(-1);
    setCmdInput('');

    if (trimmed.toLowerCase() === 'clear') {
      setConsoleEntries([]);
      return;
    }

    appendConsoleLine('command', `> ${trimmed}`);
    addLog({
      module: '系统状态',
      action: '故障排查探测',
      target: trimmed,
      detail: `在系统状态诊断控制台执行网络连通排查命令：${trimmed}`,
    });

    const tokens = trimmed.split(/\s+/);
    const cmd = tokens[0].toLowerCase();

    if (cmd === 'ping') {
      let packetSize = 56;
      let targetHost = '';
      for (let i = 1; i < tokens.length; i += 1) {
        if (tokens[i] === '-l') {
          const nextVal = Number(tokens[i + 1]);
          if (!Number.isInteger(nextVal) || nextVal < 8 || nextVal > 65500) {
            appendConsoleLine('error', '参数错误：-l 后需指定 8–65500 的包长度');
            return;
          }
          packetSize = nextVal;
          i += 1;
        } else if (!targetHost) {
          targetHost = tokens[i];
        }
      }

      if (!targetHost || !isValidTargetHost(targetHost)) {
        appendConsoleLine('error', '用法：ping [-l <bytes>] <host>，例如 ping 10.20.66.200');
        return;
      }

      const reachable =
        REACHABLE_HOSTS.has(targetHost) ||
        targetHost.startsWith('10.20.66.') ||
        targetHost.startsWith('10.10.12.');
      const wireBytes = packetSize + 28;
      const replyBytes = packetSize + 8;

      setCmdRunning(true);
      appendConsoleLine(
        'output',
        `PING ${targetHost} (${targetHost}) ${packetSize}(${wireBytes}) bytes of data.`
      );

      if (reachable) {
        const latencies = [2.69, 2.28, 2.41, 2.35];
        latencies.forEach((ms, idx) => {
          scheduleTimeout(() => {
            appendConsoleLine(
              'output',
              `${replyBytes} bytes from ${targetHost}: icmp_seq=${idx + 1} ttl=61 time=${ms.toFixed(
                2
              )} ms`
            );
            if (idx === latencies.length - 1) {
              setCmdRunning(false);
            }
          }, (idx + 1) * 320);
        });
      } else {
        [1, 2, 3].forEach((seq, idx) => {
          scheduleTimeout(() => {
            appendConsoleLine(
              'error',
              `From 10.10.12.50 icmp_seq=${seq} Destination Host Unreachable`
            );
            if (idx === 2) {
              setCmdRunning(false);
            }
          }, (idx + 1) * 360);
        });
      }
      return;
    }

    if (cmd === 'telnet') {
      const host = tokens[1];
      const portNum = Number(tokens[2]);
      if (
        !host ||
        !isValidTargetHost(host) ||
        !Number.isInteger(portNum) ||
        portNum < 1 ||
        portNum > 65535
      ) {
        appendConsoleLine('error', '用法：telnet <host> <port>，例如 telnet 10.42.0.10 443');
        return;
      }

      setCmdRunning(true);
      appendConsoleLine('muted', `Trying ${host}:${portNum}...`);
      const openPorts = OPEN_PORTS_BY_HOST[host] ?? [];
      const isOpen =
        openPorts.includes(portNum) ||
        (REACHABLE_HOSTS.has(host) && [22, 80, 443, 8443].includes(portNum));

      scheduleTimeout(() => {
        if (isOpen) {
          appendConsoleLine('output', `Connected to ${host} (${host}) port ${portNum}.`);
        } else {
          appendConsoleLine(
            'error',
            `telnet: Unable to connect to ${host}:${portNum}: Connection refused`
          );
        }
        setCmdRunning(false);
      }, 420);
      return;
    }

    appendConsoleLine('error', `不支持的命令「${tokens[0]}」，当前仅支持 ping 与 telnet。`);
  };

  return (
    <div className="space-y-4 pb-14">
      <PageHeader
        title="系统状态"
        subtitle="平台运行资源、硬件规格、各项授权状态与网络故障排查"
        actions={
          <AegisButton
            variant="default"
            size="default"
            leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
            onClick={handleRefreshMetrics}
          >
            刷新状态
          </AegisButton>
        }
      />

      {/* ==================== 第 1 行：平台运行概览条（四列等权统一视图） ==================== */}
      <section className={`${CARD_SURFACE} overflow-hidden`}>
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-slate-200/75 dark:divide-white/[0.07]">
          {/* 1. 系统内存 */}
          <div className="px-5 py-4 flex items-center justify-between gap-3">
            <div className="min-w-0 space-y-1">
              <div className="text-[12px] font-medium text-slate-500 dark:text-slate-400">
                系统内存
              </div>
              <div className="flex items-baseline gap-2">
                <span className="font-mono text-[24px] font-semibold tabular-nums text-slate-900 dark:text-white leading-none">
                  {memoryPercent}%
                </span>
              </div>
              <div className="font-mono text-[11.5px] tabular-nums text-slate-400 dark:text-slate-500">
                {usedMemoryGb} / 128 GB
              </div>
            </div>
            <MemoryGauge percent={memoryPercent} />
          </div>

          {/* 2. CPU 使用率 */}
          <div className="px-5 py-4 flex items-center justify-between gap-3">
            <div className="min-w-0 space-y-1">
              <div className="text-[12px] font-medium text-slate-500 dark:text-slate-400">
                CPU 使用率
              </div>
              <div className="flex items-baseline gap-2">
                <span className="font-mono text-[24px] font-semibold tabular-nums text-slate-900 dark:text-white leading-none">
                  {cpuPercent}%
                </span>
                <span className="text-[11.5px] text-emerald-600 dark:text-emerald-400 font-medium whitespace-nowrap">
                  运行平稳
                </span>
              </div>
              <div className="font-mono text-[11.5px] tabular-nums text-slate-400 dark:text-slate-500">
                16 核 · 节点负载 1.18
              </div>
            </div>
            <CpuGauge percent={cpuPercent} />
          </div>

          {/* 3. 平台版本与连续运行 */}
          <div className="px-5 py-4 flex flex-col justify-between gap-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-[12px] font-medium text-slate-500 dark:text-slate-400">
                <Clock className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300 shrink-0" />
                <span>连续运行</span>
              </span>
              <span className="font-mono text-[11.5px] tabular-nums text-slate-400 dark:text-slate-500">
                v2.5.9
              </span>
            </div>
            <div className="font-mono text-[22px] font-semibold tabular-nums text-slate-900 dark:text-white leading-none">
              48 <span className="text-[12.5px] font-sans font-normal text-slate-500 dark:text-slate-400">天</span>{' '}
              14 <span className="text-[12.5px] font-sans font-normal text-slate-500 dark:text-slate-400">小时</span>
            </div>
            <div className="text-[11.5px] text-slate-400 dark:text-slate-500 truncate">
              风险治理平台 · 实时采集
            </div>
          </div>

          {/* 4. 核心引擎状态总览 */}
          <div className="px-5 py-4 flex flex-col justify-between gap-1.5">
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-[12px] font-medium text-slate-500 dark:text-slate-400">
                <Activity className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300 shrink-0" />
                <span>核心引擎</span>
              </span>
              <span
                className={`inline-flex items-center gap-1.5 text-[11.5px] font-medium ${
                  onlineServiceCount === 2
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : 'text-amber-600 dark:text-amber-400'
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    onlineServiceCount === 2 ? 'bg-emerald-500' : 'bg-amber-500'
                  }`}
                />
                <span>{onlineServiceCount === 2 ? '全部在线' : '部分离线'}</span>
              </span>
            </div>
            <div className="font-mono text-[22px] font-semibold tabular-nums text-slate-900 dark:text-white leading-none">
              {onlineServiceCount} / 2{' '}
              <span className="text-[12.5px] font-sans font-normal text-slate-500 dark:text-slate-400">
                运行中
              </span>
            </div>
            <div className="text-[11.5px] text-slate-400 dark:text-slate-500 truncate">
              NDR 流量检测 · Hawk 扫描引擎
            </div>
          </div>
        </div>
      </section>

      {/* ==================== 第 2 行：通栏三列横排「授权信息」总览 ==================== */}
      <section className={`${CARD_SURFACE} overflow-hidden`}>
        <div className="px-5 py-3.5 border-b border-slate-200/75 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-violet-600 dark:text-violet-300 shrink-0" />
            <h2 className="text-[14.5px] font-semibold text-slate-900 dark:text-white font-display">
              授权信息
            </h2>
            <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
              ·
            </span>
            <span className="text-[12px] text-slate-500 dark:text-slate-400">
              各项授权相互独立，支持按模块分别上传与激活
            </span>
          </div>

          <div className="flex items-center gap-2 text-[12px]">
            <span className="font-medium text-emerald-600 dark:text-emerald-400 tabular-nums">
              {healthyLicenseCount} 项正常
            </span>
            {warningLicenseCount > 0 && (
              <>
                <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
                  ·
                </span>
                <span className="font-medium text-amber-600 dark:text-amber-400 tabular-nums">
                  {warningLicenseCount} 项临期提醒
                </span>
              </>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 divide-y lg:divide-y-0 lg:divide-x divide-slate-200/75 dark:divide-white/[0.07]">
          {/* 授权列 1：产品整体授权 */}
          <div className={`p-5 flex flex-col justify-between gap-4 ${productState.surfaceTintClass}`}>
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-3">
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white whitespace-nowrap">
                      产品整体授权
                    </h3>
                    <span
                      className={`inline-flex items-center gap-1 text-[12px] font-medium whitespace-nowrap ${productState.statusTextClass}`}
                    >
                      {productState.isWarning ? (
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                      ) : (
                        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                      )}
                      <span>{productState.label}</span>
                    </span>
                  </div>
                  <p className="text-[12px] text-slate-500 dark:text-slate-400 truncate">
                    {productLicense.company} · {productLicense.type}
                  </p>
                </div>

                <AegisButton
                  variant="default"
                  size="table"
                  leftIcon={<Upload className="w-3 h-3" />}
                  onClick={() => {
                    setProductFiles([]);
                    setProductModalOpen(true);
                  }}
                >
                  上传授权
                </AegisButton>
              </div>

              <div className="space-y-2">
                <div className="flex items-baseline justify-between gap-3">
                  <div className="flex items-baseline gap-1.5">
                    <span className="text-[12px] text-slate-400 dark:text-slate-500">剩余</span>
                    <span
                      className={`font-mono text-[26px] font-semibold tabular-nums leading-none ${productState.daysTextClass}`}
                    >
                      {productRemainDays}
                    </span>
                    <span className="text-[12px] text-slate-500 dark:text-slate-400">天</span>
                  </div>
                  <span className="font-mono text-[11.5px] tabular-nums text-slate-400 dark:text-slate-500 whitespace-nowrap">
                    至 {productLicense.endAt}
                  </span>
                </div>
                <div className="h-1 w-full rounded-full bg-slate-100 dark:bg-white/[0.07] overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all duration-300 ${productState.barClass}`}
                    style={{ width: `${productState.progressPct}%` }}
                  />
                </div>
              </div>
            </div>

            <dl className="pt-3 border-t border-slate-200/65 dark:border-white/[0.06] space-y-2 text-[12px]">
              <div className="flex items-center justify-between gap-3">
                <dt className="text-slate-400 dark:text-slate-500 shrink-0">有效周期</dt>
                <dd className="font-mono tabular-nums text-slate-700 dark:text-slate-200 whitespace-nowrap">
                  {productLicense.activatedAt} ~ {productLicense.endAt}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3">
                <dt className="text-slate-400 dark:text-slate-500 shrink-0">设备序列号</dt>
                <dd className="flex items-center gap-1 min-w-0">
                  <span
                    title={productLicense.serial}
                    className="font-mono text-[11.5px] tabular-nums text-slate-700 dark:text-slate-200 truncate"
                  >
                    {productLicense.serial}
                  </span>
                  <button
                    type="button"
                    title="复制设备序列号"
                    onClick={() => copyText(productLicense.serial, '设备序列号')}
                    className="p-1 rounded-md text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/10 transition-colors cursor-pointer shrink-0"
                  >
                    <Copy className="w-3 h-3" />
                  </button>
                </dd>
              </div>
            </dl>
          </div>

          {/* 授权列 2：mGuard（Agent 授权） */}
          <div className={`p-5 flex flex-col justify-between gap-4 ${mguardState.surfaceTintClass}`}>
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-3">
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white whitespace-nowrap">
                      mGuard（Agent 授权）
                    </h3>
                    <span
                      className={`inline-flex items-center gap-1 text-[12px] font-medium whitespace-nowrap ${mguardState.statusTextClass}`}
                    >
                      {mguardState.isWarning ? (
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                      ) : (
                        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                      )}
                      <span>{mguardState.label}</span>
                    </span>
                  </div>
                  <p className="text-[12px] text-slate-500 dark:text-slate-400 truncate">
                    终端探针许可 · {mguardLicense.type}
                  </p>
                </div>

                <AegisButton
                  variant="default"
                  size="table"
                  leftIcon={<Upload className="w-3 h-3" />}
                  onClick={() => {
                    setMguardFiles([]);
                    setMguardModalOpen(true);
                  }}
                >
                  上传授权
                </AegisButton>
              </div>

              <div className="space-y-2">
                <div className="flex items-baseline justify-between gap-3">
                  <div className="flex items-baseline gap-1.5">
                    <span className="text-[12px] text-slate-400 dark:text-slate-500">剩余</span>
                    <span
                      className={`font-mono text-[26px] font-semibold tabular-nums leading-none ${mguardState.daysTextClass}`}
                    >
                      {mguardRemainDays}
                    </span>
                    <span className="text-[12px] text-slate-500 dark:text-slate-400">天</span>
                  </div>
                  <div className="flex items-baseline gap-1 whitespace-nowrap">
                    <span className="text-[11.5px] text-slate-400 dark:text-slate-500">上限</span>
                    <span className="font-mono text-[14.5px] font-semibold tabular-nums text-slate-900 dark:text-white">
                      {mguardLicense.agentQuota.toLocaleString()}
                    </span>
                    <span className="text-[11.5px] text-slate-500 dark:text-slate-400">台</span>
                  </div>
                </div>
                <div className="h-1 w-full rounded-full bg-slate-100 dark:bg-white/[0.07] overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all duration-300 ${mguardState.barClass}`}
                    style={{ width: `${mguardState.progressPct}%` }}
                  />
                </div>
              </div>
            </div>

            <dl className="pt-3 border-t border-slate-200/65 dark:border-white/[0.06] space-y-2 text-[12px]">
              <div className="flex items-center justify-between gap-3">
                <dt className="text-slate-400 dark:text-slate-500 shrink-0">有效周期</dt>
                <dd className="font-mono tabular-nums text-slate-700 dark:text-slate-200 whitespace-nowrap">
                  {mguardLicense.activatedAt} ~ {mguardLicense.endAt}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3">
                <dt className="text-slate-400 dark:text-slate-500 shrink-0">纳管范围</dt>
                <dd className="text-slate-700 dark:text-slate-200 truncate">
                  Linux / Windows 主机微隔离探针
                </dd>
              </div>
            </dl>
          </div>

          {/* 授权列 3：Hawk（扫描授权） */}
          <div className={`p-5 flex flex-col justify-between gap-4 ${hawkState.surfaceTintClass}`}>
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-3">
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <h3 className="text-[14px] font-semibold text-slate-900 dark:text-white whitespace-nowrap">
                      Hawk（扫描授权）
                    </h3>
                    <span
                      className={`inline-flex items-center gap-1 text-[12px] font-medium whitespace-nowrap ${hawkState.statusTextClass}`}
                    >
                      {hawkState.isWarning ? (
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                      ) : (
                        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                      )}
                      <span>{hawkState.label}</span>
                    </span>
                  </div>
                  <p className="text-[12px] text-slate-500 dark:text-slate-400 truncate">
                    漏洞与弱口令扫描引擎 · 授权 ID 激活
                  </p>
                </div>

                <AegisButton
                  variant={hawkState.isWarning ? 'subtle' : 'default'}
                  size="table"
                  leftIcon={<KeyRound className="w-3 h-3" />}
                  onClick={() => {
                    setHawkLicenseInput('');
                    setHawkLicenseModalOpen(true);
                  }}
                >
                  激活授权
                </AegisButton>
              </div>

              <div className="space-y-2">
                <div className="flex items-baseline justify-between gap-3">
                  <div className="flex items-baseline gap-1.5">
                    <span className="text-[12px] text-slate-400 dark:text-slate-500">剩余</span>
                    <span
                      className={`font-mono text-[26px] font-semibold tabular-nums leading-none ${hawkState.daysTextClass}`}
                    >
                      {hawkRemainDays}
                    </span>
                    <span className="text-[12px] text-slate-500 dark:text-slate-400">天</span>
                  </div>
                  <span
                    className={`font-mono text-[11.5px] tabular-nums whitespace-nowrap ${
                      hawkState.isWarning
                        ? 'text-amber-600 dark:text-amber-400 font-medium'
                        : 'text-slate-400 dark:text-slate-500'
                    }`}
                  >
                    至 {hawkStatus.licenseExpire.split(' ')[0]}
                  </span>
                </div>
                <div className="h-1 w-full rounded-full bg-slate-100 dark:bg-white/[0.07] overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all duration-300 ${hawkState.barClass}`}
                    style={{ width: `${hawkState.progressPct}%` }}
                  />
                </div>
              </div>
            </div>

            <dl className="pt-3 border-t border-slate-200/65 dark:border-white/[0.06] space-y-2 text-[12px]">
              <div className="flex items-center justify-between gap-3">
                <dt className="text-slate-400 dark:text-slate-500 shrink-0">到期时间</dt>
                <dd className="flex items-center gap-2.5 min-w-0">
                  <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200 whitespace-nowrap">
                    {hawkStatus.licenseExpire}
                  </span>
                  {onNavigate && (
                    <button
                      type="button"
                      onClick={() => onNavigate('config', 'hawk-management')}
                      className="inline-flex items-center gap-0.5 text-[11.5px] font-medium text-violet-600 dark:text-violet-300 hover:underline cursor-pointer shrink-0 whitespace-nowrap"
                    >
                      <span>管理</span>
                      <ArrowUpRight className="w-3 h-3" />
                    </button>
                  )}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3">
                <dt className="text-slate-400 dark:text-slate-500 shrink-0">授权 ID</dt>
                <dd className="flex items-center gap-1 min-w-0">
                  <span
                    title={hawkStatus.licenseId}
                    className="font-mono text-[11.5px] tabular-nums text-slate-700 dark:text-slate-200 truncate"
                  >
                    {hawkStatus.licenseId}
                  </span>
                  <button
                    type="button"
                    title="复制 Hawk 授权 ID"
                    onClick={() => copyText(hawkStatus.licenseId, 'Hawk 授权 ID')}
                    className="p-1 rounded-md text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/10 transition-colors cursor-pointer shrink-0"
                  >
                    <Copy className="w-3 h-3" />
                  </button>
                </dd>
              </div>
            </dl>
          </div>
        </div>
      </section>

      {/* ==================== 第 3 行：硬件规格与核心引擎（5列） + 网络故障排查终端（7列） ==================== */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
        {/* 左：硬件规格 + 核心引擎服务 */}
        <section className={`xl:col-span-5 ${CARD_SURFACE} overflow-hidden flex flex-col`}>
          <div className="px-5 py-3.5 border-b border-slate-200/75 dark:border-white/[0.07] flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Server className="w-4 h-4 text-violet-600 dark:text-violet-300 shrink-0" />
              <h2 className="text-[14.5px] font-semibold text-slate-900 dark:text-white font-display">
                硬件规格与核心服务
              </h2>
            </div>
            <span className="text-[11.5px] text-slate-400 dark:text-slate-500">物理整机节点</span>
          </div>

          {/* 硬件规格：整齐对齐的两列参数表 */}
          <div className="p-5 flex-1">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-3.5">
              <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-slate-200/65 dark:border-white/[0.06]">
                <span className="inline-flex items-center gap-1.5 text-[12px] text-slate-500 dark:text-slate-400 shrink-0">
                  <Cpu className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500" />
                  <span>处理器</span>
                </span>
                <span className="text-[13px] font-semibold text-slate-900 dark:text-white text-right truncate">
                  Xeon Gold 16核
                </span>
              </div>

              <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-slate-200/65 dark:border-white/[0.06]">
                <span className="text-[12px] text-slate-500 dark:text-slate-400 shrink-0">
                  内存配置
                </span>
                <span className="font-mono text-[13px] font-semibold tabular-nums text-slate-900 dark:text-white">
                  4条 × 32G
                </span>
              </div>

              <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-slate-200/65 dark:border-white/[0.06]">
                <span className="inline-flex items-center gap-1.5 text-[12px] text-slate-500 dark:text-slate-400 shrink-0">
                  <Network className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500" />
                  <span>千兆电口</span>
                </span>
                <span className="font-mono text-[13px] font-semibold tabular-nums text-slate-900 dark:text-white">
                  2 <span className="text-[11px] font-sans font-normal text-slate-400">个</span>
                </span>
              </div>

              <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-slate-200/65 dark:border-white/[0.06]">
                <span className="text-[12px] text-slate-500 dark:text-slate-400 shrink-0">
                  万兆光口
                </span>
                <span className="font-mono text-[13px] font-semibold tabular-nums text-slate-900 dark:text-white">
                  2 <span className="text-[11px] font-sans font-normal text-slate-400">个</span>
                </span>
              </div>

              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 text-[12px] text-slate-500 dark:text-slate-400 shrink-0">
                  <HardDrive className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500" />
                  <span>高速缓存盘</span>
                </span>
                <span className="font-mono text-[13px] font-semibold tabular-nums text-slate-900 dark:text-white">
                  2 × 960G
                </span>
              </div>

              <div className="flex items-center justify-between gap-2">
                <span className="text-[12px] text-slate-500 dark:text-slate-400 shrink-0">
                  冷数据盘
                </span>
                <span className="font-mono text-[13px] font-semibold tabular-nums text-slate-900 dark:text-white">
                  4 × 8T
                </span>
              </div>
            </div>
          </div>

          {/* 核心引擎服务：清晰双行分隔 */}
          <div className="border-t border-slate-200/75 dark:border-white/[0.07] bg-slate-50/55 dark:bg-white/[0.02] divide-y divide-slate-200/65 dark:divide-white/[0.06]">
            {/* NDR 流量服务 */}
            <div className="px-5 py-3 flex items-center justify-between gap-3 min-w-0">
              <div className="min-w-0 space-y-0.5">
                <div className="flex items-center gap-2 text-[12.5px]">
                  <Radar className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300 shrink-0" />
                  <span className="font-medium text-slate-800 dark:text-slate-100 whitespace-nowrap">
                    NDR 流量服务
                  </span>
                  <span
                    className={`inline-flex items-center gap-1.5 font-semibold whitespace-nowrap ${
                      ndrChecking
                        ? 'text-violet-600 dark:text-violet-300'
                        : ndrOnline
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : 'text-rose-600 dark:text-rose-400'
                    }`}
                  >
                    <span
                      className={`w-1.5 h-1.5 rounded-full ${
                        ndrChecking
                          ? 'bg-violet-500 animate-pulse'
                          : ndrOnline
                            ? 'bg-emerald-500'
                            : 'bg-rose-500'
                      }`}
                    />
                    <span>{ndrChecking ? '检测中...' : ndrOnline ? '在线' : '离线'}</span>
                  </span>
                </div>
                <div
                  title={engineConfig.captureInterface}
                  className="font-mono text-[11px] text-slate-400 dark:text-slate-500 truncate pl-5"
                >
                  采集口 {engineConfig.captureInterface.split('|')[0]?.trim()}
                </div>
              </div>

              <div className="flex items-center gap-3 shrink-0">
                <button
                  type="button"
                  disabled={ndrChecking}
                  onClick={() => {
                    setNdrChecking(true);
                    scheduleTimeout(() => {
                      setNdrChecking(false);
                      setNdrOnline(true);
                      addLog({
                        module: '系统状态',
                        action: '检查 NDR 流量服务状态',
                        target: `NDR 流量服务 (${engineConfig.captureInterface})`,
                        detail: `服务状态在线，旁路镜像采集口 ${engineConfig.captureInterface} 正常`,
                      });
                      pushToast({
                        tone: 'success',
                        title: 'NDR 流量服务在线',
                        description: `旁路采集口 ${engineConfig.captureInterface.split('|')[0]?.trim()} 状态正常`,
                      });
                    }, 420);
                  }}
                  className="text-[12px] font-medium text-slate-600 dark:text-slate-300 hover:text-violet-600 dark:hover:text-violet-300 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
                >
                  检查
                </button>
                {onNavigate && (
                  <button
                    type="button"
                    onClick={() => onNavigate('config', 'ndr-config')}
                    className="text-[12px] font-medium text-violet-600 dark:text-violet-300 hover:underline cursor-pointer whitespace-nowrap"
                  >
                    NDR 配置
                  </button>
                )}
              </div>
            </div>

            {/* Hawk 扫描服务 */}
            <div className="px-5 py-3 flex items-center justify-between gap-3 min-w-0">
              <div className="min-w-0 space-y-0.5">
                <div className="flex items-center gap-2 text-[12.5px]">
                  <ShieldCheck className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300 shrink-0" />
                  <span className="font-medium text-slate-800 dark:text-slate-100 whitespace-nowrap">
                    Hawk 扫描服务
                  </span>
                  <span
                    className={`inline-flex items-center gap-1.5 font-semibold whitespace-nowrap ${
                      hawkChecking
                        ? 'text-violet-600 dark:text-violet-300'
                        : hawkStatus.serviceOnline
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : 'text-rose-600 dark:text-rose-400'
                    }`}
                  >
                    <span
                      className={`w-1.5 h-1.5 rounded-full ${
                        hawkChecking
                          ? 'bg-violet-500 animate-pulse'
                          : hawkStatus.serviceOnline
                            ? 'bg-emerald-500'
                            : 'bg-rose-500'
                      }`}
                    />
                    <span>
                      {hawkChecking
                        ? '检测中...'
                        : hawkStatus.serviceOnline
                          ? '在线'
                          : '离线'}
                    </span>
                  </span>
                </div>
                <div className="text-[11px] text-slate-400 dark:text-slate-500 truncate pl-5">
                  内置漏洞与弱口令扫描引擎
                </div>
              </div>

              <div className="flex items-center gap-3 shrink-0">
                <button
                  type="button"
                  disabled={hawkChecking}
                  onClick={() => {
                    setHawkChecking(true);
                    scheduleTimeout(() => {
                      setHawkChecking(false);
                      updateHawkStatus({ serviceOnline: true });
                      addLog({
                        module: '系统状态',
                        action: '检查 Hawk 扫描服务状态',
                        target: hawkStatus.licenseId,
                        detail: `Hawk 服务在线，授权有效期至 ${hawkStatus.licenseExpire}`,
                      });
                      pushToast({
                        tone: 'success',
                        title: 'Hawk 扫描服务在线',
                        description: `引擎健康正常 · 授权至 ${hawkStatus.licenseExpire}`,
                      });
                    }, 420);
                  }}
                  className="text-[12px] font-medium text-slate-600 dark:text-slate-300 hover:text-violet-600 dark:hover:text-violet-300 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
                >
                  检查
                </button>
                {onNavigate && (
                  <button
                    type="button"
                    onClick={() => onNavigate('config', 'hawk-management')}
                    className="text-[12px] font-medium text-violet-600 dark:text-violet-300 hover:underline cursor-pointer whitespace-nowrap"
                  >
                    Hawk 管理
                  </button>
                )}
              </div>
            </div>
          </div>
        </section>

        {/* 右：网络故障排查终端（与左卡齐平，柔和深灰质感） */}
        <section
          ref={inlineConsoleRef}
          style={consoleHeight !== null ? { height: `${consoleHeight}px` } : undefined}
          className={`xl:col-span-7 relative rounded-2xl bg-[#161E2E] dark:bg-[#0D1424] border border-slate-700/75 dark:border-white/[0.1] shadow-[0_8px_24px_-12px_rgba(15,23,42,0.35)] overflow-hidden flex flex-col text-slate-200 ${
            consoleHeight !== null ? 'flex-none' : 'min-h-[296px]'
          } ${isResizingConsole ? 'select-none ring-1 ring-violet-400/50' : ''}`}
        >
          <div className="px-5 py-3 border-b border-white/[0.08] bg-white/[0.025] flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-violet-400 shrink-0" />
              <h2 className="text-[14px] font-semibold text-white font-display">故障排查</h2>
              <span className="hidden sm:inline text-[11.5px] text-slate-400">
                · 支持 ping (-l) / telnet
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <button
                type="button"
                disabled={cmdRunning}
                onClick={() => executeConsoleCommand('ping 10.20.66.200')}
                className="h-6 px-2 rounded-md border border-white/12 bg-white/[0.05] hover:bg-violet-500/20 hover:border-violet-400/40 text-[11px] font-mono text-slate-300 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
              >
                ping 10.20.66.200
              </button>
              <button
                type="button"
                disabled={cmdRunning}
                onClick={() => executeConsoleCommand('telnet 10.42.0.10 443')}
                className="h-6 px-2 rounded-md border border-white/12 bg-white/[0.05] hover:bg-violet-500/20 hover:border-violet-400/40 text-[11px] font-mono text-slate-300 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
              >
                telnet 10.42.0.10 443
              </button>
              {consoleEntries.length > 0 && (
                <button
                  type="button"
                  disabled={cmdRunning}
                  onClick={() => setConsoleEntries([])}
                  className="h-6 px-2 rounded-md text-[11px] text-slate-400 hover:text-white hover:bg-white/[0.08] inline-flex items-center gap-1 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
                >
                  <Trash2 className="w-3 h-3" />
                  <span>清空</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => setConsoleExpanded(true)}
                title="放大诊断终端（支持宽高自由拖拉）"
                className="h-6 px-2 rounded-md border border-white/12 bg-white/[0.05] hover:bg-violet-500/20 hover:border-violet-400/40 text-[11px] text-slate-300 inline-flex items-center gap-1 transition-colors cursor-pointer whitespace-nowrap"
              >
                <Maximize2 className="w-3 h-3" />
                <span>放大</span>
              </button>
            </div>
          </div>

          <div className="flex-1 min-h-[168px] overflow-y-auto workspace-scroll px-5 py-3.5 font-mono text-[12.5px] leading-relaxed tabular-nums space-y-1">
            {consoleEntries.length === 0 ? (
              <div className="text-slate-400 space-y-2 text-[12px]">
                <p className="text-slate-300 font-sans">常用连通性诊断命令：</p>
                <div className="space-y-1.5">
                  <p>
                    <span className="text-violet-300">ping</span>{' '}
                    <span className="font-sans text-slate-400">
                      测试主机地址连通，支持参数 -l（示例：ping -l 128 10.20.66.200）
                    </span>
                  </p>
                  <p>
                    <span className="text-violet-300">telnet</span>{' '}
                    <span className="font-sans text-slate-400">
                      测试目标端口连通性，用法：telnet &lt;host&gt; &lt;port&gt;
                    </span>
                  </p>
                  <p>
                    <span className="text-violet-300">clear</span>{' '}
                    <span className="font-sans text-slate-400">清空当前终端输出记录</span>
                  </p>
                </div>
              </div>
            ) : (
              consoleEntries.map((entry) => (
                <div
                  key={entry.id}
                  className={
                    entry.kind === 'command'
                      ? 'pt-1.5 text-violet-300 font-semibold'
                      : entry.kind === 'error'
                        ? 'text-rose-400'
                        : entry.kind === 'muted'
                          ? 'text-slate-400'
                          : 'text-emerald-300/95'
                  }
                >
                  {entry.text}
                </div>
              ))
            )}
            {!consoleExpanded && <div ref={consoleEndRef} />}
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              executeConsoleCommand(cmdInput);
            }}
            className="px-5 py-2.5 border-t border-white/[0.08] bg-white/[0.02] flex items-center gap-2.5"
          >
            <span className="font-mono text-[13px] font-semibold text-violet-400 select-none">
              &gt;
            </span>
            <input
              type="text"
              value={cmdInput}
              disabled={cmdRunning}
              onChange={(e) => setCmdInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'ArrowUp' && cmdHistory.length > 0) {
                  e.preventDefault();
                  const nextIdx = Math.min(cmdHistory.length - 1, historyCursor + 1);
                  setHistoryCursor(nextIdx);
                  setCmdInput(cmdHistory[nextIdx]);
                } else if (e.key === 'ArrowDown' && cmdHistory.length > 0) {
                  e.preventDefault();
                  if (historyCursor <= 0) {
                    setHistoryCursor(-1);
                    setCmdInput('');
                  } else {
                    const nextIdx = historyCursor - 1;
                    setHistoryCursor(nextIdx);
                    setCmdInput(cmdHistory[nextIdx]);
                  }
                }
              }}
              placeholder="输入 ping 或 telnet 命令，按回车执行..."
              className="flex-1 bg-transparent text-[13px] font-mono text-white placeholder:font-sans placeholder:text-slate-500 focus:outline-none disabled:opacity-60"
            />
            <button
              type="submit"
              disabled={cmdRunning || !cmdInput.trim()}
              className="h-7 px-3 rounded-lg bg-violet-600 hover:bg-violet-500 disabled:bg-white/[0.08] disabled:text-slate-500 text-white text-[12px] font-medium transition-colors cursor-pointer whitespace-nowrap"
            >
              {cmdRunning ? '探测中...' : '执行'}
            </button>
          </form>

          {/* 底部拖拉调整高度句柄（支持上下拖拉放大，双击还原） */}
          <div
            role="separator"
            aria-orientation="horizontal"
            aria-label="拖拉调整故障排查控制台高度"
            title="上下拖拉调整控制台高度，双击还原默认大小"
            onPointerDown={startInlineResize}
            onDoubleClick={() => setConsoleHeight(null)}
            className="group relative h-3.5 border-t border-white/[0.06] bg-white/[0.015] hover:bg-violet-500/15 cursor-ns-resize flex items-center justify-center transition-colors"
          >
            <span className="w-10 h-1 rounded-full bg-slate-600 group-hover:bg-violet-400 transition-colors" />
            {consoleHeight !== null && (
              <span className="absolute right-8 font-mono text-[10px] text-slate-400 group-hover:text-violet-300 tabular-nums">
                {consoleHeight}px
              </span>
            )}
            <span
              aria-hidden="true"
              className="absolute right-2 bottom-0.5 text-slate-500 group-hover:text-violet-300 pointer-events-none"
            >
              <svg viewBox="0 0 10 10" className="w-2.5 h-2.5">
                <path
                  d="M 9 2 L 2 9 M 9 5.5 L 5.5 9"
                  stroke="currentColor"
                  strokeWidth="1.2"
                  strokeLinecap="round"
                />
              </svg>
            </span>
          </div>
        </section>
      </div>

      {/* 故障排查放大浮窗（支持右下角拖拉任意宽高缩放） */}
      {consoleExpanded && createPortal(
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 backdrop-blur-xs p-4"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) setConsoleExpanded(false);
          }}
        >
          <section
            style={{ width: `${expandedSize.width}px`, height: `${expandedSize.height}px` }}
            className={`relative max-w-[calc(100vw-2rem)] max-h-[calc(100vh-2rem)] rounded-2xl bg-[#161E2E] dark:bg-[#0D1424] border border-violet-500/35 shadow-[0_24px_64px_-12px_rgba(2,6,23,0.75)] overflow-hidden flex flex-col text-slate-200 ${
              isResizingConsole ? 'select-none ring-1 ring-violet-400/60' : ''
            }`}
          >
            <div className="px-5 py-3.5 border-b border-white/[0.08] bg-white/[0.025] flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 text-violet-400 shrink-0" />
                <h2 className="text-[14px] font-semibold text-white font-display">
                  故障排查终端
                </h2>
                <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                  {expandedSize.width} × {expandedSize.height}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  disabled={cmdRunning}
                  onClick={() => executeConsoleCommand('ping 10.20.66.200')}
                  className="h-6 px-2.5 rounded-md border border-white/12 bg-white/[0.05] hover:bg-violet-500/20 hover:border-violet-400/40 text-[11px] font-mono text-slate-300 transition-colors cursor-pointer disabled:opacity-50"
                >
                  ping 10.20.66.200
                </button>
                <button
                  type="button"
                  disabled={cmdRunning}
                  onClick={() => executeConsoleCommand('telnet 10.42.0.10 443')}
                  className="h-6 px-2.5 rounded-md border border-white/12 bg-white/[0.05] hover:bg-violet-500/20 hover:border-violet-400/40 text-[11px] font-mono text-slate-300 transition-colors cursor-pointer disabled:opacity-50"
                >
                  telnet 10.42.0.10 443
                </button>
                {consoleEntries.length > 0 && (
                  <button
                    type="button"
                    disabled={cmdRunning}
                    onClick={() => setConsoleEntries([])}
                    className="h-6 px-2 rounded-md text-[11px] text-slate-400 hover:text-white hover:bg-white/[0.08] inline-flex items-center gap-1 transition-colors cursor-pointer disabled:opacity-50"
                  >
                    <Trash2 className="w-3 h-3" />
                    <span>清空</span>
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setConsoleExpanded(false)}
                  className="h-6 px-2.5 rounded-md border border-white/15 bg-white/[0.06] hover:bg-white/[0.12] text-[11px] text-slate-200 inline-flex items-center gap-1 transition-colors cursor-pointer"
                >
                  <Minimize2 className="w-3 h-3" />
                  <span>还原</span>
                </button>
              </div>
            </div>

            <div className="flex-1 min-h-0 overflow-y-auto workspace-scroll px-5 py-4 font-mono text-[13px] leading-relaxed tabular-nums space-y-1">
              {consoleEntries.length === 0 ? (
                <div className="text-slate-400 space-y-1.5 text-[12.5px]">
                  <p className="text-slate-300 font-sans">常用连通性诊断命令：</p>
                  <p>
                    <span className="text-violet-300">ping</span>{' '}
                    <span className="font-sans text-slate-400">
                      测试主机地址连通，支持参数 -l（示例：ping -l 128 10.20.66.200）
                    </span>
                  </p>
                  <p>
                    <span className="text-violet-300">telnet</span>{' '}
                    <span className="font-sans text-slate-400">
                      测试目标端口连通性，用法：telnet &lt;host&gt; &lt;port&gt;
                    </span>
                  </p>
                </div>
              ) : (
                consoleEntries.map((entry) => (
                  <div
                    key={entry.id}
                    className={
                      entry.kind === 'command'
                        ? 'pt-1.5 text-violet-300 font-semibold'
                        : entry.kind === 'error'
                          ? 'text-rose-400'
                          : entry.kind === 'muted'
                            ? 'text-slate-400'
                            : 'text-emerald-300/95'
                    }
                  >
                    {entry.text}
                  </div>
                ))
              )}
              <div ref={consoleEndRef} />
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                executeConsoleCommand(cmdInput);
              }}
              className="px-5 py-3 border-t border-white/[0.08] bg-white/[0.02] flex items-center gap-2.5"
            >
              <span className="font-mono text-[13px] font-semibold text-violet-400 select-none">
                &gt;
              </span>
              <input
                type="text"
                value={cmdInput}
                disabled={cmdRunning}
                onChange={(e) => setCmdInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'ArrowUp' && cmdHistory.length > 0) {
                    e.preventDefault();
                    const nextIdx = Math.min(cmdHistory.length - 1, historyCursor + 1);
                    setHistoryCursor(nextIdx);
                    setCmdInput(cmdHistory[nextIdx]);
                  } else if (e.key === 'ArrowDown' && cmdHistory.length > 0) {
                    e.preventDefault();
                    if (historyCursor <= 0) {
                      setHistoryCursor(-1);
                      setCmdInput('');
                    } else {
                      const nextIdx = historyCursor - 1;
                      setHistoryCursor(nextIdx);
                      setCmdInput(cmdHistory[nextIdx]);
                    }
                  }
                }}
                placeholder="输入 ping 或 telnet 命令，按回车执行..."
                className="flex-1 bg-transparent text-[13px] font-mono text-white placeholder:font-sans placeholder:text-slate-500 focus:outline-none disabled:opacity-60"
              />
              <button
                type="submit"
                disabled={cmdRunning || !cmdInput.trim()}
                className="h-7 px-3.5 rounded-lg bg-violet-600 hover:bg-violet-500 disabled:bg-white/[0.08] disabled:text-slate-500 text-white text-[12px] font-medium transition-colors cursor-pointer"
              >
                {cmdRunning ? '探测中...' : '执行'}
              </button>
            </form>

            {/* 底部高度拖动条 + 右下角二维宽高拖拉句柄 */}
            <div
              onPointerDown={(e) => startExpandedResize(e, 'vertical')}
              title="上下拖拉调整高度"
              className="h-3 border-t border-white/[0.06] bg-white/[0.015] hover:bg-violet-500/15 cursor-ns-resize flex items-center justify-center transition-colors"
            >
              <span className="w-12 h-1 rounded-full bg-slate-600" />
            </div>
            <div
              onPointerDown={(e) => startExpandedResize(e, 'both')}
              title="拖拉右下角调整窗口大小"
              className="absolute right-0 bottom-0 w-5 h-5 cursor-nwse-resize flex items-end justify-end p-1 text-slate-400 hover:text-violet-300"
            >
              <svg viewBox="0 0 12 12" className="w-3 h-3">
                <path
                  d="M 11 3 L 3 11 M 11 7 L 7 11"
                  stroke="currentColor"
                  strokeWidth="1.4"
                  strokeLinecap="round"
                />
              </svg>
            </div>
          </section>
        </div>,
        document.body
      )}

      {/* 弹窗 1：上传产品整体授权 */}
      <AegisModal
        open={productModalOpen}
        onClose={() => setProductModalOpen(false)}
        size="standard"
        title="上传产品整体授权"
        subtitle="上传平台整机授权文件，仅刷新产品整体授权期限与许可信息"
        footer={
          <>
            <AegisButton variant="default" onClick={() => setProductModalOpen(false)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              leftIcon={<Upload className="w-3.5 h-3.5" />}
              onClick={() => {
                setProductLicense((prev) => ({
                  ...prev,
                  valid: true,
                  activatedAt: '2026-12-09',
                  endAt: '2028-12-08',
                }));
                setProductModalOpen(false);
                setProductFiles([]);
                addLog({
                  module: '系统状态',
                  action: '上传产品整体授权',
                  target: productLicense.serial,
                  highSensitivity: true,
                  detail: '上传新产品整机授权文件，有效期已更新至 2028-12-08',
                });
                pushToast({
                  tone: 'success',
                  title: '产品整体授权已更新',
                  description: '产品整体授权已生效，有效期至 2028-12-08（剩 730 天）。',
                });
              }}
            >
              确认上传
            </AegisButton>
          </>
        }
      >
        <AegisUpload
          accept=".lic,.bin,.json"
          hint="支持拖拽或点击选择产品整体授权文件（.lic / .bin / .json）"
          files={productFiles}
          onAddFiles={(list) => {
            if (!list?.length) return;
            const file = list[0];
            setProductFiles([
              {
                id: `prod-lic-${Date.now()}`,
                name: file.name,
                size: `${Math.max(1, Math.round(file.size / 1024))} KB`,
                progress: 100,
                status: 'done',
              },
            ]);
          }}
          onRemoveFile={(id) => setProductFiles((prev) => prev.filter((f) => f.id !== id))}
        />
      </AegisModal>

      {/* 弹窗 2：上传 mGuard（Agent 授权） */}
      <AegisModal
        open={mguardModalOpen}
        onClose={() => setMguardModalOpen(false)}
        size="standard"
        title="上传 mGuard（Agent 授权）"
        subtitle="上传独立的 mGuard Agent 授权文件以刷新终端纳管点数上限与有效期"
        footer={
          <>
            <AegisButton variant="default" onClick={() => setMguardModalOpen(false)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              leftIcon={<Upload className="w-3.5 h-3.5" />}
              onClick={() => {
                setMguardLicense((prev) => ({
                  ...prev,
                  valid: true,
                  agentQuota: prev.agentQuota + 500,
                  activatedAt: '2026-12-09',
                  endAt: '2028-12-08',
                }));
                setMguardModalOpen(false);
                setMguardFiles([]);
                addLog({
                  module: '系统状态',
                  action: '上传 mGuard（Agent 授权）',
                  target: `Agent 上限 ${(mguardLicense.agentQuota + 500).toLocaleString()} 台`,
                  highSensitivity: true,
                  detail: `上传独立 mGuard 授权文件，Agent 点数上限更新为 ${(
                    mguardLicense.agentQuota + 500
                  ).toLocaleString()} 台`,
                });
                pushToast({
                  tone: 'success',
                  title: 'mGuard（Agent 授权）已更新',
                  description: `Agent 点数上限已更新为 ${(
                    mguardLicense.agentQuota + 500
                  ).toLocaleString()} 台，有效期至 2028-12-08。`,
                });
              }}
            >
              确认上传
            </AegisButton>
          </>
        }
      >
        <AegisUpload
          accept=".lic,.bin,.json"
          hint="支持拖拽或点击选择 mGuard Agent 授权文件（.lic / .bin / .json）"
          files={mguardFiles}
          onAddFiles={(list) => {
            if (!list?.length) return;
            const file = list[0];
            setMguardFiles([
              {
                id: `mguard-lic-${Date.now()}`,
                name: file.name,
                size: `${Math.max(1, Math.round(file.size / 1024))} KB`,
                progress: 100,
                status: 'done',
              },
            ]);
          }}
          onRemoveFile={(id) => setMguardFiles((prev) => prev.filter((f) => f.id !== id))}
        />
      </AegisModal>

      {/* 弹窗 3：激活 Hawk（扫描授权） */}
      <AegisModal
        open={hawkLicenseModalOpen}
        onClose={() => setHawkLicenseModalOpen(false)}
        size="standard"
        title="激活 Hawk（扫描授权）"
        subtitle="输入或粘贴 Hawk 授权 ID 以单独激活并更新扫描引擎授权有效期"
        footer={
          <>
            <AegisButton variant="default" onClick={() => setHawkLicenseModalOpen(false)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              leftIcon={<KeyRound className="w-3.5 h-3.5" />}
              onClick={() => {
                const nextId = hawkLicenseInput.trim() || hawkStatus.licenseId;
                updateHawkStatus({
                  licenseValid: true,
                  licenseId: nextId,
                  licenseExpire: '2027-12-31 23:59:59',
                });
                addLog({
                  module: '系统状态',
                  action: '激活 Hawk 扫描授权',
                  target: nextId,
                  highSensitivity: true,
                  detail: `提交授权 ID (${nextId}) 激活 Hawk 扫描授权，有效期至 2027-12-31 23:59:59`,
                });
                pushToast({
                  tone: 'success',
                  title: 'Hawk 扫描授权已激活',
                  description: `授权 ID ${nextId} · 到期时间 2027-12-31 23:59:59`,
                });
                setHawkLicenseModalOpen(false);
              }}
            >
              确认激活
            </AegisButton>
          </>
        }
      >
        <div className="space-y-3">
          <AegisInput
            label="Hawk 授权 ID"
            required
            placeholder={hawkStatus.licenseId}
            value={hawkLicenseInput}
            onChange={(e) => setHawkLicenseInput(e.target.value)}
          />
          <p className="text-[12px] text-slate-500 dark:text-slate-400">
            提交后立即校验并激活 Hawk 扫描授权，状态将与「设置 → Hawk 管理」实时同步。
          </p>
        </div>
      </AegisModal>
    </div>
  );
}
