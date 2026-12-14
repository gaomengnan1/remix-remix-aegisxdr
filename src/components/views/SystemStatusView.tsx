import React, { useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Check,
  CheckCircle2,
  Clock,
  Copy,
  Cpu,
  HardDrive,
  KeyRound,
  Network,
  Radar,
  RefreshCw,
  RotateCcw,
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
  'rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.85),0_1px_2px_rgba(15,23,42,0.04)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.04)]';

const FOCAL_SURFACE =
  'rounded-2xl bg-gradient-to-br from-violet-50/75 via-white/95 to-white/92 dark:from-[#1D2542]/92 dark:via-[#161F33]/92 dark:to-[#161F33]/88 backdrop-blur-xl border border-violet-200/80 dark:border-violet-400/20 shadow-[inset_0_1px_0_rgba(255,255,255,0.9),0_4px_18px_-6px_rgba(109,40,217,0.12)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_8px_24px_-10px_rgba(2,6,23,0.5)]';

function getResourceMeterTone(percent: number): {
  stroke: string;
  label: string;
  textClass: string;
} {
  if (percent >= 85) {
    return {
      stroke: 'text-rose-500 dark:text-rose-400',
      label: '负载偏高',
      textClass: 'text-rose-600 dark:text-rose-400',
    };
  }
  if (percent >= 70) {
    return {
      stroke: 'text-amber-500 dark:text-amber-400',
      label: '中高负载',
      textClass: 'text-amber-600 dark:text-amber-400',
    };
  }
  return {
    stroke: 'text-violet-600 dark:text-violet-400',
    label: '运行平稳',
    textClass: 'text-emerald-600 dark:text-emerald-400',
  };
}

function ResourceRingGauge({
  percent,
  title,
  detail,
  statusLabel,
  strokeClass,
  statusClass,
}: {
  percent: number;
  title: string;
  detail: string;
  statusLabel: string;
  strokeClass: string;
  statusClass: string;
}) {
  const radius = 38;
  const circumference = 2 * Math.PI * radius;
  const arcLength = circumference * 0.75;
  const clamped = Math.max(0, Math.min(100, percent));
  const filledLength = (arcLength * clamped) / 100;

  return (
    <div className="flex flex-col items-center text-center">
      <div className="relative w-[92px] h-[82px] flex items-center justify-center">
        <svg viewBox="0 0 100 100" className="w-[88px] h-[88px]" aria-hidden="true">
          <circle
            cx="50"
            cy="50"
            r={radius}
            fill="none"
            stroke="currentColor"
            strokeWidth="6.5"
            strokeLinecap="round"
            strokeDasharray={`${arcLength} ${circumference}`}
            transform="rotate(135 50 50)"
            className="text-slate-200/85 dark:text-white/[0.08]"
          />
          <circle
            cx="50"
            cy="50"
            r={radius}
            fill="none"
            stroke="currentColor"
            strokeWidth="6.5"
            strokeLinecap="round"
            strokeDasharray={`${filledLength} ${circumference}`}
            transform="rotate(135 50 50)"
            className={`${strokeClass} transition-[stroke-dasharray] duration-500 ease-out`}
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center pt-1">
          <span className="font-mono text-[19px] font-semibold tabular-nums text-slate-900 dark:text-white leading-none">
            {percent}
            <span className="text-[11px] font-medium text-slate-400 dark:text-slate-500 ml-0.5">
              %
            </span>
          </span>
          <span className={`mt-1 text-[10px] font-medium ${statusClass}`}>
            {statusLabel}
          </span>
        </div>
      </div>

      <div className="mt-0.5 space-y-0.5">
        <div className="text-[12.5px] font-semibold text-slate-900 dark:text-white">{title}</div>
        <div className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
          {detail}
        </div>
      </div>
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

  // 三个独立授权操作弹窗状态 + 复制反馈
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [productModalOpen, setProductModalOpen] = useState(false);
  const [productFiles, setProductFiles] = useState<AegisUploadFileItem[]>([]);
  const [mguardModalOpen, setMguardModalOpen] = useState(false);
  const [mguardFiles, setMguardFiles] = useState<AegisUploadFileItem[]>([]);
  const [hawkLicenseModalOpen, setHawkLicenseModalOpen] = useState(false);
  const [hawkLicenseInput, setHawkLicenseInput] = useState('');

  const memTone = getResourceMeterTone(memoryPercent);
  const cpuTone = getResourceMeterTone(cpuPercent);

  // 故障排查控制台（支持移入终端区域直接拖拽调整大小，向上覆盖展开）
  const [cmdInput, setCmdInput] = useState('');
  const [cmdRunning, setCmdRunning] = useState(false);
  const [cmdHistory, setCmdHistory] = useState<string[]>([]);
  const [historyCursor, setHistoryCursor] = useState(-1);
  const [consoleEntries, setConsoleEntries] = useState<ConsoleEntry[]>([]);
  const [consoleCustomSize, setConsoleCustomSize] = useState<{
    width?: number;
    height?: number;
  } | null>(null);
  const [consoleAnchor, setConsoleAnchor] = useState<'left' | 'right'>('right');
  const [isResizingConsole, setIsResizingConsole] = useState(false);

  const timersRef = useRef<number[]>([]);
  const consoleEndRef = useRef<HTMLDivElement>(null);
  const pageContainerRef = useRef<HTMLDivElement>(null);
  const consoleSlotRef = useRef<HTMLDivElement>(null);
  const consoleSectionRef = useRef<HTMLElement>(null);

  useEffect(() => {
    return () => {
      timersRef.current.forEach((id) => window.clearTimeout(id));
      timersRef.current = [];
    };
  }, []);

  useEffect(() => {
    consoleEndRef.current?.scrollIntoView({ block: 'nearest' });
  }, [consoleEntries, consoleCustomSize]);

  useEffect(() => {
    if (!consoleCustomSize) return;
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setConsoleCustomSize(null);
    };
    window.addEventListener('keydown', handleEsc);
    return () => window.removeEventListener('keydown', handleEsc);
  }, [consoleCustomSize]);

  const resetConsoleSize = () => {
    setConsoleCustomSize(null);
  };

  const startConsoleResize = (
    e: React.PointerEvent<HTMLElement>,
    mode: 'height' | 'both-left' | 'both-right'
  ) => {
    if (e.button !== 0) return;
    e.preventDefault();
    e.stopPropagation();

    const sectionRect = consoleSectionRef.current?.getBoundingClientRect();
    const containerRect = pageContainerRef.current?.getBoundingClientRect();
    const slotRect = consoleSlotRef.current?.getBoundingClientRect();
    if (!sectionRect || !containerRect) return;

    const startX = e.clientX;
    const startY = e.clientY;
    const startW = sectionRect.width;
    const startH = sectionRect.height;
    const minH = Math.max(150, Math.round(slotRect?.height ?? 180));
    const maxH = Math.max(minH, Math.round(containerRect.height));
    const maxW = Math.round(containerRect.width);

    if (mode === 'both-left') setConsoleAnchor('right');
    if (mode === 'both-right') setConsoleAnchor('left');
    setIsResizingConsole(true);

    let lastH = startH;
    let lastW: number | undefined = consoleCustomSize?.width;

    const onMove = (ev: PointerEvent) => {
      const nextH = Math.round(Math.max(minH, Math.min(maxH, startH + (startY - ev.clientY))));
      lastH = nextH;

      if (mode === 'height') {
        setConsoleCustomSize((prev) => ({
          ...(prev ?? {}),
          height: nextH,
        }));
        return;
      }

      const deltaX = mode === 'both-left' ? startX - ev.clientX : ev.clientX - startX;
      const rawW = Math.round(Math.max(460, Math.min(maxW, startW + deltaX)));
      const nextW = rawW >= maxW - 4 ? undefined : rawW;
      lastW = nextW;
      setConsoleCustomSize({
        height: nextH,
        width: nextW,
      });
    };

    const onUp = () => {
      setIsResizingConsole(false);
      if (lastH <= minH + 4 && lastW === undefined) {
        setConsoleCustomSize(null);
      }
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

  const copyText = async (text: string, label: string, key?: string) => {
    try {
      await navigator.clipboard.writeText(text);
      if (key) {
        setCopiedKey(key);
        scheduleTimeout(() => {
          setCopiedKey((prev) => (prev === key ? null : prev));
        }, 1600);
      }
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
    <div ref={pageContainerRef} className="relative flex-1 min-h-0 flex flex-col gap-3">
      <PageHeader
        title="系统状态"
        subtitle="主机运行负载、核心引擎健康度、模块授权生命周期与网络连通诊断"
        actions={
          <div className="flex items-center gap-3">
            <span className="hidden sm:inline-flex items-center gap-1.5 text-[12px] text-slate-500 dark:text-slate-400">
              <Clock className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500" />
              <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200 font-medium">
                v2.5.9
              </span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                ·
              </span>
              <span className="tabular-nums">连续运行 48 天 14 小时</span>
            </span>
            <AegisButton
              variant="default"
              size="default"
              leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
              onClick={handleRefreshMetrics}
            >
              刷新状态
            </AegisButton>
          </div>
        }
      />

      {/* ==================== 第 1 行（8 + 4 栅格）：主视角「实时运行态与核心引擎」 + 「节点硬件规格」 ==================== */}
      <div className="shrink-0 grid grid-cols-1 lg:grid-cols-12 gap-3.5 items-stretch">
        {/* 左 8 列主体焦点：系统运行态与核心引擎 */}
        <section
          aria-label="系统运行态与核心引擎"
          className={`lg:col-span-8 ${FOCAL_SURFACE} overflow-hidden flex flex-col`}
        >
          <div className="px-5 h-10 border-b border-violet-200/60 dark:border-white/[0.08] flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Activity className="w-4 h-4 text-violet-600 dark:text-violet-300 shrink-0" />
              <h2 className="text-[13.5px] font-semibold text-slate-900 dark:text-white font-display">
                实时运行态与核心引擎
              </h2>
            </div>

            <div className="flex items-center gap-2 text-[12px] tabular-nums">
              <span
                className={`inline-flex items-center gap-1.5 font-medium ${
                  onlineServiceCount === 2
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : 'text-amber-600 dark:text-amber-400'
                }`}
              >
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                <span>引擎 {onlineServiceCount} / 2 在线</span>
              </span>
              <span className="hidden sm:inline text-slate-300 dark:text-slate-600" aria-hidden="true">
                ·
              </span>
              <span className="hidden sm:inline text-slate-500 dark:text-slate-400">
                {memoryPercent >= 85 || cpuPercent >= 85 ? '高负载状态' : '计算资源充足'}
              </span>
            </div>
          </div>

          <div className="flex-1 grid grid-cols-1 md:grid-cols-12 divide-y md:divide-y-0 md:divide-x divide-slate-200/75 dark:divide-white/[0.07]">
            {/* 左侧 6 列：双环形仪表盘（内存 + CPU） */}
            <div className="md:col-span-6 px-5 py-3 flex items-center justify-around gap-4">
              <ResourceRingGauge
                percent={memoryPercent}
                title="系统内存"
                detail={`${usedMemoryGb} / 128 GB`}
                statusLabel={memTone.label}
                strokeClass={memTone.stroke}
                statusClass={memTone.textClass}
              />
              <ResourceRingGauge
                percent={cpuPercent}
                title="CPU 使用率"
                detail="16 核 · 负载 1.18"
                statusLabel={cpuTone.label}
                strokeClass={cpuTone.stroke}
                statusClass={cpuTone.textClass}
              />
            </div>

            {/* 右侧 6 列：核心引擎健康与操作 */}
            <div className="md:col-span-6 flex flex-col justify-center divide-y divide-slate-200/70 dark:divide-white/[0.06]">
              {/* NDR 流量服务 */}
              <div className="flex-1 px-5 py-2.5 flex items-center justify-between gap-3 min-w-0">
                <div className="min-w-0 space-y-0.5">
                  <div className="flex items-center gap-2 text-[13px]">
                    <Radar className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300 shrink-0" />
                    <span className="font-semibold text-slate-900 dark:text-white whitespace-nowrap">
                      NDR 流量服务
                    </span>
                    <span
                      className={`inline-flex items-center gap-1 text-[11.5px] font-medium whitespace-nowrap ${
                        ndrChecking
                          ? 'text-violet-600 dark:text-violet-300'
                          : ndrOnline
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : 'text-rose-600 dark:text-rose-400'
                      }`}
                    >
                      {ndrChecking ? (
                        <RefreshCw className="w-3 h-3 animate-spin shrink-0" />
                      ) : ndrOnline ? (
                        <CheckCircle2 className="w-3 h-3 shrink-0" />
                      ) : (
                        <AlertTriangle className="w-3 h-3 shrink-0" />
                      )}
                      <span>{ndrChecking ? '检测中' : ndrOnline ? '在线' : '离线'}</span>
                    </span>
                  </div>
                  <div
                    title={engineConfig.captureInterface}
                    className="font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate"
                  >
                    采集口 {engineConfig.captureInterface.split('|')[0]?.trim()}
                  </div>
                </div>

                <div className="flex items-center gap-2.5 shrink-0">
                  <AegisButton
                    variant="outline"
                    size="table"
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
                  >
                    检查
                  </AegisButton>
                  {onNavigate && (
                    <button
                      type="button"
                      onClick={() => onNavigate('config', 'ndr-config')}
                      className="inline-flex items-center gap-0.5 text-[12px] font-medium text-violet-600 dark:text-violet-300 hover:underline cursor-pointer whitespace-nowrap"
                    >
                      <span>配置</span>
                      <ArrowUpRight className="w-3 h-3" />
                    </button>
                  )}
                </div>
              </div>

              {/* Hawk 扫描服务 */}
              <div className="flex-1 px-5 py-2.5 flex items-center justify-between gap-3 min-w-0">
                <div className="min-w-0 space-y-0.5">
                  <div className="flex items-center gap-2 text-[13px]">
                    <ShieldCheck className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300 shrink-0" />
                    <span className="font-semibold text-slate-900 dark:text-white whitespace-nowrap">
                      Hawk 扫描服务
                    </span>
                    <span
                      className={`inline-flex items-center gap-1 text-[11.5px] font-medium whitespace-nowrap ${
                        hawkChecking
                          ? 'text-violet-600 dark:text-violet-300'
                          : hawkStatus.serviceOnline
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : 'text-rose-600 dark:text-rose-400'
                      }`}
                    >
                      {hawkChecking ? (
                        <RefreshCw className="w-3 h-3 animate-spin shrink-0" />
                      ) : hawkStatus.serviceOnline ? (
                        <CheckCircle2 className="w-3 h-3 shrink-0" />
                      ) : (
                        <AlertTriangle className="w-3 h-3 shrink-0" />
                      )}
                      <span>
                        {hawkChecking ? '检测中' : hawkStatus.serviceOnline ? '在线' : '离线'}
                      </span>
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                    内置漏洞与弱口令扫描引擎
                  </div>
                </div>

                <div className="flex items-center gap-2.5 shrink-0">
                  <AegisButton
                    variant="outline"
                    size="table"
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
                  >
                    检查
                  </AegisButton>
                  {onNavigate && (
                    <button
                      type="button"
                      onClick={() => onNavigate('config', 'hawk-management')}
                      className="inline-flex items-center gap-0.5 text-[12px] font-medium text-violet-600 dark:text-violet-300 hover:underline cursor-pointer whitespace-nowrap"
                    >
                      <span>管理</span>
                      <ArrowUpRight className="w-3 h-3" />
                    </button>
                  )}
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* 右 4 列：节点硬件规格（与左 8 列等高对齐） */}
        <section
          aria-label="节点硬件规格"
          className={`lg:col-span-4 ${CARD_SURFACE} overflow-hidden flex flex-col`}
        >
          <div className="px-5 h-10 border-b border-slate-200/75 dark:border-white/[0.07] flex items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <Server className="w-4 h-4 text-slate-500 dark:text-slate-400 shrink-0" />
              <h2 className="text-[13.5px] font-semibold text-slate-900 dark:text-white font-display">
                节点硬件规格
              </h2>
            </div>
            <span className="text-[11.5px] text-slate-400 dark:text-slate-500">物理整机节点</span>
          </div>

          <dl className="flex-1 px-5 py-1 flex flex-col justify-between divide-y divide-slate-200/65 dark:divide-white/[0.06] text-[12px]">
            <div className="py-1.5 flex items-center justify-between gap-3">
              <dt className="inline-flex items-center gap-2 text-slate-500 dark:text-slate-400">
                <Cpu className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500 shrink-0" />
                <span>处理器</span>
              </dt>
              <dd className="font-semibold text-slate-900 dark:text-white text-right">
                Xeon Gold 16核
              </dd>
            </div>

            <div className="py-1.5 flex items-center justify-between gap-3">
              <dt className="inline-flex items-center gap-2 text-slate-500 dark:text-slate-400">
                <Server className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500 shrink-0" />
                <span>内存配置</span>
              </dt>
              <dd className="font-mono font-semibold tabular-nums text-slate-900 dark:text-white">
                4条 × 32G
              </dd>
            </div>

            <div className="py-1.5 flex items-center justify-between gap-3">
              <dt className="inline-flex items-center gap-2 text-slate-500 dark:text-slate-400">
                <Network className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500 shrink-0" />
                <span>网络接口</span>
              </dt>
              <dd className="font-mono font-semibold tabular-nums text-slate-900 dark:text-white">
                千兆电 × 2 · 万兆光 × 2
              </dd>
            </div>

            <div className="py-1.5 flex items-center justify-between gap-3">
              <dt className="inline-flex items-center gap-2 text-slate-500 dark:text-slate-400">
                <HardDrive className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500 shrink-0" />
                <span>高速缓存盘</span>
              </dt>
              <dd className="font-mono font-semibold tabular-nums text-slate-900 dark:text-white">
                2 × 960G
              </dd>
            </div>

            <div className="py-1.5 flex items-center justify-between gap-3">
              <dt className="inline-flex items-center gap-2 text-slate-500 dark:text-slate-400">
                <HardDrive className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500 shrink-0" />
                <span>冷数据盘</span>
              </dt>
              <dd className="font-mono font-semibold tabular-nums text-slate-900 dark:text-white">
                4 × 8T
              </dd>
            </div>
          </dl>
        </section>
      </div>

      {/* ==================== 第 2 行（12 栅格三等分 4+4+4）：「授权信息」 ==================== */}
      <section aria-label="授权信息" className={`shrink-0 ${CARD_SURFACE} overflow-hidden`}>
        <div className="px-5 h-10 border-b border-slate-200/75 dark:border-white/[0.07] flex items-center justify-between gap-3">
          <div className="flex items-center gap-2 min-w-0">
            <ShieldCheck className="w-4 h-4 text-violet-600 dark:text-violet-300 shrink-0" />
            <h2 className="text-[13.5px] font-semibold text-slate-900 dark:text-white font-display whitespace-nowrap">
              授权信息
            </h2>
            <span className="hidden sm:inline text-slate-300 dark:text-slate-600" aria-hidden="true">
              ·
            </span>
            <span className="hidden sm:inline text-[12px] text-slate-500 dark:text-slate-400 truncate">
              三项许可相互独立，支持按模块单独上传与激活
            </span>
          </div>

          <div className="flex items-center gap-2 text-[12px] font-mono tabular-nums shrink-0">
            <span className="text-emerald-600 dark:text-emerald-400 font-medium">
              {healthyLicenseCount} 项有效
            </span>
            {warningLicenseCount > 0 && (
              <>
                <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">
                  /
                </span>
                <span className="text-amber-600 dark:text-amber-400 font-medium">
                  {warningLicenseCount} 项临期
                </span>
              </>
            )}
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-3 divide-y lg:divide-y-0 lg:divide-x divide-slate-200/75 dark:divide-white/[0.07]">
          {/* 授权列 1：产品整体授权 */}
          <div className={`px-5 py-3 flex flex-col justify-between gap-2.5 ${productState.surfaceTintClass}`}>
            <div className="flex items-start justify-between gap-3 min-h-[36px]">
              <div className="min-w-0 space-y-0.5">
                <div className="flex items-center gap-2">
                  <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white whitespace-nowrap">
                    产品整体授权
                  </h3>
                  <span
                    className={`inline-flex items-center gap-1 text-[11.5px] font-medium whitespace-nowrap ${productState.statusTextClass}`}
                  >
                    {productState.isWarning ? (
                      <AlertTriangle className="w-3 h-3 shrink-0" />
                    ) : (
                      <CheckCircle2 className="w-3 h-3 shrink-0" />
                    )}
                    <span>{productState.label}</span>
                  </span>
                </div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  {productLicense.company} · {productLicense.type}
                </p>
              </div>

              <AegisButton
                variant="outline"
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

            <div className="flex items-baseline justify-between gap-3 min-h-[26px]">
              <div className="flex items-baseline gap-1.5">
                <span className="text-[11.5px] text-slate-400 dark:text-slate-500">剩余</span>
                <span
                  className={`font-mono text-[22px] font-semibold tabular-nums leading-none ${productState.daysTextClass}`}
                >
                  {productRemainDays}
                </span>
                <span className="text-[11.5px] text-slate-500 dark:text-slate-400">天</span>
              </div>
              <span className="font-mono text-[11.5px] tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                至 {productLicense.endAt}
              </span>
            </div>

            <dl className="pt-2 border-t border-slate-200/65 dark:border-white/[0.06] space-y-1.5 text-[11.5px]">
              <div className="flex items-center justify-between gap-3 h-[18px]">
                <dt className="text-slate-400 dark:text-slate-500 shrink-0">有效周期</dt>
                <dd className="font-mono tabular-nums text-slate-700 dark:text-slate-200 whitespace-nowrap">
                  {productLicense.activatedAt} ~ {productLicense.endAt}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3 h-[18px]">
                <dt className="text-slate-400 dark:text-slate-500 shrink-0">设备序列号</dt>
                <dd className="flex items-center gap-1 min-w-0">
                  <span
                    title={productLicense.serial}
                    className="font-mono text-[11px] tabular-nums text-slate-700 dark:text-slate-200 truncate"
                  >
                    {productLicense.serial}
                  </span>
                  <button
                    type="button"
                    title="复制设备序列号"
                    onClick={() => copyText(productLicense.serial, '设备序列号', 'product-serial')}
                    className="p-0.5 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/10 transition-colors cursor-pointer shrink-0"
                  >
                    {copiedKey === 'product-serial' ? (
                      <Check className="w-3 h-3 text-emerald-500" />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                  </button>
                </dd>
              </div>
            </dl>
          </div>

          {/* 授权列 2：mGuard（Agent 授权） */}
          <div className={`px-5 py-3 flex flex-col justify-between gap-2.5 ${mguardState.surfaceTintClass}`}>
            <div className="flex items-start justify-between gap-3 min-h-[36px]">
              <div className="min-w-0 space-y-0.5">
                <div className="flex items-center gap-2">
                  <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white whitespace-nowrap">
                    mGuard（Agent 授权）
                  </h3>
                  <span
                    className={`inline-flex items-center gap-1 text-[11.5px] font-medium whitespace-nowrap ${mguardState.statusTextClass}`}
                  >
                    {mguardState.isWarning ? (
                      <AlertTriangle className="w-3 h-3 shrink-0" />
                    ) : (
                      <CheckCircle2 className="w-3 h-3 shrink-0" />
                    )}
                    <span>{mguardState.label}</span>
                  </span>
                </div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  终端探针许可 · {mguardLicense.type}
                </p>
              </div>

              <AegisButton
                variant="outline"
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

            <div className="flex items-baseline justify-between gap-3 min-h-[26px]">
              <div className="flex items-baseline gap-1.5">
                <span className="text-[11.5px] text-slate-400 dark:text-slate-500">剩余</span>
                <span
                  className={`font-mono text-[22px] font-semibold tabular-nums leading-none ${mguardState.daysTextClass}`}
                >
                  {mguardRemainDays}
                </span>
                <span className="text-[11.5px] text-slate-500 dark:text-slate-400">天</span>
              </div>
              <div className="flex items-baseline gap-1 whitespace-nowrap">
                <span className="text-[11.5px] text-slate-400 dark:text-slate-500">点数上限</span>
                <span className="font-mono text-[13.5px] font-semibold tabular-nums text-slate-900 dark:text-white">
                  {mguardLicense.agentQuota.toLocaleString()}
                </span>
                <span className="text-[11.5px] text-slate-500 dark:text-slate-400">台</span>
              </div>
            </div>

            <dl className="pt-2 border-t border-slate-200/65 dark:border-white/[0.06] space-y-1.5 text-[11.5px]">
              <div className="flex items-center justify-between gap-3 h-[18px]">
                <dt className="text-slate-400 dark:text-slate-500 shrink-0">有效周期</dt>
                <dd className="font-mono tabular-nums text-slate-700 dark:text-slate-200 whitespace-nowrap">
                  {mguardLicense.activatedAt} ~ {mguardLicense.endAt}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3 h-[18px]">
                <dt className="text-slate-400 dark:text-slate-500 shrink-0">纳管范围</dt>
                <dd className="text-slate-700 dark:text-slate-200 truncate">
                  Linux / Windows 主机微隔离探针
                </dd>
              </div>
            </dl>
          </div>

          {/* 授权列 3：Hawk（扫描授权） */}
          <div className={`px-5 py-3 flex flex-col justify-between gap-2.5 ${hawkState.surfaceTintClass}`}>
            <div className="flex items-start justify-between gap-3 min-h-[36px]">
              <div className="min-w-0 space-y-0.5">
                <div className="flex items-center gap-2">
                  <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white whitespace-nowrap">
                    Hawk（扫描授权）
                  </h3>
                  <span
                    className={`inline-flex items-center gap-1 text-[11.5px] font-medium whitespace-nowrap ${hawkState.statusTextClass}`}
                  >
                    {hawkState.isWarning ? (
                      <AlertTriangle className="w-3 h-3 shrink-0" />
                    ) : (
                      <CheckCircle2 className="w-3 h-3 shrink-0" />
                    )}
                    <span>{hawkState.label}</span>
                  </span>
                </div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  漏洞与弱口令扫描引擎 · 授权 ID 激活
                </p>
              </div>

              <AegisButton
                variant={hawkState.isWarning ? 'subtle' : 'outline'}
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

            <div className="flex items-baseline justify-between gap-3 min-h-[26px]">
              <div className="flex items-baseline gap-1.5">
                <span className="text-[11.5px] text-slate-400 dark:text-slate-500">剩余</span>
                <span
                  className={`font-mono text-[22px] font-semibold tabular-nums leading-none ${hawkState.daysTextClass}`}
                >
                  {hawkRemainDays}
                </span>
                <span className="text-[11.5px] text-slate-500 dark:text-slate-400">天</span>
              </div>
              <span
                className={`font-mono text-[11.5px] tabular-nums whitespace-nowrap ${
                  hawkState.isWarning
                    ? 'text-amber-600 dark:text-amber-400 font-medium'
                    : 'text-slate-500 dark:text-slate-400'
                }`}
              >
                至 {hawkStatus.licenseExpire.split(' ')[0]}
              </span>
            </div>

            <dl className="pt-2 border-t border-slate-200/65 dark:border-white/[0.06] space-y-1.5 text-[11.5px]">
              <div className="flex items-center justify-between gap-3 h-[18px]">
                <dt className="text-slate-400 dark:text-slate-500 shrink-0">到期时间</dt>
                <dd className="flex items-center gap-2 min-w-0">
                  <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200 whitespace-nowrap">
                    {hawkStatus.licenseExpire}
                  </span>
                  {onNavigate && (
                    <button
                      type="button"
                      onClick={() => onNavigate('config', 'hawk-management')}
                      className="inline-flex items-center gap-0.5 text-[11px] font-medium text-violet-600 dark:text-violet-300 hover:underline cursor-pointer shrink-0 whitespace-nowrap"
                    >
                      <span>管理</span>
                      <ArrowUpRight className="w-3 h-3" />
                    </button>
                  )}
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3 h-[18px]">
                <dt className="text-slate-400 dark:text-slate-500 shrink-0">授权 ID</dt>
                <dd className="flex items-center gap-1 min-w-0">
                  <span
                    title={hawkStatus.licenseId}
                    className="font-mono text-[11px] tabular-nums text-slate-700 dark:text-slate-200 truncate"
                  >
                    {hawkStatus.licenseId}
                  </span>
                  <button
                    type="button"
                    title="复制 Hawk 授权 ID"
                    onClick={() => copyText(hawkStatus.licenseId, 'Hawk 授权 ID', 'hawk-id')}
                    className="p-0.5 rounded text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/10 transition-colors cursor-pointer shrink-0"
                  >
                    {copiedKey === 'hawk-id' ? (
                      <Check className="w-3 h-3 text-emerald-500" />
                    ) : (
                      <Copy className="w-3 h-3" />
                    )}
                  </button>
                </dd>
              </div>
            </dl>
          </div>
        </div>
      </section>

      {/* ==================== 第 3 行（高度自适应填满剩余视口；支持鼠标移入拖拽自由调整大小） ==================== */}
      <div ref={consoleSlotRef} className="flex-1 min-h-[220px] lg:min-h-0">
        <section
          ref={consoleSectionRef}
          aria-label="网络故障排查"
          style={
            consoleCustomSize
              ? {
                  height: consoleCustomSize.height ? `${consoleCustomSize.height}px` : undefined,
                  width: consoleCustomSize.width ? `${consoleCustomSize.width}px` : undefined,
                }
              : undefined
          }
          className={
            consoleCustomSize
              ? `group/console absolute bottom-0 ${
                  consoleCustomSize.width
                    ? consoleAnchor === 'right'
                      ? 'right-0'
                      : 'left-0'
                    : 'inset-x-0'
                } z-20 rounded-2xl bg-white/97 dark:bg-[#161F33]/96 backdrop-blur-xl border ${
                  isResizingConsole
                    ? 'select-none border-violet-400/90 dark:border-violet-400/60 ring-1 ring-violet-500/35'
                    : 'border-violet-300/80 dark:border-violet-400/35'
                } shadow-[0_-20px_52px_-12px_rgba(15,23,42,0.24)] dark:shadow-[0_-24px_56px_-12px_rgba(2,6,23,0.78)] overflow-hidden flex flex-col ${
                  isResizingConsole ? '' : 'transition-[box-shadow,border-color] duration-200'
                }`
              : `group/console relative h-full ${CARD_SURFACE} hover:border-violet-300/80 dark:hover:border-violet-400/30 overflow-hidden flex flex-col transition-colors duration-200`
          }
        >
          {/* 顶部与左上/右上角拖拽缩放热区 */}
          <div
            onPointerDown={(e) => startConsoleResize(e, 'both-left')}
            onDoubleClick={resetConsoleSize}
            title="拖拽左上角自由调整宽高，双击还原"
            className="absolute top-0 left-0 w-4 h-4 cursor-nwse-resize z-20 touch-none"
          />
          <div
            onPointerDown={(e) => startConsoleResize(e, 'both-right')}
            onDoubleClick={resetConsoleSize}
            title="拖拽右上角自由调整宽高，双击还原"
            className="absolute top-0 right-0 w-4 h-4 cursor-nesw-resize z-20 touch-none"
          />
          <div
            role="separator"
            aria-orientation="horizontal"
            aria-label="上下拖拽调整网络故障排查高度"
            onPointerDown={(e) => startConsoleResize(e, 'height')}
            onDoubleClick={resetConsoleSize}
            title="上下拖拽调整控制台高度，双击还原"
            className="group/grip absolute top-0 inset-x-4 h-2.5 cursor-ns-resize z-20 touch-none flex items-center justify-center"
          >
            <span className="w-10 h-1 rounded-full bg-slate-300/0 group-hover/console:bg-slate-300/90 dark:group-hover/console:bg-slate-600/90 group-hover/grip:!bg-violet-500 dark:group-hover/grip:!bg-violet-400 transition-colors" />
          </div>

          <div className="shrink-0 px-5 h-10 border-b border-slate-200/75 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-violet-600 dark:text-violet-300 shrink-0" />
              <h2 className="text-[13.5px] font-semibold text-slate-900 dark:text-white font-display">
                网络故障排查
              </h2>
              <span className="hidden sm:inline text-[12px] text-slate-400 dark:text-slate-500">
                · 支持 ping (-l) / telnet / clear
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {consoleCustomSize && (
                <span className="hidden md:inline font-mono text-[11px] tabular-nums text-slate-400 dark:text-slate-500 mr-1">
                  {consoleCustomSize.width ? `${consoleCustomSize.width} × ` : ''}
                  {consoleCustomSize.height}px
                </span>
              )}
              <button
                type="button"
                disabled={cmdRunning}
                onClick={() => executeConsoleCommand('ping 10.20.66.200')}
                className="h-6.5 px-2.5 rounded-lg border border-slate-200/90 dark:border-white/[0.1] bg-slate-50/90 dark:bg-white/[0.04] hover:border-violet-400/60 hover:text-violet-700 dark:hover:text-violet-200 text-[11.5px] font-mono text-slate-600 dark:text-slate-300 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
              >
                ping 10.20.66.200
              </button>
              <button
                type="button"
                disabled={cmdRunning}
                onClick={() => executeConsoleCommand('telnet 10.42.0.10 443')}
                className="h-6.5 px-2.5 rounded-lg border border-slate-200/90 dark:border-white/[0.1] bg-slate-50/90 dark:bg-white/[0.04] hover:border-violet-400/60 hover:text-violet-700 dark:hover:text-violet-200 text-[11.5px] font-mono text-slate-600 dark:text-slate-300 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
              >
                telnet 10.42.0.10 443
              </button>
              {consoleEntries.length > 0 && (
                <button
                  type="button"
                  disabled={cmdRunning}
                  onClick={() => setConsoleEntries([])}
                  className="h-6.5 px-2 rounded-lg text-[11.5px] text-slate-500 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-white dark:hover:bg-white/[0.08] inline-flex items-center gap-1 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
                >
                  <Trash2 className="w-3 h-3" />
                  <span>清空</span>
                </button>
              )}
              {consoleCustomSize && (
                <button
                  type="button"
                  onClick={resetConsoleSize}
                  title="还原默认高度（Esc / 双击边缘）"
                  className="h-6.5 px-2.5 rounded-lg border border-violet-300/80 dark:border-violet-400/40 bg-violet-50 dark:bg-violet-500/15 text-violet-700 dark:text-violet-200 text-[11.5px] inline-flex items-center gap-1 transition-colors cursor-pointer whitespace-nowrap"
                >
                  <RotateCcw className="w-3 h-3" />
                  <span>还原</span>
                </button>
              )}
            </div>
          </div>

          {/* 内嵌深色控制台画布 */}
          <div className="flex-1 min-h-0 m-3 rounded-xl bg-[#0F172A] dark:bg-[#0A101E] border border-slate-800/80 dark:border-white/[0.08] flex flex-col overflow-hidden text-slate-200">
            <div
              onPointerDown={(e) => startConsoleResize(e, 'height')}
              onDoubleClick={resetConsoleSize}
              title="上下拖拽调整终端大小，双击还原"
              className="flex-1 min-h-0 overflow-y-auto workspace-scroll px-4 py-3 font-mono text-[12.5px] leading-relaxed tabular-nums space-y-1 cursor-ns-resize select-none"
            >
              {consoleEntries.length === 0 ? (
                <div className="text-slate-400 space-y-1.5 text-[12px]">
                  <p className="text-slate-300 font-sans">常用连通性诊断命令：</p>
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-x-6 gap-y-1">
                    <p>
                      <span className="text-violet-300">ping</span>{' '}
                      <span className="font-sans text-slate-400">
                        主机连通探测（示例：ping -l 128 10.20.66.200）
                      </span>
                    </p>
                    <p>
                      <span className="text-violet-300">telnet</span>{' '}
                      <span className="font-sans text-slate-400">
                        端口连通测试（用法：telnet &lt;host&gt; &lt;port&gt;）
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
                        ? 'pt-1 text-violet-300 font-semibold'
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
              className="shrink-0 px-4 py-2 border-t border-white/[0.08] bg-white/[0.02] flex items-center gap-2.5"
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
          </div>
        </section>
      </div>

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
