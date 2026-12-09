import React, { useEffect, useRef, useState } from 'react';
import {
  CheckCircle2,
  Copy,
  Cpu,
  HardDrive,
  KeyRound,
  Maximize2,
  MemoryStick,
  Minimize2,
  Network,
  Radar,
  RefreshCw,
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
    <div className="relative w-14 h-14 shrink-0 flex items-center justify-center">
      <svg viewBox="0 0 64 64" className="w-14 h-14">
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
          strokeWidth="2.4"
          className="text-violet-500/40 dark:text-violet-400/45"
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
      <span className="absolute font-mono text-[11.5px] font-semibold tabular-nums text-slate-900 dark:text-white">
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
    <div className="relative w-16 h-12 shrink-0 flex items-end justify-center">
      <svg viewBox="0 0 80 48" className="w-16 h-10 overflow-visible">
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

interface SystemStatusViewProps {
  onNavigate?: (primary: PrimaryMenuId, secondary?: SecondaryMenuId) => void;
}

export function SystemStatusView({ onNavigate }: SystemStatusViewProps) {
  const { pushToast } = useAegisToast();
  const { addLog } = useAuditLog();
  const { engineConfig, hawkStatus, updateHawkStatus, setPendingGeneralTab } = useThreatEngine();
  const [ndrChecking, setNdrChecking] = useState(false);
  const [ndrOnline, setNdrOnline] = useState(true);
  const [hawkChecking, setHawkChecking] = useState(false);

  // 系统资源监控（系统内存 + CPU使用率）
  const [memoryPercent, setMemoryPercent] = useState(42);
  const [cpuPercent, setCpuPercent] = useState(25);

  // 授权信息（整机产品授权 + mGuard Agent 授权）
  const [licenseInfo, setLicenseInfo] = useState({
    status: '已激活',
    company: '澜弧科技',
    serial: '4c4c4544-0057-5910-804c-b7c04f374a32',
    type: '正式授权',
    activatedAt: '2026-12-09',
    endAt: '2027-12-31',
    remainDays: 387,
    agentQuota: 1000,
  });
  const [licenseModalOpen, setLicenseModalOpen] = useState(false);
  const [licenseFiles, setLicenseFiles] = useState<AegisUploadFileItem[]>([]);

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
      consoleHeight ?? Math.round(inlineConsoleRef.current?.getBoundingClientRect().height ?? 280);
    setIsResizingConsole(true);

    const onMove = (ev: PointerEvent) => {
      const next = Math.round(Math.max(220, Math.min(760, startHeight + (ev.clientY - startY))));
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
    <div className="space-y-4">
      <PageHeader
        title="系统状态"
        subtitle="平台运行资源、硬件规格、产品与 mGuard 授权及网络排查"
        actions={
          <div className="flex items-center gap-2">
            <AegisButton
              variant="default"
              size="table"
              leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
              onClick={handleRefreshMetrics}
            >
              刷新
            </AegisButton>
            <AegisButton
              variant="primary"
              size="table"
              leftIcon={<KeyRound className="w-3.5 h-3.5" />}
              onClick={() => setLicenseModalOpen(true)}
            >
              更新授权
            </AegisButton>
          </div>
        }
      />

      {/* 首屏非对称 5:7 双栏工作台 */}
      <div
        className={`grid grid-cols-1 xl:grid-cols-12 gap-4 ${
          consoleHeight !== null ? 'items-start' : 'items-stretch'
        }`}
      >
        {/* ==================== 左栏（5列）：系统资源监控（内存 + CPU） + 授权信息 ==================== */}
        <div className="xl:col-span-5 flex flex-col gap-4">
          {/* 系统资源监控：统一双格监控卡 */}
          <section className={`${CARD_SURFACE} overflow-hidden`}>
            <div className="px-5 py-3 border-b border-slate-200/75 dark:border-white/[0.07] flex items-center justify-between">
              <h2 className="text-[14px] font-semibold text-slate-900 dark:text-white font-display">
                系统资源监控
              </h2>
              <span className="text-[11.5px] text-slate-400 dark:text-slate-500">实时采集</span>
            </div>

            <div className="grid grid-cols-2 divide-x divide-slate-200/75 dark:divide-white/[0.07]">
              <div className="px-5 py-4 flex items-center justify-between gap-3">
                <div className="space-y-1 min-w-0">
                  <div className="text-[12px] text-slate-500 dark:text-slate-400">系统内存</div>
                  <div className="font-mono text-[22px] font-semibold tabular-nums text-slate-900 dark:text-white leading-none">
                    {memoryPercent}%
                  </div>
                  <div className="text-[11px] text-slate-400 dark:text-slate-500">已用内存</div>
                </div>
                <MemoryGauge percent={memoryPercent} />
              </div>

              <div className="px-5 py-4 flex items-center justify-between gap-3">
                <div className="space-y-1 min-w-0">
                  <div className="text-[12px] text-slate-500 dark:text-slate-400">CPU 使用率</div>
                  <div className="font-mono text-[22px] font-semibold tabular-nums text-slate-900 dark:text-white leading-none">
                    {cpuPercent}%
                  </div>
                  <div className="text-[11px] text-slate-400 dark:text-slate-500">运行平稳</div>
                </div>
                <CpuGauge percent={cpuPercent} />
              </div>
            </div>
          </section>

          {/* 授权信息卡 */}
          <section className={`${CARD_SURFACE} overflow-hidden flex-1 flex flex-col`}>
            <div className="px-5 py-3.5 border-b border-slate-200/75 dark:border-white/[0.07] flex items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-violet-600 dark:text-violet-300 shrink-0" />
                <h2 className="text-[14.5px] font-semibold text-slate-900 dark:text-white font-display">
                  授权信息
                </h2>
              </div>
              <AegisButton
                variant="default"
                size="table"
                leftIcon={<Upload className="w-3.5 h-3.5" />}
                onClick={() => setLicenseModalOpen(true)}
              >
                上传授权
              </AegisButton>
            </div>

            {/* 三重授权核心状态条：产品整体授权 + mGuard + Hawk */}
            <div className="border-b border-emerald-200/70 dark:border-emerald-500/20 bg-emerald-50/70 dark:bg-emerald-500/[0.08]">
              <div className="grid grid-cols-2 divide-x divide-emerald-200/70 dark:divide-emerald-500/20">
                <div className="px-5 py-3 space-y-0.5">
                  <div className="text-[11.5px] text-slate-500 dark:text-slate-400">
                    产品整体授权
                  </div>
                  <div className="flex items-center gap-1.5 text-[13px] font-semibold text-emerald-700 dark:text-emerald-300">
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                    <span>{licenseInfo.status}</span>
                    <span className="font-mono text-[11.5px] font-normal tabular-nums text-slate-600 dark:text-slate-300">
                      · 剩 {licenseInfo.remainDays} 天
                    </span>
                  </div>
                </div>

                <div className="px-5 py-3 space-y-0.5">
                  <div className="text-[11.5px] text-slate-500 dark:text-slate-400">
                    mGuard（Agent 授权）
                  </div>
                  <div className="flex items-center gap-1.5 text-[13px] font-semibold text-emerald-700 dark:text-emerald-300">
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                    <span>激活</span>
                    <span className="font-mono text-[11.5px] font-normal tabular-nums text-slate-600 dark:text-slate-300">
                      · {licenseInfo.agentQuota} 上限
                    </span>
                  </div>
                </div>
              </div>

              <div className="px-5 py-2.5 border-t border-emerald-200/60 dark:border-emerald-500/20 flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-[12.5px]">
                  <span className="text-slate-500 dark:text-slate-400">Hawk（扫描授权）</span>
                  <span className="inline-flex items-center gap-1 font-semibold text-emerald-700 dark:text-emerald-300">
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                    <span>{hawkStatus.licenseValid ? '有效' : '未激活'}</span>
                  </span>
                </div>
                <div className="flex items-center gap-2.5">
                  <span className="font-mono text-[11.5px] tabular-nums text-slate-600 dark:text-slate-300">
                    到期 {hawkStatus.licenseExpire}
                  </span>
                  {onNavigate && (
                    <button
                      type="button"
                      onClick={() => {
                        setPendingGeneralTab('hawk-maintenance');
                        onNavigate('config', 'general-config');
                      }}
                      className="text-[11.5px] font-medium text-violet-600 dark:text-violet-300 hover:underline cursor-pointer"
                    >
                      管理
                    </button>
                  )}
                </div>
              </div>
            </div>

            {/* 授权明细键值对 */}
            <div className="divide-y divide-slate-200/65 dark:divide-white/[0.06] flex-1">
              <div className="px-5 py-2.5 flex items-center justify-between gap-4">
                <span className="text-[12.5px] text-slate-500 dark:text-slate-400">企业名称</span>
                <span className="text-[13px] font-medium text-slate-900 dark:text-white text-right">
                  {licenseInfo.company}
                </span>
              </div>

              <div className="px-5 py-2.5 flex items-center justify-between gap-3">
                <span className="text-[12.5px] text-slate-500 dark:text-slate-400 shrink-0">
                  设备序列号
                </span>
                <div className="flex items-center gap-2 min-w-0">
                  <span className="font-mono text-[12px] tabular-nums text-slate-800 dark:text-slate-200 truncate">
                    {licenseInfo.serial}
                  </span>
                  <button
                    type="button"
                    title="复制设备序列号"
                    onClick={() => copyText(licenseInfo.serial, '设备序列号')}
                    className="p-1.5 rounded-lg text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/10 transition-colors cursor-pointer shrink-0"
                  >
                    <Copy className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>

              <div className="px-5 py-2.5 flex items-center justify-between gap-3">
                <span className="text-[12.5px] text-slate-500 dark:text-slate-400 shrink-0">
                  Hawk 授权 ID
                </span>
                <div className="flex items-center gap-2 min-w-0">
                  <span className="font-mono text-[12px] tabular-nums text-slate-800 dark:text-slate-200 truncate">
                    {hawkStatus.licenseId}
                  </span>
                  <button
                    type="button"
                    title="复制 Hawk 授权 ID"
                    onClick={() => copyText(hawkStatus.licenseId, 'Hawk 授权 ID')}
                    className="p-1.5 rounded-lg text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 hover:bg-violet-500/10 transition-colors cursor-pointer shrink-0"
                  >
                    <Copy className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>

              <div className="px-5 py-2.5 flex items-center justify-between gap-4">
                <span className="text-[12.5px] text-slate-500 dark:text-slate-400">授权类型</span>
                <span className="text-[13px] text-slate-900 dark:text-white">
                  {licenseInfo.type}
                </span>
              </div>

              <div className="px-5 py-2.5 flex items-center justify-between gap-4">
                <span className="text-[12.5px] text-slate-500 dark:text-slate-400">激活时间</span>
                <span className="font-mono text-[13px] tabular-nums text-slate-900 dark:text-white">
                  {licenseInfo.activatedAt}
                </span>
              </div>

              <div className="px-5 py-2.5 flex items-center justify-between gap-4">
                <span className="text-[12.5px] text-slate-500 dark:text-slate-400">到期时间</span>
                <span className="font-mono text-[13px] tabular-nums text-slate-900 dark:text-white">
                  {licenseInfo.endAt}
                </span>
              </div>
            </div>
          </section>
        </div>

        {/* ==================== 右栏（7列）：系统信息（平台+硬件三大组） + 故障排查深色诊断终端 ==================== */}
        <div className="xl:col-span-7 flex flex-col gap-4">
          {/* 系统信息与硬件配置卡 */}
          <section className={`${CARD_SURFACE} overflow-hidden`}>
            {/* 头部：系统名称与版本直接融入标题栏，清爽利落 */}
            <div className="px-5 py-3.5 border-b border-slate-200/75 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                <h2 className="text-[14.5px] font-semibold text-slate-900 dark:text-white font-display">
                  系统信息
                </h2>
                <span className="text-slate-300 dark:text-slate-600">·</span>
                <span className="text-[13px] font-medium text-slate-800 dark:text-slate-100">
                  风险治理平台
                </span>
              </div>
              <span className="font-mono text-[12.5px] tabular-nums text-slate-500 dark:text-slate-400">
                系统版本 v2.5.9
              </span>
            </div>

            {/* 三分组硬件规格区：计算单元 / 网口配置 / 硬盘分层 */}
            <div className="grid grid-cols-1 md:grid-cols-3 divide-y md:divide-y-0 md:divide-x divide-slate-200/70 dark:divide-white/[0.07]">
              {/* 组 1：计算单元 */}
              <div className="p-4 space-y-3">
                <div className="flex items-center gap-1.5 text-[12px] font-semibold text-slate-500 dark:text-slate-400">
                  <Cpu className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300" />
                  <span>计算与内存</span>
                </div>
                <div className="space-y-2.5">
                  <div>
                    <div className="text-[11.5px] text-slate-400 dark:text-slate-500">CPU</div>
                    <div className="mt-0.5 text-[13.5px] font-semibold text-slate-900 dark:text-white">
                      Intel Xeon Gold 16核
                    </div>
                  </div>
                  <div className="pt-2 border-t border-slate-200/60 dark:border-white/[0.06] flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1 text-[12px] text-slate-500 dark:text-slate-400">
                      <MemoryStick className="w-3 h-3" />
                      <span>内存</span>
                    </span>
                    <span className="font-mono text-[13px] font-semibold tabular-nums text-slate-900 dark:text-white">
                      4条*32G
                    </span>
                  </div>
                </div>
              </div>

              {/* 组 2：网络接口 */}
              <div className="p-4 space-y-3">
                <div className="flex items-center gap-1.5 text-[12px] font-semibold text-slate-500 dark:text-slate-400">
                  <Network className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300" />
                  <span>网口配置</span>
                </div>
                <div className="space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[12.5px] text-slate-600 dark:text-slate-300">
                      千兆电口
                    </span>
                    <span className="font-mono text-[15px] font-semibold tabular-nums text-slate-900 dark:text-white">
                      2 <span className="text-[11px] font-normal text-slate-400">个</span>
                    </span>
                  </div>
                  <div className="pt-2 border-t border-slate-200/60 dark:border-white/[0.06] flex items-center justify-between gap-2">
                    <span className="text-[12.5px] text-slate-600 dark:text-slate-300">
                      万兆光口
                    </span>
                    <span className="font-mono text-[15px] font-semibold tabular-nums text-slate-900 dark:text-white">
                      2 <span className="text-[11px] font-normal text-slate-400">个</span>
                    </span>
                  </div>
                </div>
              </div>

              {/* 组 3：存储硬盘 */}
              <div className="p-4 space-y-3">
                <div className="flex items-center gap-1.5 text-[12px] font-semibold text-slate-500 dark:text-slate-400">
                  <HardDrive className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300" />
                  <span>硬盘配置</span>
                </div>
                <div className="space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[12.5px] text-slate-600 dark:text-slate-300">
                      高速缓存盘
                    </span>
                    <span className="font-mono text-[13.5px] font-semibold tabular-nums text-slate-900 dark:text-white">
                      2*960G
                    </span>
                  </div>
                  <div className="pt-2 border-t border-slate-200/60 dark:border-white/[0.06] flex items-center justify-between gap-2">
                    <span className="text-[12.5px] text-slate-600 dark:text-slate-300">
                      冷数据盘
                    </span>
                    <span className="font-mono text-[13.5px] font-semibold tabular-nums text-slate-900 dark:text-white">
                      4*8T
                    </span>
                  </div>
                </div>
              </div>
            </div>

            {/* 核心引擎服务在线状态条（NDR 流量服务 + Hawk 扫描服务） */}
            <div className="border-t border-slate-200/70 dark:border-white/[0.07] bg-slate-50/55 dark:bg-white/[0.02] divide-y divide-slate-200/60 dark:divide-white/[0.06]">
              <div className="px-5 py-2.5 flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2.5 text-[12.5px]">
                  <Radar className="w-4 h-4 text-violet-600 dark:text-violet-300 shrink-0" />
                  <span className="font-medium text-slate-800 dark:text-slate-100">
                    NDR 流量服务
                  </span>
                  <span
                    className={`inline-flex items-center gap-1.5 font-semibold ${
                      ndrChecking
                        ? 'text-violet-600 dark:text-violet-300'
                        : ndrOnline
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : 'text-rose-600 dark:text-rose-400'
                    }`}
                  >
                    <span
                      className={`w-2 h-2 rounded-full ${
                        ndrChecking
                          ? 'bg-violet-500 animate-pulse'
                          : ndrOnline
                            ? 'bg-emerald-500'
                            : 'bg-rose-500'
                      }`}
                    />
                    <span>{ndrChecking ? '检测中...' : ndrOnline ? '在线' : '离线'}</span>
                  </span>
                  <span className="text-slate-400 dark:text-slate-500 font-mono text-[11.5px]">
                    · 采集口 {engineConfig.captureInterface}
                  </span>
                </div>

                <div className="flex items-center gap-3">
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
                          description: `旁路采集口 ${engineConfig.captureInterface} 状态正常`,
                        });
                      }, 420);
                    }}
                    className="text-[12px] font-medium text-slate-600 dark:text-slate-300 hover:text-violet-600 dark:hover:text-violet-300 transition-colors cursor-pointer disabled:opacity-50"
                  >
                    检查状态
                  </button>
                  {onNavigate && (
                    <button
                      type="button"
                      onClick={() => onNavigate('config', 'ndr-config')}
                      className="text-[12px] font-medium text-violet-600 dark:text-violet-300 hover:underline cursor-pointer"
                    >
                      NDR 配置
                    </button>
                  )}
                </div>
              </div>

              <div className="px-5 py-2.5 flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-2.5 text-[12.5px]">
                  <ShieldCheck className="w-4 h-4 text-violet-600 dark:text-violet-300 shrink-0" />
                  <span className="font-medium text-slate-800 dark:text-slate-100">
                    Hawk 扫描服务
                  </span>
                  <span
                    className={`inline-flex items-center gap-1.5 font-semibold ${
                      hawkChecking
                        ? 'text-violet-600 dark:text-violet-300'
                        : hawkStatus.serviceOnline
                          ? 'text-emerald-600 dark:text-emerald-400'
                          : 'text-rose-600 dark:text-rose-400'
                    }`}
                  >
                    <span
                      className={`w-2 h-2 rounded-full ${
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
                  <span className="text-slate-400 dark:text-slate-500 font-mono text-[11.5px] tabular-nums">
                    · 授权至 {hawkStatus.licenseExpire}
                  </span>
                </div>

                <div className="flex items-center gap-3">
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
                          description: `授权到期时间 ${hawkStatus.licenseExpire}`,
                        });
                      }, 420);
                    }}
                    className="text-[12px] font-medium text-slate-600 dark:text-slate-300 hover:text-violet-600 dark:hover:text-violet-300 transition-colors cursor-pointer disabled:opacity-50"
                  >
                    检查状态
                  </button>
                  {onNavigate && (
                    <button
                      type="button"
                      onClick={() => {
                        setPendingGeneralTab('hawk-maintenance');
                        onNavigate('config', 'general-config');
                      }}
                      className="text-[12px] font-medium text-violet-600 dark:text-violet-300 hover:underline cursor-pointer"
                    >
                      Hawk 维护
                    </button>
                  )}
                </div>
              </div>
            </div>
          </section>

          {/* 故障排查：高对比沉浸式诊断控制台（支持拖拉放大与独立大窗） */}
          <section
            ref={inlineConsoleRef}
            style={consoleHeight !== null ? { height: `${consoleHeight}px` } : undefined}
            className={`relative rounded-2xl bg-[#111827] dark:bg-[#0B111E] border border-slate-800/90 dark:border-white/[0.1] shadow-[0_12px_28px_-14px_rgba(15,23,42,0.45)] overflow-hidden flex flex-col text-slate-200 ${
              consoleHeight !== null ? 'flex-none' : 'flex-1 min-h-[260px]'
            } ${isResizingConsole ? 'select-none ring-1 ring-violet-400/50' : ''}`}
          >
            <div className="px-5 py-3 border-b border-white/[0.08] bg-white/[0.02] flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 text-violet-400 shrink-0" />
                <h2 className="text-[13.5px] font-semibold text-white font-display">故障排查</h2>
                <span className="hidden sm:inline text-[11.5px] text-slate-400">
                  · ping（支持 -l） / telnet &lt;host&gt; &lt;port&gt;
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <button
                  type="button"
                  disabled={cmdRunning}
                  onClick={() => executeConsoleCommand('ping 10.20.66.200')}
                  className="h-6 px-2 rounded-md border border-white/12 bg-white/[0.05] hover:bg-violet-500/20 hover:border-violet-400/40 text-[11px] font-mono text-slate-300 transition-colors cursor-pointer disabled:opacity-50"
                >
                  ping 10.20.66.200
                </button>
                <button
                  type="button"
                  disabled={cmdRunning}
                  onClick={() => executeConsoleCommand('telnet 10.42.0.10 443')}
                  className="h-6 px-2 rounded-md border border-white/12 bg-white/[0.05] hover:bg-violet-500/20 hover:border-violet-400/40 text-[11px] font-mono text-slate-300 transition-colors cursor-pointer disabled:opacity-50"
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
                  onClick={() => setConsoleExpanded(true)}
                  title="放大诊断终端（支持宽高自由拖拉）"
                  className="h-6 px-2 rounded-md border border-white/12 bg-white/[0.05] hover:bg-violet-500/20 hover:border-violet-400/40 text-[11px] text-slate-300 inline-flex items-center gap-1 transition-colors cursor-pointer"
                >
                  <Maximize2 className="w-3 h-3" />
                  <span>放大</span>
                </button>
              </div>
            </div>

            <div className="flex-1 min-h-[140px] overflow-y-auto workspace-scroll px-5 py-3.5 font-mono text-[12.5px] leading-relaxed tabular-nums space-y-1">
              {consoleEntries.length === 0 ? (
                <div className="text-slate-400 space-y-1.5 text-[12px]">
                  <p className="text-slate-300">控制台支持的命令：</p>
                  <p>
                    <span className="text-violet-300">ping</span>{' '}
                    <span className="font-sans text-slate-400">
                      测试主机地址连通，支持参数 -l（示例：ping -l 128 10.20.66.200）
                    </span>
                  </p>
                  <p>
                    <span className="text-violet-300">telnet</span>{' '}
                    <span className="font-sans text-slate-400">
                      测试端口连通性，用法：telnet &lt;host&gt; &lt;port&gt;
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
                placeholder="Type and Execute commands here"
                className="flex-1 bg-transparent text-[13px] font-mono text-white placeholder:text-slate-500 focus:outline-none disabled:opacity-60"
              />
              <button
                type="submit"
                disabled={cmdRunning || !cmdInput.trim()}
                className="h-7 px-3 rounded-lg bg-violet-600 hover:bg-violet-500 disabled:bg-white/[0.08] disabled:text-slate-500 text-white text-[12px] font-medium transition-colors cursor-pointer"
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
      </div>

      {/* 故障排查放大浮窗（支持右下角拖拉任意宽高缩放） */}
      {consoleExpanded && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/50 backdrop-blur-xs p-4"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) setConsoleExpanded(false);
          }}
        >
          <section
            style={{ width: `${expandedSize.width}px`, height: `${expandedSize.height}px` }}
            className={`relative max-w-[calc(100vw-2rem)] max-h-[calc(100vh-2rem)] rounded-2xl bg-[#111827] dark:bg-[#0B111E] border border-violet-500/35 shadow-[0_24px_64px_-12px_rgba(2,6,23,0.75)] overflow-hidden flex flex-col text-slate-200 ${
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
                  <p className="text-slate-300">控制台支持的命令：</p>
                  <p>
                    <span className="text-violet-300">ping</span>{' '}
                    <span className="font-sans text-slate-400">
                      测试主机地址连通，支持参数 -l（示例：ping -l 128 10.20.66.200）
                    </span>
                  </p>
                  <p>
                    <span className="text-violet-300">telnet</span>{' '}
                    <span className="font-sans text-slate-400">
                      测试端口连通性，用法：telnet &lt;host&gt; &lt;port&gt;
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
                placeholder="Type and Execute commands here"
                className="flex-1 bg-transparent text-[13px] font-mono text-white placeholder:text-slate-500 focus:outline-none disabled:opacity-60"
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
        </div>
      )}

      {/* 更新授权弹窗 */}
      <AegisModal
        open={licenseModalOpen}
        onClose={() => setLicenseModalOpen(false)}
        size="standard"
        title="更新授权"
        subtitle="上传授权文件以同步刷新产品整机授权与 mGuard（Agent 授权）"
        footer={
          <>
            <AegisButton variant="default" onClick={() => setLicenseModalOpen(false)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              leftIcon={<Upload className="w-3.5 h-3.5" />}
              onClick={() => {
                setLicenseInfo((prev) => ({
                  ...prev,
                  remainDays: 730,
                  agentQuota: 1500,
                  activatedAt: '2026-12-09',
                  endAt: '2028-12-08',
                }));
                setLicenseModalOpen(false);
                setLicenseFiles([]);
                addLog({
                  module: '系统状态',
                  action: '更新系统授权',
                  target: licenseInfo.serial,
                  highSensitivity: true,
                  detail: '上传新授权文件，产品授权与 mGuard（1,500 Agent 上限）已生效',
                });
                pushToast({
                  tone: 'success',
                  title: '授权已更新',
                  description: '产品授权与 mGuard（1,500 Agent 上限）已生效。',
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
          hint="支持拖拽或点击选择授权文件"
          files={licenseFiles}
          onAddFiles={(list) => {
            if (!list?.length) return;
            const file = list[0];
            setLicenseFiles([
              {
                id: `lic-${Date.now()}`,
                name: file.name,
                size: `${Math.max(1, Math.round(file.size / 1024))} KB`,
                progress: 100,
                status: 'done',
              },
            ]);
          }}
          onRemoveFile={(id) => setLicenseFiles((prev) => prev.filter((f) => f.id !== id))}
        />
      </AegisModal>
    </div>
  );
}
