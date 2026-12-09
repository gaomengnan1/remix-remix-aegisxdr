import React from 'react';
import {
  Clock,
  Columns2,
  Crosshair,
  Hand,
  KeyRound,
  LayoutGrid,
  Loader2,
  PanelLeft,
  Radar,
  ShieldAlert,
  Table2,
} from 'lucide-react';
import {
  ScanScheduleMode,
  ScanSubTaskRecord,
  ScanTabType,
  ScanTaskRecord,
  ScanTaskStatus,
  ScanVulnBreakdown,
} from '../../../types/aegis';

export type ScanLayoutVariant = 'table' | 'sidebar' | 'split' | 'cards';

export interface ScanCategoryMeta {
  id: ScanTabType;
  label: string;
  createTitle: string;
  emptyTitle: string;
  emptyDesc: string;
  icon: React.ComponentType<{ className?: string }>;
}

export const SCAN_CATEGORIES: ScanCategoryMeta[] = [
  {
    id: 'asset',
    label: '资产扫描',
    createTitle: '新建资产扫描',
    emptyTitle: '暂无资产扫描任务',
    emptyDesc: '尚未配置网段资产扫描任务，新建后可启动子任务探测目标网段存活主机。',
    icon: Radar,
  },
  {
    id: 'vuln',
    label: '漏洞扫描',
    createTitle: '新建漏洞扫描',
    emptyTitle: '暂无漏洞扫描任务',
    emptyDesc: '当前分类下尚未创建漏洞扫描任务，点击下方按钮即可新建配置并启动扫描子任务。',
    icon: ShieldAlert,
  },
  {
    id: 'critical_vuln',
    label: '关键漏洞扫描',
    createTitle: '新建关键漏洞扫描',
    emptyTitle: '暂无关键漏洞扫描任务',
    emptyDesc: '尚未创建关键漏洞专项扫描任务，新建或由漏洞情报盲区补扫下发后将在此展示。',
    icon: Crosshair,
  },
  {
    id: 'weakpass',
    label: '弱口令扫描',
    createTitle: '新建弱口令扫描',
    emptyTitle: '暂无弱口令扫描任务',
    emptyDesc: '暂未创建弱口令扫描任务，点击下方按钮可新建并下发扫描子任务。',
    icon: KeyRound,
  },
];

export const LAYOUT_OPTIONS: {
  id: ScanLayoutVariant;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}[] = [
  { id: 'table', label: '标准表格', icon: Table2 },
  { id: 'sidebar', label: '左侧分类', icon: PanelLeft },
  { id: 'split', label: '左右分栏', icon: Columns2 },
  { id: 'cards', label: '任务卡片', icon: LayoutGrid },
];

export const DEFAULT_PORT_LIST = [
  1, 3, 4, 6, 7, 9, 13, 17, 19, 20, 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
  1433, 1521, 3306, 3389, 5432, 6379, 8080, 8443, 9200,
];

export const VULN_SEVERITY_META = [
  { key: 'critical' as const, label: '严重', color: '#dc2626' },
  { key: 'high' as const, label: '高危', color: '#ea580c' },
  { key: 'medium' as const, label: '中危', color: '#d97706' },
  { key: 'low' as const, label: '低危', color: '#2563eb' },
  { key: 'info' as const, label: '信息', color: '#64748b' },
];

export function formatDateTime(date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(
    date.getHours()
  )}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

/** 列表「状态」列由该任务下的子任务实时派生：有运行中子任务 -> 进行中；否则取最新一条子任务状态；无子任务 -> 未启动 */
export function deriveTaskStatus(subTasks: ScanSubTaskRecord[]): ScanTaskStatus {
  if (!subTasks || subTasks.length === 0) return 'idle';
  if (subTasks.some((s) => s.status === 'running')) return 'running';
  return subTasks[0].status;
}

export type VulnLevelKey = keyof ScanVulnBreakdown;

export interface SubTaskHostResultRow {
  ip: string;
  openPorts: number[];
  lastExecutedAt: string;
}

export interface SubTaskVulnResultRow {
  id: string;
  level: VulnLevelKey;
  levelLabel: string;
  levelColor: string;
  title: string;
  targetIp: string;
  port: number;
  createdAt: string;
}

const VULN_RESULT_TEMPLATES: Record<VulnLevelKey, string[]> = {
  critical: [
    '远程代码执行高危漏洞（未授权命令注入）',
    '核心中间件反序列化远程代码执行漏洞',
    '弱口令 / 默认管理凭证直接登录风险',
  ],
  high: [
    '权限绕过导致未授权接口访问漏洞',
    'SQL 注入漏洞（参数未做预编译校验）',
    '任意文件读取与路径穿越漏洞',
    '组件已知历史高危漏洞（建议升级版本）',
  ],
  medium: [
    'TLS 1.0/1.1 弱加密套件协议支持',
    '目录遍历与敏感配置文件暴露风险',
    'HTTP 安全响应头缺失（CSP / HSTS）',
    '跨站脚本攻击（反射型 XSS）风险',
  ],
  low: [
    '服务器版本 Banner 信息泄露',
    'Cookie 未设置 HttpOnly / Secure 属性',
    'ICMP Timestamp 响应信息暴露',
  ],
  info: [
    '开放管理端口服务指纹识别提示',
    'HTTP OPTIONS 方法启用提示',
  ],
};

function extractSubnetPrefix(targetAsset: string): string {
  const match = targetAsset.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3})\./);
  return match ? match[1] : '10.60.66';
}

export function buildAssetResultRows(
  task: ScanTaskRecord,
  sub: ScanSubTaskRecord
): SubTaskHostResultRow[] {
  const total = sub.aliveHosts ?? 0;
  if (total <= 0) return [];
  const prefix = extractSubnetPrefix(task.targetAssets[0] ?? task.target);
  const portsPool = task.targetPorts.length > 0 ? task.targetPorts : [22, 80, 443, 3306, 8080];
  const sampleCount = Math.min(total, 12);
  const seed = sub.id.split('').reduce((acc, ch) => acc + ch.charCodeAt(0), 0);

  return Array.from({ length: sampleCount }, (_, i) => {
    const hostOctet = ((i + 1) * 7 + (seed % 11)) % 250 + 1;
    const portCountForHost = Math.min(portsPool.length, 2 + ((i + seed) % 4));
    const openPorts: number[] = [];
    for (let p = 0; p < portCountForHost; p++) {
      const candidate = portsPool[(i * 3 + p * 5 + seed) % portsPool.length];
      if (!openPorts.includes(candidate)) openPorts.push(candidate);
    }
    openPorts.sort((a, b) => a - b);
    return {
      ip: `${prefix}.${hostOctet}`,
      openPorts,
      lastExecutedAt: sub.lastExecutedAt ?? sub.createdAt,
    };
  });
}

export function buildVulnResultRows(
  task: ScanTaskRecord,
  sub: ScanSubTaskRecord
): SubTaskVulnResultRow[] {
  const breakdown = sub.vulnBreakdown;
  if (!breakdown) return [];
  const prefix = extractSubnetPrefix(task.targetAssets[0] ?? task.target);
  const portsPool = task.targetPorts.length > 0 ? task.targetPorts : [22, 80, 443, 3306, 8080];
  const rows: SubTaskVulnResultRow[] = [];
  let seq = 0;

  VULN_SEVERITY_META.forEach((meta) => {
    const count = breakdown[meta.key] ?? 0;
    const templates = VULN_RESULT_TEMPLATES[meta.key];
    for (let i = 0; i < count; i++) {
      seq += 1;
      const hostOctet = ((seq * 11 + 5) % 240) + 2;
      const port = portsPool[(seq * 3 + i) % portsPool.length];
      rows.push({
        id: `${sub.id}-v-${seq}`,
        level: meta.key,
        levelLabel: meta.label,
        levelColor: meta.color,
        title: templates[i % templates.length],
        targetIp: `${prefix}.${hostOctet}`,
        port,
        createdAt: sub.createdAt,
      });
    }
  });

  return rows;
}

export function ScheduleModeText({
  mode,
  summary,
}: {
  mode: ScanScheduleMode;
  summary?: string;
}) {
  const isManual = mode === 'manual';
  const label = mode === 'periodic' ? '周期' : mode === 'scheduled' ? '定时' : '手动';
  return (
    <span
      title={summary}
      className={`inline-flex items-center gap-1.5 text-[12px] whitespace-nowrap ${
        !isManual
          ? 'text-[var(--c-primary-light)] font-medium'
          : 'text-[var(--c-text-secondary)] font-normal'
      }`}
    >
      {!isManual ? (
        <Clock className="w-3.5 h-3.5 shrink-0 opacity-85" />
      ) : (
        <Hand className="w-3.5 h-3.5 shrink-0 opacity-65" />
      )}
      <span>{label}</span>
    </span>
  );
}

export function SubTaskStatusIndicator({
  status,
  progress,
}: {
  status: ScanTaskStatus;
  progress?: number;
}) {
  if (status === 'running') {
    return (
      <span className="inline-flex items-center gap-1.5 text-[12.5px] font-medium text-[var(--c-primary-light)] whitespace-nowrap">
        <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0" />
        <span>进行中</span>
        {typeof progress === 'number' && (
          <span className="font-mono text-[11.5px] tabular-nums opacity-90">{progress}%</span>
        )}
      </span>
    );
  }
  if (status === 'completed') {
    return (
      <span
        className="inline-flex items-center gap-1.5 text-[12.5px] font-medium whitespace-nowrap"
        style={{ color: 'var(--rs-status-fixed)' }}
      >
        <span
          className="w-1.5 h-1.5 rounded-full shrink-0"
          style={{ backgroundColor: 'var(--rs-status-fixed)' }}
        />
        <span>已完成</span>
      </span>
    );
  }
  if (status === 'failed') {
    return (
      <span
        className="inline-flex items-center gap-1.5 text-[12.5px] font-medium whitespace-nowrap"
        style={{ color: 'var(--rs-status-unfixed)' }}
      >
        <span
          className="w-1.5 h-1.5 rounded-full shrink-0"
          style={{ backgroundColor: 'var(--rs-status-unfixed)' }}
        />
        <span>失败</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-[12.5px] font-normal text-[var(--c-text-muted)] whitespace-nowrap">
      <span className="w-1.5 h-1.5 rounded-full shrink-0 bg-[var(--c-text-muted)] opacity-50" />
      <span>未启动</span>
    </span>
  );
}

export function SubTaskProgressRing({
  progress,
  status,
}: {
  progress: number;
  status: Exclude<ScanTaskStatus, 'idle'>;
}) {
  const clamped = Math.max(0, Math.min(100, Math.round(progress)));
  const size = 34;
  const strokeWidth = 2.75;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const dashOffset = circumference * (1 - clamped / 100);
  const strokeColor =
    status === 'failed'
      ? 'var(--rs-status-unfixed)'
      : status === 'completed'
        ? 'var(--rs-status-fixed)'
        : 'var(--c-primary)';

  return (
    <div
      className="relative inline-flex items-center justify-center shrink-0"
      style={{ width: size, height: size }}
      title={`任务进度 ${clamped}%`}
    >
      <svg width={size} height={size} className="-rotate-90">
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="var(--c-border)"
          strokeWidth={strokeWidth}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          className="transition-all duration-300"
        />
      </svg>
      <span className="absolute inset-0 flex items-center justify-center font-mono text-[9.5px] font-semibold tabular-nums text-[var(--c-text-secondary)]">
        {clamped}%
      </span>
    </div>
  );
}

export function VulnBreakdownDots({
  breakdown,
  showLabels = false,
}: {
  breakdown?: ScanVulnBreakdown;
  showLabels?: boolean;
}) {
  const data = breakdown ?? { critical: 0, high: 0, medium: 0, low: 0, info: 0 };

  return (
    <div
      className={`inline-flex flex-wrap items-center font-mono text-[12px] tabular-nums ${
        showLabels ? 'gap-x-3.5 gap-y-1' : 'gap-2.5 whitespace-nowrap'
      }`}
    >
      {VULN_SEVERITY_META.map((item) => {
        const count = data[item.key];
        const hasVal = count > 0;
        return (
          <span
            key={item.key}
            title={`${item.label}：${count}`}
            className={`inline-flex items-center gap-1.5 transition-opacity ${
              hasVal ? 'text-[var(--c-text)] font-semibold' : 'text-[var(--c-text-muted)] opacity-50'
            }`}
          >
            <span
              className="w-2 h-2 rounded-full shrink-0"
              style={{ backgroundColor: item.color }}
            />
            {showLabels && (
              <span className="font-sans text-[11.5px] font-normal text-[var(--c-text-muted)]">
                {item.label}
              </span>
            )}
            <span>{count}</span>
          </span>
        );
      })}
    </div>
  );
}

export function VulnSeverityBar({ breakdown }: { breakdown?: ScanVulnBreakdown }) {
  if (!breakdown) return null;
  const total =
    breakdown.critical + breakdown.high + breakdown.medium + breakdown.low + breakdown.info;
  if (total <= 0) return null;

  return (
    <div className="h-1.5 w-full rounded-full bg-[var(--c-border-light)] overflow-hidden flex gap-px">
      {VULN_SEVERITY_META.map((item) => {
        const count = breakdown[item.key];
        if (count <= 0) return null;
        return (
          <div
            key={item.key}
            title={`${item.label}：${count}（${Math.round((count / total) * 100)}%）`}
            style={{
              width: `${(count / total) * 100}%`,
              backgroundColor: item.color,
            }}
            className="h-full first:rounded-l-full last:rounded-r-full"
          />
        );
      })}
    </div>
  );
}
