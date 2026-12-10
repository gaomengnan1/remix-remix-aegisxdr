import React from 'react';
import {
  AlertTriangle,
  ArrowDown,
  Ban,
  Bell,
  BellRing,
  CheckCircle2,
  Clock,
  Clock3,
  Flame,
  FlaskConical,
  Globe,
  Info,
  Layers,
  Loader2,
  Minus,
  MinusCircle,
  Radar,
  Server,
  ShieldAlert,
  ShieldBan,
  XCircle,
  Zap,
} from 'lucide-react';
import type { VulnLevel } from '../../../data/workbenchData';
import type { Severity } from '../../../types/navigation';

/** CVE 编号单元格：存在则高亮等宽字体，缺失则用虚线框弱化标识 */
export function CveCodeCell({
  cve,
  missingText = '编号缺失',
}: {
  cve?: string;
  missingText?: string;
}) {
  const val = cve?.trim();
  if (val) {
    return (
      <span className="font-mono tabular-nums text-[12px] font-medium text-violet-700 dark:text-violet-300 whitespace-nowrap">
        {val}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center rounded border border-dashed border-slate-300/90 dark:border-white/15 px-1.5 py-0.5 font-mono text-[11px] text-slate-400 dark:text-slate-500 whitespace-nowrap leading-none">
      {missingText}
    </span>
  );
}

/** 资产 IP[:端口] 单元格 */
export function AssetEndpointCell({
  ip,
  port,
  highlight = false,
}: {
  ip: string;
  port?: number;
  highlight?: boolean;
}) {
  return (
    <span
      className={`font-mono tabular-nums text-[12px] whitespace-nowrap ${
        highlight
          ? 'font-medium text-violet-700 dark:text-violet-300'
          : 'text-slate-700 dark:text-slate-200'
      }`}
    >
      {ip}
      {port !== undefined && (
        <span className={highlight ? 'text-violet-500/80 dark:text-violet-400/80' : 'text-slate-400 dark:text-slate-500'}>
          :{port}
        </span>
      )}
    </span>
  );
}

/** 风险等级：与漏洞列表一致的信号强度条 */
export function VulnLevelTag({ level }: { level: VulnLevel }) {
  const map: Record<
    VulnLevel,
    {
      label: string;
      bars: number;
      text: string;
      on: string;
      off: string;
      shell: string;
    }
  > = {
    low: {
      label: '低危',
      bars: 1,
      text: 'text-slate-600 dark:text-slate-300',
      on: 'bg-slate-400 dark:bg-slate-400',
      off: 'bg-slate-200/90 dark:bg-white/[0.10]',
      shell: 'bg-slate-50/90 dark:bg-white/[0.04]',
    },
    medium: {
      label: '中危',
      bars: 2,
      text: 'text-sky-700 dark:text-sky-300',
      on: 'bg-sky-500',
      off: 'bg-sky-200/70 dark:bg-sky-500/15',
      shell: 'bg-sky-50/90 dark:bg-sky-500/[0.08]',
    },
    high: {
      label: '高危',
      bars: 3,
      text: 'text-amber-700 dark:text-amber-300',
      on: 'bg-amber-500',
      off: 'bg-amber-200/70 dark:bg-amber-500/15',
      shell: 'bg-amber-50/90 dark:bg-amber-500/[0.08]',
    },
    urgent: {
      label: '紧急',
      bars: 4,
      text: 'text-orange-700 dark:text-orange-300',
      on: 'bg-orange-500',
      off: 'bg-orange-200/70 dark:bg-orange-500/15',
      shell: 'bg-orange-50/90 dark:bg-orange-500/[0.08]',
    },
    'key-vuln': {
      label: '关键漏洞',
      bars: 5,
      text: 'text-rose-700 dark:text-rose-300',
      on: 'bg-rose-500',
      off: 'bg-rose-200/70 dark:bg-rose-500/15',
      shell: 'bg-rose-50/90 dark:bg-rose-500/[0.08]',
    },
  };
  const cfg = map[level];
  const heights = [6, 8, 10, 12, 14];

  return (
    <span
      className={`inline-flex items-center gap-1.5 h-[22px] pl-1.5 pr-2 rounded-md whitespace-nowrap ${cfg.shell}`}
      title={cfg.label}
    >
      <span className="inline-flex items-end gap-[2px] h-[14px]" aria-hidden>
        {heights.map((h, idx) => {
          const lit = idx < cfg.bars;
          return (
            <span
              key={idx}
              className={`w-[3px] rounded-[1px] ${lit ? cfg.on : cfg.off} ${
                lit && level === 'key-vuln'
                  ? 'shadow-[0_0_5px_rgba(244,63,94,0.45)]'
                  : lit && level === 'urgent'
                    ? 'shadow-[0_0_5px_rgba(249,115,22,0.35)]'
                    : ''
              }`}
              style={{ height: h }}
            />
          );
        })}
      </span>
      <span className={`text-[11px] font-semibold tracking-tight leading-none ${cfg.text}`}>
        {cfg.label}
      </span>
    </span>
  );
}

/** 修复状态：与漏洞列表风险状态一致的线框胶囊 */
export function VulnFixStatusCell({
  status,
}: {
  status: '未处置' | '修复中' | '已修复' | '已忽略';
}) {
  const map: Record<
    typeof status,
    {
      icon: React.ComponentType<{ className?: string }>;
      shell: string;
      iconCls: string;
    }
  > = {
    未处置: {
      icon: XCircle,
      shell:
        'bg-white text-rose-700 ring-1 ring-inset ring-rose-200/90 dark:bg-transparent dark:text-rose-300 dark:ring-rose-500/35',
      iconCls: 'text-rose-500 dark:text-rose-400',
    },
    修复中: {
      icon: Clock3,
      shell:
        'bg-white text-amber-700 ring-1 ring-inset ring-amber-200/90 dark:bg-transparent dark:text-amber-300 dark:ring-amber-500/35',
      iconCls: 'text-amber-500 dark:text-amber-400',
    },
    已修复: {
      icon: CheckCircle2,
      shell:
        'bg-white text-emerald-700 ring-1 ring-inset ring-emerald-200/90 dark:bg-transparent dark:text-emerald-300 dark:ring-emerald-500/35',
      iconCls: 'text-emerald-500 dark:text-emerald-400',
    },
    已忽略: {
      icon: MinusCircle,
      shell:
        'bg-white text-slate-600 ring-1 ring-inset ring-slate-200/90 dark:bg-transparent dark:text-slate-300 dark:ring-white/15',
      iconCls: 'text-slate-400 dark:text-slate-500',
    },
  };
  const cfg = map[status];
  const Icon = cfg.icon;
  return (
    <span
      className={`inline-flex items-center gap-1 h-[22px] px-1.5 rounded-full whitespace-nowrap ${cfg.shell}`}
    >
      <Icon className={`w-3 h-3 shrink-0 ${cfg.iconCls}`} />
      <span className="text-[11px] font-medium tracking-tight leading-none">{status}</span>
    </span>
  );
}

/** 情报四级严重程度标签 */
export function IntelSeverityTag({ severity }: { severity: Severity }) {
  const map: Record<
    Severity,
    { label: string; cls: string; icon: React.ComponentType<{ className?: string }> }
  > = {
    critical: {
      label: '紧急',
      cls: 'bg-rose-500/10 text-rose-700 dark:text-rose-300 border-rose-500/25 dark:border-rose-400/30',
      icon: ShieldAlert,
    },
    high: {
      label: '高危',
      cls: 'bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/25 dark:border-amber-400/30',
      icon: AlertTriangle,
    },
    medium: {
      label: '中危',
      cls: 'bg-violet-500/10 text-violet-700 dark:text-violet-300 border-violet-500/25 dark:border-violet-400/30',
      icon: Info,
    },
    low: {
      label: '低危',
      cls: 'bg-slate-500/10 text-slate-600 dark:text-slate-300 border-slate-400/25 dark:border-slate-500/30',
      icon: ArrowDown,
    },
  };
  const cfg = map[severity];
  const Icon = cfg.icon;
  return (
    <span
      className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md border text-[11px] font-semibold whitespace-nowrap leading-4 ${cfg.cls}`}
    >
      <Icon className="w-3 h-3 shrink-0" />
      <span>{cfg.label}</span>
    </span>
  );
}

/** POC 能力标签（实验瓶图标区分状态与等级） */
export function PocCapabilityCell({ hasPoc }: { hasPoc: boolean }) {
  if (hasPoc) {
    return (
      <span className="inline-flex items-center gap-1 rounded-md bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap leading-4">
        <FlaskConical className="w-3 h-3 shrink-0" />
        <span>有 POC</span>
      </span>
    );
  }
  return (
    <span className="text-[12px] text-slate-400 dark:text-slate-500 whitespace-nowrap">
      无 POC
    </span>
  );
}

/** 验证队列状态（支持验证中、已验证存在/不存在结果及待验证） */
export function VerifyStatusCell({
  status,
  hasPoc = true,
  verifyResult,
}: {
  status: string;
  hasPoc?: boolean;
  verifyResult?: 'exists' | 'not_exists';
}) {
  if (status === '验证中') {
    return (
      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md border border-violet-500/30 bg-violet-500/10 text-[11px] font-medium text-violet-700 dark:text-violet-300 whitespace-nowrap leading-4">
        <Loader2 className="w-3 h-3 animate-spin shrink-0" />
        <span>验证中</span>
      </span>
    );
  }
  if (verifyResult === 'exists') {
    return (
      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md border border-rose-500/30 bg-rose-500/10 text-[11px] font-medium text-rose-700 dark:text-rose-300 whitespace-nowrap leading-4">
        <CheckCircle2 className="w-3 h-3 shrink-0" />
        <span>已验证 · 存在</span>
      </span>
    );
  }
  if (verifyResult === 'not_exists') {
    return (
      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md border border-emerald-500/30 bg-emerald-500/10 text-[11px] font-medium text-emerald-700 dark:text-emerald-300 whitespace-nowrap leading-4">
        <CheckCircle2 className="w-3 h-3 shrink-0" />
        <span>已验证 · 不存在</span>
      </span>
    );
  }
  if (!hasPoc) {
    return (
      <span className="text-[12px] text-slate-400 dark:text-slate-500 whitespace-nowrap">
        待直接入库
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-[12px] font-medium text-amber-700 dark:text-amber-300 whitespace-nowrap">
      <Clock className="w-3.5 h-3.5 text-amber-500 dark:text-amber-400 shrink-0" />
      <span>{status}</span>
    </span>
  );
}

/** CVSS 迷你进度条 + 数值 + EXP 标识 */
export function CvssScoreCell({ cvss, hasExp }: { cvss: number; hasExp?: boolean }) {
  const clamped = Math.max(0, Math.min(10, cvss));
  const pct = (clamped / 10) * 100;
  const barCls =
    clamped >= 9
      ? 'bg-rose-500 dark:bg-rose-400'
      : clamped >= 7
        ? 'bg-amber-500 dark:bg-amber-400'
        : 'bg-violet-500 dark:bg-violet-400';
  const textCls =
    clamped >= 9
      ? 'text-rose-600 dark:text-rose-400'
      : clamped >= 7
        ? 'text-amber-600 dark:text-amber-400'
        : 'text-violet-600 dark:text-violet-300';

  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap">
      <span className="w-10 h-1.5 rounded-full bg-slate-200/80 dark:bg-white/[0.10] overflow-hidden shrink-0">
        <span className={`block h-full rounded-full ${barCls}`} style={{ width: `${pct}%` }} />
      </span>
      <span className={`font-mono tabular-nums text-[12px] font-semibold ${textCls}`}>
        {clamped.toFixed(1)}
      </span>
      {hasExp && (
        <span className="inline-flex items-center gap-0.5 px-1 py-0.5 rounded bg-rose-500/10 text-[10px] font-mono font-semibold text-rose-600 dark:text-rose-400 leading-none">
          <Flame className="w-2.5 h-2.5 shrink-0" />
          EXP
        </span>
      )}
    </span>
  );
}

/** 策略阻断动作 + 探针标签 */
export function PolicyActionSensorCell({
  action,
  sensor,
}: {
  action: '阻断' | '告警并阻断' | '隔离';
  sensor: 'AGENT' | 'NDR';
}) {
  const cfg =
    action === '隔离'
      ? {
          cls: 'bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/25',
          icon: ShieldAlert,
        }
      : action === '告警并阻断'
        ? {
            cls: 'bg-orange-500/10 text-orange-700 dark:text-orange-300 border-orange-500/25',
            icon: BellRing,
          }
        : {
            cls: 'bg-rose-500/10 text-rose-700 dark:text-rose-300 border-rose-500/25',
            icon: ShieldBan,
          };
  const Icon = cfg.icon;
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <span
        className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md border text-[11px] font-semibold leading-4 ${cfg.cls}`}
      >
        <Icon className="w-3 h-3 shrink-0" />
        <span>{action}</span>
      </span>
      <span className="px-1.5 py-0.5 rounded bg-slate-100/90 dark:bg-white/[0.07] font-mono text-[10.5px] font-medium text-slate-600 dark:text-slate-300 leading-none">
        {sensor}
      </span>
    </span>
  );
}

/** 规则类型：与漏洞列表一致的圆角胶囊 */
export function RuleActionCell({ action }: { action: '暂无规则' | '告警' | '阻断' }) {
  if (action === '暂无规则') {
    return (
      <span
        title="未下发威胁检测规则"
        className="inline-flex items-center gap-1 h-6 px-2 rounded-full border whitespace-nowrap bg-slate-100/90 text-slate-500 border-slate-200/90 dark:bg-white/[0.06] dark:text-slate-400 dark:border-white/10"
      >
        <Minus className="w-3 h-3 shrink-0 opacity-70" />
        <span className="text-[12px] font-medium leading-none">未下发</span>
      </span>
    );
  }
  const cfg =
    action === '阻断'
      ? {
          label: '阻断',
          icon: Ban,
          shell:
            'bg-[#FFF1F0] text-[#CF1322] border-[#FFA39E]/80 dark:bg-rose-500/15 dark:text-rose-300 dark:border-rose-400/25',
        }
      : {
          label: '告警',
          icon: Bell,
          shell:
            'bg-[#FFF7E6] text-[#D46B08] border-[#FFD591]/80 dark:bg-amber-500/15 dark:text-amber-300 dark:border-amber-400/25',
        };
  const Icon = cfg.icon;
  return (
    <span
      title={`规则类型：${cfg.label}`}
      className={`inline-flex items-center gap-1 h-6 px-2 rounded-full border whitespace-nowrap ${cfg.shell}`}
    >
      <Icon className="w-3 h-3 shrink-0" />
      <span className="text-[12px] font-medium leading-none">{cfg.label}</span>
    </span>
  );
}

/** Agent 纳管状态（对勾 / 告警图标 / 灰色短横） */
export function AgentStatusCell({
  state,
  text,
}: {
  state: 'online' | 'offline' | 'none';
  text: string;
}) {
  if (state === 'online') {
    return (
      <span className="inline-flex items-center gap-1 text-[12px] font-medium text-emerald-600 dark:text-emerald-400 whitespace-nowrap">
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
        <span>{text}</span>
      </span>
    );
  }
  if (state === 'offline') {
    return (
      <span className="inline-flex items-center gap-1 text-[12px] font-medium text-amber-600 dark:text-amber-400 whitespace-nowrap">
        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
        <span>{text}</span>
      </span>
    );
  }
  return (
    <span className="text-[12px] text-slate-400 dark:text-slate-500 whitespace-nowrap">
      {text}
    </span>
  );
}

/** 暴露边界标签（公网用地球高亮标签，内网用层次图标） */
export function ExposureBoundaryCell({
  isPublic,
  label,
}: {
  isPublic: boolean;
  label: string;
}) {
  if (isPublic) {
    return (
      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md border border-rose-500/25 bg-rose-500/10 text-[11px] font-semibold text-rose-700 dark:text-rose-300 whitespace-nowrap leading-4">
        <Globe className="w-3 h-3 shrink-0" />
        <span>{label}</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 text-[12px] font-medium text-amber-600 dark:text-amber-400 whitespace-nowrap">
      <Layers className="w-3.5 h-3.5 shrink-0" />
      <span>{label}</span>
    </span>
  );
}

/** 新发现类型标签（主机 / 服务 / 未确认访问） */
export function DiscoveryKindCell({ kind }: { kind: 'asset' | 'service' | 'relation' }) {
  if (kind === 'relation') {
    return (
      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md bg-amber-500/12 text-[11px] font-semibold text-amber-700 dark:text-amber-300 whitespace-nowrap leading-4">
        <Globe className="w-3 h-3 shrink-0" />
        <span>基线异常</span>
      </span>
    );
  }
  if (kind === 'asset') {
    return (
      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md bg-violet-500/10 text-[11px] font-semibold text-violet-700 dark:text-violet-300 whitespace-nowrap leading-4">
        <Server className="w-3 h-3 shrink-0" />
        <span>新主机</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md bg-sky-500/10 text-[11px] font-semibold text-sky-700 dark:text-sky-300 whitespace-nowrap leading-4">
      <Globe className="w-3 h-3 shrink-0" />
      <span>新服务</span>
    </span>
  );
}

/** 弱口令强度信号格（3 格强度条 + 文字） */
export function PasswordStrengthMeter({
  strength,
}: {
  strength: '极弱' | '弱' | '可猜测';
}) {
  const filledBars = strength === '极弱' ? 1 : strength === '弱' ? 2 : 3;
  const barColor =
    strength === '极弱'
      ? 'bg-rose-500 dark:bg-rose-400'
      : strength === '弱'
        ? 'bg-amber-500 dark:bg-amber-400'
        : 'bg-sky-500 dark:bg-sky-400';
  const textColor =
    strength === '极弱'
      ? 'text-rose-600 dark:text-rose-400 font-semibold'
      : strength === '弱'
        ? 'text-amber-600 dark:text-amber-400 font-semibold'
        : 'text-slate-600 dark:text-slate-300 font-medium';

  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap">
      <span className="inline-flex items-end gap-0.5" aria-hidden="true">
        {[1, 2, 3].map((step) => (
          <span
            key={step}
            className={`w-1 rounded-[1.5px] ${
              step === 1 ? 'h-1.5' : step === 2 ? 'h-2.5' : 'h-3'
            } ${
              step <= filledBars ? barColor : 'bg-slate-200 dark:bg-white/[0.12]'
            }`}
          />
        ))}
      </span>
      <span className={`text-[12px] ${textColor}`}>{strength}</span>
    </span>
  );
}

/** 改密通知状态 */
export function NotifyStatusCell({ notified }: { notified: boolean }) {
  if (notified) {
    return (
      <span className="inline-flex items-center gap-1 text-[12px] font-medium text-amber-600 dark:text-amber-400 whitespace-nowrap">
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
        <span>已通知改密</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 text-[12px] font-medium text-rose-600 dark:text-rose-400 whitespace-nowrap">
      <BellRing className="w-3.5 h-3.5 shrink-0" />
      <span>待通知改密</span>
    </span>
  );
}

/** 威胁告警分类（漏洞利用 / 扫描探测，紧凑单行） */
export function ThreatKindCell({ kind }: { kind: 'exploit' | 'scan' }) {
  if (kind === 'exploit') {
    return (
      <span className="inline-flex items-center gap-1 text-[12px] font-semibold text-violet-700 dark:text-violet-300 whitespace-nowrap">
        <Zap className="w-3.5 h-3.5 shrink-0 text-violet-500 dark:text-violet-400" />
        <span>漏洞利用</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 text-[12px] font-semibold text-sky-700 dark:text-sky-300 whitespace-nowrap">
      <Radar className="w-3.5 h-3.5 shrink-0 text-sky-500 dark:text-sky-400" />
      <span>扫描探测</span>
    </span>
  );
}

/** 威胁告警攻击源（IP:端口 + Agent 在线指示） */
export function ThreatSourceCell({
  ip,
  port,
  hasAgent,
  host,
}: {
  ip: string;
  port: number;
  hasAgent: boolean;
  host?: string;
}) {
  return (
    <span
      title={`${ip}:${port}${hasAgent ? ` · Agent 在线 (${host || '已纳管'})` : ' · 未安装 Agent'}`}
      className="inline-flex items-center gap-1.5 whitespace-nowrap"
    >
      <span
        className={`w-1.5 h-1.5 rounded-full shrink-0 ${
          hasAgent ? 'bg-emerald-500' : 'bg-slate-300 dark:bg-slate-600'
        }`}
      />
      <span className="font-mono tabular-nums text-[12px] font-medium text-slate-800 dark:text-slate-100">
        {ip}
        <span className="text-slate-400 dark:text-slate-500">:{port}</span>
      </span>
      <span
        className={`hidden xl:inline text-[11px] ${
          hasAgent ? 'text-emerald-600 dark:text-emerald-400 font-medium' : 'text-slate-400 dark:text-slate-500'
        }`}
      >
        {hasAgent ? 'Agent' : '无Agent'}
      </span>
    </span>
  );
}

/** 威胁告警动作与阻断结果（紧凑单行） */
export function ThreatActionResultCell({
  ruleAction,
  actionText,
  blockResult,
}: {
  ruleAction: 'BLOCK' | 'ALERT' | 'PASS';
  actionText: string;
  blockResult: string;
}) {
  const actionColor =
    ruleAction === 'BLOCK'
      ? 'text-rose-600 dark:text-rose-400 font-semibold'
      : ruleAction === 'ALERT'
        ? 'text-amber-600 dark:text-amber-400 font-semibold'
        : 'text-slate-600 dark:text-slate-300 font-medium';
  const resultColor =
    blockResult === '阻断失败'
      ? 'text-rose-600 dark:text-rose-400 font-medium'
      : blockResult === '阻断成功'
        ? 'text-emerald-600 dark:text-emerald-400'
        : 'text-slate-400 dark:text-slate-500';

  return (
    <span className="inline-flex items-center gap-1 text-[12px] whitespace-nowrap">
      <span className={actionColor}>{actionText}</span>
      <span className="text-slate-300 dark:text-slate-600">·</span>
      <span className={resultColor}>{blockResult}</span>
    </span>
  );
}

/** 威胁告警处置状态（圆点 + 文本，零笨重胶囊） */
export function ThreatStatusCell({
  label,
  tone,
}: {
  label: string;
  tone: 'pending' | 'done' | 'ignored';
}) {
  const dotCls =
    tone === 'pending'
      ? 'bg-amber-500'
      : tone === 'done'
        ? 'bg-emerald-500'
        : 'bg-slate-400 dark:bg-slate-500';
  const textCls =
    tone === 'pending'
      ? 'text-amber-700 dark:text-amber-300 font-semibold'
      : tone === 'done'
        ? 'text-emerald-700 dark:text-emerald-400 font-medium'
        : 'text-slate-400 dark:text-slate-500';

  return (
    <span className={`inline-flex items-center gap-1.5 text-[12px] whitespace-nowrap ${textCls}`}>
      <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${dotCls}`} />
      <span>{label}</span>
    </span>
  );
}
