import React from 'react';
import {
  AlertTriangle,
  ArrowDown,
  BellRing,
  CheckCircle2,
  Clock,
  Flame,
  FlaskConical,
  Globe,
  Info,
  Layers,
  Loader2,
  Radar,
  Server,
  ShieldAlert,
  ShieldBan,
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

/** 漏洞五级风险标签（带图标与轻量半透明边框，区别于纯圆点） */
export function VulnLevelTag({ level }: { level: VulnLevel }) {
  const map: Record<
    VulnLevel,
    { label: string; cls: string; icon: React.ComponentType<{ className?: string }> }
  > = {
    'key-vuln': {
      label: '关键漏洞',
      cls: 'bg-rose-500/10 text-rose-700 dark:text-rose-300 border-rose-500/25 dark:border-rose-400/30',
      icon: Flame,
    },
    urgent: {
      label: '紧急',
      cls: 'bg-orange-500/10 text-orange-700 dark:text-orange-300 border-orange-500/25 dark:border-orange-400/30',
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
  const cfg = map[level];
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

/** 规则下发状态 */
export function RuleActionCell({ action }: { action: '暂无规则' | '告警' | '阻断' }) {
  if (action === '阻断') {
    return (
      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md border border-emerald-500/25 bg-emerald-500/10 text-[11px] font-medium text-emerald-700 dark:text-emerald-300 whitespace-nowrap leading-4">
        <ShieldBan className="w-3 h-3 shrink-0" />
        <span>阻断</span>
      </span>
    );
  }
  if (action === '告警') {
    return (
      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md border border-amber-500/25 bg-amber-500/10 text-[11px] font-medium text-amber-700 dark:text-amber-300 whitespace-nowrap leading-4">
        <BellRing className="w-3 h-3 shrink-0" />
        <span>告警</span>
      </span>
    );
  }
  return (
    <span className="text-[12px] text-slate-400 dark:text-slate-500 whitespace-nowrap">
      暂无规则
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
