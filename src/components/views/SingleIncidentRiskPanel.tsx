import { useEffect, useState } from 'react';
import {
  BellRing,
  CheckCircle2,
  ChevronDown,
  FileDown,
  KeyRound,
  Network,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
} from 'lucide-react';
import type { IncidentRiskItem, IncidentVulnRisk } from '../../context/IncidentContext';
import { VulnLevelText } from '../common/SecurityPrimitives';

interface SingleIncidentRiskPanelProps {
  item: IncidentRiskItem;
  assetIp: string;
  relatedVulns?: IncidentVulnRisk[];
  readOnly: boolean;
  onVerify: () => void;
  onDeployRule: (mode: 'alert' | 'block') => void;
  onConverge: () => void;
  onExport: () => void;
}

function vulnRuleButtonClass(ruleType: '阻断' | '告警' | '暂无规则') {
  if (ruleType === '阻断') {
    return 'bg-emerald-500/10 border-emerald-300/80 text-emerald-700 hover:bg-emerald-500/15 dark:border-emerald-500/35 dark:text-emerald-300';
  }
  if (ruleType === '告警') {
    return 'bg-amber-500/10 border-amber-300/80 text-amber-700 hover:bg-amber-500/15 dark:border-amber-500/35 dark:text-amber-300';
  }
  return 'bg-violet-600 hover:bg-violet-700 border-violet-600 text-white shadow-xs';
}

const CONVERGE_BUTTON =
  'inline-flex items-center gap-1 h-[26px] px-2.5 rounded-lg text-xs font-medium border transition-colors duration-150 bg-violet-600/[0.09] text-violet-700 border-violet-500/20 hover:bg-violet-600/[0.15] hover:border-violet-500/35 dark:bg-violet-500/[0.15] dark:text-violet-300 dark:border-violet-400/25 dark:hover:bg-violet-500/[0.24]';

const EXPORT_BUTTON =
  'inline-flex items-center gap-1 h-[26px] px-2.5 rounded-lg text-xs font-medium border transition-colors duration-150 bg-white/80 text-slate-700 border-slate-200/90 hover:bg-white hover:border-slate-300 dark:bg-white/[0.04] dark:text-slate-200 dark:border-white/[0.10] dark:hover:bg-white/[0.09] dark:hover:border-white/20';

const VERIFY_BUTTON =
  'inline-flex items-center gap-1 h-[30px] px-2.5 rounded-xl border border-slate-200/90 bg-white/80 text-xs font-medium text-slate-700 hover:border-violet-300 whitespace-nowrap dark:border-white/[0.10] dark:bg-white/[0.04] dark:text-slate-200 dark:hover:border-violet-400/40';

const PANEL_SHELL =
  'flex h-full min-h-0 min-w-0 flex-col overflow-hidden rounded-2xl border border-slate-200/90 bg-white/92 shadow-[inset_0_1px_0_rgba(255,255,255,0.92),0_10px_28px_-14px_rgba(15,23,42,0.08)] backdrop-blur-xl dark:border-white/[0.08] dark:bg-[#161F33]/88 dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_14px_32px_-14px_rgba(0,0,0,0.65)]';

function formatHost(assetIp: string) {
  return assetIp.includes(':') ? `[${assetIp}]` : assetIp;
}

function inferVulnRiskType(title: string, description = '') {
  const text = `${title} ${description}`;
  if (/远程代码执行|RCE|任意命令|沙箱逃逸|JNDI/i.test(text)) return '远程代码执行';
  if (/权限提升|提权|越权/i.test(text)) return '权限提升';
  if (/拒绝服务|DoS|耗尽/i.test(text)) return '拒绝服务';
  if (/信息泄露|未授权|凭证中继/i.test(text)) return '信息泄露';
  if (/缓冲区溢出|栈溢出|堆溢出|整数溢出|内存越界/i.test(text)) return '内存破坏';
  if (/弱口令|默认凭据/i.test(text)) return '弱口令认证';
  return '安全缺陷';
}

function vulnStatusLabel(item: IncidentVulnRisk) {
  if (item.status === 'ruled' && item.ruleAction === 'block') return '已阻断 · 待复测';
  if (item.status === 'ruled' && item.ruleAction === 'alert') return '已下发告警';
  return { open: '未修复', ruled: '已下发规则', converged: '暴露面已收敛', resolved: '已修复' }[item.status];
}

function StatusIndicator({
  label,
  tone,
}: {
  label: string;
  tone: 'closed' | 'active' | 'notified' | 'pending' | 'attention';
}) {
  const toneClass = {
    closed:
      'bg-emerald-50 text-emerald-700 border-emerald-200/80 dark:bg-emerald-500/12 dark:text-emerald-300 dark:border-emerald-500/25',
    active:
      'bg-violet-50 text-violet-700 border-violet-200/80 dark:bg-violet-500/12 dark:text-violet-300 dark:border-violet-500/25',
    notified:
      'bg-sky-50 text-sky-700 border-sky-200/80 dark:bg-sky-500/12 dark:text-sky-300 dark:border-sky-500/25',
    pending:
      'bg-amber-50 text-amber-800 border-amber-200/80 dark:bg-amber-500/12 dark:text-amber-300 dark:border-amber-500/25',
    attention:
      'bg-rose-50 text-rose-700 border-rose-200/80 dark:bg-rose-500/12 dark:text-rose-300 dark:border-rose-500/25',
  }[tone];

  const dotClass = {
    closed: 'bg-emerald-500',
    active: 'bg-violet-500',
    notified: 'bg-sky-500',
    pending: 'bg-amber-500',
    attention: 'bg-rose-500',
  }[tone];

  return (
    <span
      className={`inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg border px-2.5 py-1 text-xs font-semibold ${toneClass}`}
      aria-live="polite"
    >
      {tone === 'closed' ? (
        <CheckCircle2 className="size-3.5 shrink-0" aria-hidden="true" />
      ) : (
        <span className={`size-1.5 shrink-0 rounded-full ${dotClass}`} aria-hidden="true" />
      )}
      {label}
    </span>
  );
}

function MetricCell({
  label,
  value,
  mono = false,
  toneClass = 'text-slate-900 dark:text-slate-100',
}: {
  label: string;
  value: React.ReactNode;
  mono?: boolean;
  toneClass?: string;
}) {
  return (
    <div className="min-w-0 rounded-xl border border-slate-200/75 bg-slate-50/70 px-3.5 py-2.5 dark:border-white/[0.06] dark:bg-white/[0.025]">
      <dt className="text-[11px] font-medium text-slate-400 dark:text-slate-500">{label}</dt>
      <dd
        className={`mt-1 truncate text-[13px] font-semibold ${mono ? 'font-mono tabular-nums' : ''} ${toneClass}`}
      >
        {value}
      </dd>
    </div>
  );
}

function VulnRuleButton({
  item,
  open,
  onToggle,
  onDeploy,
}: {
  item: IncidentVulnRisk;
  open: boolean;
  onToggle: () => void;
  onDeploy: (mode: 'alert' | 'block') => void;
}) {
  const ruleType = item.ruleAction === 'block' ? '阻断' : item.ruleAction === 'alert' ? '告警' : '暂无规则';
  const RuleIcon = ruleType === '阻断' ? ShieldBan : ruleType === '告警' ? BellRing : ShieldAlert;
  return (
    <div className="relative" onMouseDown={(e) => e.stopPropagation()}>
      <button
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={onToggle}
        className={`inline-flex items-center gap-1.5 h-[30px] px-3 rounded-xl border text-xs font-medium transition-colors whitespace-nowrap ${vulnRuleButtonClass(ruleType)}`}
      >
        <RuleIcon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>{ruleType === '暂无规则' ? '下发规则' : `规则：${ruleType}`}</span>
        <ChevronDown className={`w-3.5 h-3.5 shrink-0 transition-transform ${open ? 'rotate-180' : ''}`} aria-hidden="true" />
      </button>
      {open && (
        <div
          role="menu"
          className="absolute right-0 bottom-full z-20 mb-1 w-36 overflow-hidden rounded-xl border border-slate-200/90 bg-white py-1 shadow-lg dark:border-white/10 dark:bg-[#1A2438]"
        >
          {([
            { value: 'block' as const, label: '下发阻断', Icon: ShieldBan },
            { value: 'alert' as const, label: '下发告警', Icon: BellRing },
          ]).map(({ value, label, Icon }) => (
            <button
              key={value}
              type="button"
              role="menuitem"
              disabled={item.ruleAction === value}
              onClick={() => onDeploy(value)}
              className="flex w-full items-center gap-2 px-3 py-2 text-left text-xs font-medium text-slate-700 hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-40 dark:text-slate-200 dark:hover:bg-white/[0.06]"
            >
              <Icon className="size-3.5 shrink-0" aria-hidden="true" />
              {label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

export function SingleIncidentRiskPanel({
  item,
  assetIp,
  relatedVulns = [],
  readOnly,
  onVerify,
  onDeployRule,
  onConverge,
  onExport,
}: SingleIncidentRiskPanelProps) {
  const [ruleMenuOpen, setRuleMenuOpen] = useState(false);

  useEffect(() => {
    if (!ruleMenuOpen) return;
    const close = () => setRuleMenuOpen(false);
    document.addEventListener('mousedown', close);
    return () => document.removeEventListener('mousedown', close);
  }, [ruleMenuOpen]);
  const isClosed = item.status === 'resolved' || item.status === 'converged';
  const canEdit = !readOnly && !isClosed;
  const host = formatHost(assetIp);

  if (item.dimension === 'vuln') {
    const statusLabel = vulnStatusLabel(item);
    const statusTone = isClosed ? 'closed' : item.status === 'ruled' ? 'active' : 'attention';
    const target = item.linkedPort != null ? `${host}:${item.linkedPort}` : host;
    const ruleText =
      item.ruleAction === 'block'
        ? '已下发阻断'
        : item.ruleAction === 'alert'
          ? '已下发告警'
          : '暂无规则';

    return (
      <section aria-label="关键漏洞" className={PANEL_SHELL}>
        <header className="shrink-0 border-b border-slate-200/75 px-5 py-4 dark:border-white/[0.07]">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 space-y-1.5">
              <div className="flex flex-wrap items-center gap-2 text-xs font-medium text-slate-500 dark:text-slate-400">
                <span className="inline-flex items-center gap-1.5 font-semibold text-rose-600 dark:text-rose-400">
                  <ShieldAlert className="size-3.5" aria-hidden="true" />
                  关键漏洞
                </span>
                {item.cve && (
                  <>
                    <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                    <span className="font-mono font-semibold tabular-nums text-slate-700 dark:text-slate-200">
                      {item.cve}
                    </span>
                  </>
                )}
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                <VulnLevelText level={item.severity} />
                {item.hasExp && (
                  <>
                    <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                    <span className="font-medium text-rose-600 dark:text-rose-400">存在公开 EXP</span>
                  </>
                )}
              </div>
              <h3 className="text-[16px] font-semibold leading-snug tracking-tight text-slate-950 [overflow-wrap:anywhere] dark:text-white">
                {item.title}
              </h3>
            </div>
            <StatusIndicator label={statusLabel} tone={statusTone} />
          </div>
        </header>

        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-5 workspace-scroll">
          <dl className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            <MetricCell label="影响目标" value={target} mono />
            <MetricCell label="受影响组件" value={item.component || '—'} />
            <MetricCell
              label="CVSS 评分"
              value={item.cvss.toFixed(1)}
              mono
              toneClass={
                item.cvss >= 9
                  ? 'text-rose-600 dark:text-rose-400'
                  : 'text-amber-600 dark:text-amber-300'
              }
            />
            <MetricCell
              label="当前防护规则"
              value={ruleText}
              toneClass={
                item.ruleAction === 'block'
                  ? 'text-emerald-600 dark:text-emerald-400'
                  : item.ruleAction === 'alert'
                    ? 'text-amber-600 dark:text-amber-300'
                    : 'text-slate-500 dark:text-slate-400'
              }
            />
          </dl>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div className="rounded-xl border border-slate-200/75 bg-slate-50/55 p-4 dark:border-white/[0.06] dark:bg-white/[0.02]">
              <h4 className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                漏洞描述与影响范围
              </h4>
              <p className="mt-2 text-[13px] leading-6 text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
                {item.description || '暂无漏洞描述'}
              </p>
            </div>
            <div className="rounded-xl border border-slate-200/75 bg-slate-50/55 p-4 dark:border-white/[0.06] dark:bg-white/[0.02]">
              <h4 className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                修复与缓解建议
              </h4>
              <p className="mt-2 text-[13px] leading-6 text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
                {item.remediation || '暂无修复建议'}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
            <span>
              风险类型：<strong className="font-medium text-slate-700 dark:text-slate-200">{inferVulnRiskType(item.title, item.description)}</strong>
            </span>
            {item.verifiedAt && (
              <span>
                最近复测：<span className="font-mono tabular-nums text-slate-700 dark:text-slate-200">{item.verifiedAt}</span>
              </span>
            )}
          </div>
        </div>

        {canEdit && (
          <footer className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-t border-slate-200/75 bg-slate-50/60 px-5 py-3 dark:border-white/[0.07] dark:bg-white/[0.02]">
            <span className="text-xs text-slate-500 dark:text-slate-400">
              可先下发边界阻断临时防护，业务完成补丁升级后再执行复测
            </span>
            <div className="flex flex-wrap items-center gap-1.5">
              <VulnRuleButton
                item={item}
                open={ruleMenuOpen}
                onToggle={() => setRuleMenuOpen((open) => !open)}
                onDeploy={(mode) => {
                  onDeployRule(mode);
                  setRuleMenuOpen(false);
                }}
              />
              <button type="button" onClick={onVerify} className={VERIFY_BUTTON}>
                <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                复测
              </button>
            </div>
          </footer>
        )}
      </section>
    );
  }

  if (item.dimension === 'port') {
    const vulnCount = relatedVulns.length || item.linkedVulnCves.length;
    const target = `${host}:${item.port}`;
    const statusLabel = { open: '未收敛', converged: '已收敛', resolved: '已关闭' }[item.status];
    const livenessMeta = {
      alive: { label: '存活开放', cls: 'text-rose-600 dark:text-rose-400' },
      dead: { label: '不可达', cls: 'text-slate-500 dark:text-slate-400' },
      unknown: { label: '待核验', cls: 'text-amber-600 dark:text-amber-300' },
    }[item.liveness];

    return (
      <section aria-label={item.portType} className={PANEL_SHELL}>
        <header className="shrink-0 border-b border-slate-200/75 px-5 py-4 dark:border-white/[0.07]">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 space-y-1.5">
              <div className="flex flex-wrap items-center gap-2 text-xs font-medium text-slate-500 dark:text-slate-400">
                <span className="inline-flex items-center gap-1.5 font-semibold text-amber-600 dark:text-amber-300">
                  <Network className="size-3.5" aria-hidden="true" />
                  {item.portType}
                </span>
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200">{target}</span>
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                <span className={`font-semibold ${livenessMeta.cls}`}>{livenessMeta.label}</span>
              </div>
              <h3 className="flex flex-wrap items-baseline gap-x-2 text-[16px] font-semibold leading-snug tracking-tight text-slate-950 dark:text-white">
                <span className="font-mono tabular-nums">:{item.port}</span>
                <span>{item.service}</span>
              </h3>
            </div>
            <StatusIndicator label={statusLabel} tone={isClosed ? 'closed' : 'pending'} />
          </div>
        </header>

        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-5 workspace-scroll">
          <dl className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            <MetricCell label="服务版本" value={item.version || '未知'} mono />
            <MetricCell label="协议指纹" value={item.fingerprint || item.service || '—'} mono />
            <MetricCell label="暴露方式" value={item.exposureLabel || '边缘暴露'} />
            <MetricCell
              label="关联漏洞"
              value={`${vulnCount} 项`}
              mono
              toneClass={
                vulnCount > 0
                  ? 'text-rose-600 dark:text-rose-400'
                  : 'text-slate-500 dark:text-slate-400'
              }
            />
          </dl>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div className="rounded-xl border border-slate-200/75 bg-slate-50/55 p-4 dark:border-white/[0.06] dark:bg-white/[0.02]">
              <h4 className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                暴露成因分析
              </h4>
              <p className="mt-2 text-[13px] leading-6 text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
                {item.reason}
              </p>
            </div>
            <div className="rounded-xl border border-slate-200/75 bg-slate-50/55 p-4 dark:border-white/[0.06] dark:bg-white/[0.02]">
              <h4 className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                收敛策略建议
              </h4>
              <p className="mt-2 text-[13px] leading-6 text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
                {item.remediation}
              </p>
            </div>
          </div>

          <div className="space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <h4 className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                端口关联漏洞明细
              </h4>
              <span className="font-mono text-xs tabular-nums text-slate-400 dark:text-slate-500">
                {vulnCount} 项
              </span>
            </div>

            {relatedVulns.length === 0 ? (
              <p className="rounded-xl border border-dashed border-slate-200/90 px-4 py-4 text-xs text-slate-500 dark:border-white/10 dark:text-slate-400">
                {item.linkedVulnCves.length > 0
                  ? `关联 CVE：${item.linkedVulnCves.join(' · ')}（明细未同步到工单）`
                  : '当前端口暂无关联漏洞明细。'}
              </p>
            ) : (
              <ul className="divide-y divide-slate-200/70 rounded-xl border border-slate-200/75 bg-slate-50/45 dark:divide-white/[0.06] dark:border-white/[0.06] dark:bg-white/[0.02]">
                {relatedVulns.map((vuln) => (
                  <li key={vuln.id} className="p-4">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                          <VulnLevelText level={vuln.severity} />
                          <p className="text-[13px] font-semibold leading-5 text-slate-900 dark:text-white">
                            {vuln.title}
                          </p>
                        </div>
                        <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs text-slate-500 dark:text-slate-400">
                          {vuln.cve && (
                            <>
                              <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200">
                                {vuln.cve}
                              </span>
                              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                            </>
                          )}
                          <span>{inferVulnRiskType(vuln.title, vuln.description)}</span>
                          <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                          <span className="font-mono tabular-nums">{target}</span>
                        </div>
                      </div>
                      <span className="shrink-0 text-xs font-medium text-slate-600 dark:text-slate-300">
                        {vulnStatusLabel(vuln)}
                      </span>
                    </div>

                    <div className="mt-3 grid grid-cols-1 gap-3 border-t border-slate-200/60 pt-2.5 text-xs leading-relaxed dark:border-white/[0.05] md:grid-cols-2">
                      <div>
                        <span className="font-medium text-slate-400 dark:text-slate-500">漏洞描述：</span>
                        <span className="text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
                          {vuln.description || '暂无漏洞描述'}
                        </span>
                      </div>
                      <div>
                        <span className="font-medium text-slate-400 dark:text-slate-500">修复建议：</span>
                        <span className="text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
                          {vuln.remediation || '暂无修复建议'}
                        </span>
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>

        {(canEdit || item.convergenceMode) && (
          <footer className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-t border-slate-200/75 bg-slate-50/60 px-5 py-3 dark:border-white/[0.07] dark:bg-white/[0.02]">
            <span className="text-xs text-slate-500 dark:text-slate-400">
              {item.convergenceMode
                ? `已执行收敛策略：${item.convergenceMode}`
                : '通过微隔离白名单或边界策略收敛该端口的入向暴露范围'}
            </span>
            {canEdit && (
              <button type="button" onClick={onConverge} className={CONVERGE_BUTTON}>
                收敛
              </button>
            )}
          </footer>
        )}
      </section>
    );
  }

  const statusLabel = isClosed ? '已改密关闭' : item.notified ? '待改密复测' : '待整改';
  const statusTone = isClosed ? 'closed' : item.notified ? 'notified' : 'pending';

  return (
    <section aria-label="弱口令" className={PANEL_SHELL}>
      <header className="shrink-0 border-b border-slate-200/75 px-5 py-4 dark:border-white/[0.07]">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 space-y-1.5">
            <div className="flex flex-wrap items-center gap-2 text-xs font-medium text-slate-500 dark:text-slate-400">
              <span className="inline-flex items-center gap-1.5 font-semibold text-violet-600 dark:text-violet-300">
                <KeyRound className="size-3.5" aria-hidden="true" />
                弱口令
              </span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <span className="font-mono font-semibold tabular-nums text-slate-700 dark:text-slate-200">
                {item.cve || item.id}
              </span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <span>{item.protocol}</span>
            </div>
            <h3 className="text-[16px] font-semibold leading-snug tracking-tight text-slate-950 [overflow-wrap:anywhere] dark:text-white">
              {item.title}
            </h3>
          </div>
          <StatusIndicator label={statusLabel} tone={statusTone} />
        </div>
      </header>

      <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-5 workspace-scroll">
        <dl className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          <MetricCell label="影响主机" value={host} mono />
          <MetricCell label="认证协议" value={item.protocol} mono />
          <MetricCell label="风险账号" value={item.account} mono />
          <MetricCell label="口令特征（脱敏）" value={item.maskedSecret} mono />
        </dl>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="rounded-xl border border-slate-200/75 bg-slate-50/55 p-4 dark:border-white/[0.06] dark:bg-white/[0.02]">
            <h4 className="text-xs font-semibold text-slate-800 dark:text-slate-100">
              风险描述与暴露分析
            </h4>
            <p className="mt-2 text-[13px] leading-6 text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
              {item.description || '口令强度不足或复用默认凭据，存在未授权接入风险。'}
            </p>
          </div>
          <div className="rounded-xl border border-slate-200/75 bg-slate-50/55 p-4 dark:border-white/[0.06] dark:bg-white/[0.02]">
            <h4 className="text-xs font-semibold text-slate-800 dark:text-slate-100">
              整改建议
            </h4>
            <p className="mt-2 text-[13px] leading-6 text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
              {item.remediation}
            </p>
          </div>
        </div>
      </div>

      {(canEdit || item.verifiedAt) && (
        <footer className="flex shrink-0 flex-wrap items-center justify-between gap-3 border-t border-slate-200/75 bg-slate-50/60 px-5 py-3 dark:border-white/[0.07] dark:bg-white/[0.02]">
          <span className="text-xs text-slate-500 dark:text-slate-400">
            {item.verifiedAt
              ? `最近复测：${item.verifiedAt}`
              : '导出整改通知单给责任人，改密完成后复测关闭'}
          </span>
          {canEdit && (
            <div className="flex flex-wrap items-center gap-1.5">
              <button type="button" onClick={onExport} className={EXPORT_BUTTON}>
                <FileDown className="w-3 h-3 shrink-0" aria-hidden="true" />
                导出
              </button>
              <button type="button" onClick={onVerify} className={EXPORT_BUTTON}>
                <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                复测
              </button>
            </div>
          )}
        </footer>
      )}
    </section>
  );
}
