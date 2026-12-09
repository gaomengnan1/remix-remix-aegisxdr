import {
  BellRing,
  CheckCircle2,
  ClipboardCheck,
  KeyRound,
  Network,
  Radar,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
} from 'lucide-react';
import type { IncidentRiskItem, IncidentVulnRisk } from '../../context/IncidentContext';
import { VulnLevelText } from '../common/SecurityPrimitives';
import { AegisButton } from '../ui';

interface SingleIncidentRiskPanelProps {
  item: IncidentRiskItem;
  assetIp: string;
  relatedVulns?: IncidentVulnRisk[];
  readOnly: boolean;
  onVerify: () => void;
  onDeployRule: (mode: 'alert' | 'block') => void;
  onConverge: () => void;
  onProbe: () => void;
  onNotify: () => void;
}

const ACTION_ICON = 'size-3.5';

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

export function SingleIncidentRiskPanel({
  item,
  assetIp,
  relatedVulns = [],
  readOnly,
  onVerify,
  onDeployRule,
  onConverge,
  onProbe,
  onNotify,
}: SingleIncidentRiskPanelProps) {
  const isClosed = item.status === 'resolved' || item.status === 'converged';
  const canEdit = !readOnly && !isClosed;
  const host = formatHost(assetIp);

  if (item.dimension === 'vuln') {
    const statusLabel = {
      open: '未修复',
      ruled: item.ruleAction === 'block' ? '已阻断 · 待复测' : item.ruleAction === 'alert' ? '已下发告警' : '已下发规则',
      converged: '暴露面已收敛',
      resolved: '已修复',
    }[item.status];

    return (
      <section
        aria-label="关键漏洞"
        className="min-h-0 min-w-0 overflow-hidden rounded-2xl border border-slate-200/90 bg-white/92 backdrop-blur-xl dark:border-white/[0.08] dark:bg-[#161F33]/88"
      >
        <header className="border-b border-slate-200/75 px-4 py-3.5 sm:px-5 dark:border-white/[0.07]">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 space-y-2">
              <p className="flex items-center gap-2 text-xs font-semibold text-slate-600 dark:text-slate-300">
                <span className="grid size-7 place-items-center rounded-lg bg-rose-50 text-rose-700 dark:bg-rose-500/15 dark:text-rose-300">
                  <ShieldAlert className="size-3.5" aria-hidden="true" />
                </span>
                关键漏洞
              </p>
              <h3 className="text-[15px] font-semibold leading-snug tracking-tight text-slate-950 [overflow-wrap:anywhere] dark:text-white">
                {item.title}
              </h3>
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[12px] text-slate-500 dark:text-slate-400">
                {item.cve && (
                  <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums text-slate-700 dark:bg-white/[0.07] dark:text-slate-200">
                    {item.cve}
                  </span>
                )}
                <span>
                  影响 IP <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200">{host}</span>
                </span>
                {item.linkedPort != null && (
                  <>
                    <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                    <span>
                      影响端口{' '}
                      <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200">{item.linkedPort}</span>
                    </span>
                  </>
                )}
              </div>
            </div>
            <span
              className={[
                'inline-flex shrink-0 items-center gap-1 rounded-md px-1.5 py-0.5 text-[11px] font-semibold',
                isClosed
                  ? 'bg-emerald-50 text-emerald-800 dark:bg-emerald-400/12 dark:text-emerald-300'
                  : item.status === 'ruled'
                    ? 'bg-violet-50 text-violet-800 dark:bg-violet-400/12 dark:text-violet-300'
                    : 'bg-rose-50 text-rose-800 dark:bg-rose-400/12 dark:text-rose-300',
              ].join(' ')}
              aria-live="polite"
            >
              {isClosed ? <CheckCircle2 className="size-3" aria-hidden="true" /> : <span className="size-1.5 rounded-full bg-current" aria-hidden="true" />}
              {statusLabel}
            </span>
          </div>
        </header>

        <div className="space-y-3 px-4 py-4 sm:px-5">
          <div className="grid grid-cols-[4.5rem_minmax(0,1fr)] gap-x-3 gap-y-2.5 rounded-xl border border-slate-200/80 bg-slate-50/60 px-3.5 py-3 text-[12.5px] leading-relaxed dark:border-white/[0.07] dark:bg-white/[0.025]">
            <span className="pt-0.5 text-slate-400 dark:text-slate-500">漏洞描述</span>
            <p className="text-slate-700 [overflow-wrap:anywhere] dark:text-slate-300">
              {item.description || '暂无漏洞描述'}
            </p>
            <span className="pt-0.5 text-slate-400 dark:text-slate-500">修复建议</span>
            <p className="text-slate-700 [overflow-wrap:anywhere] dark:text-slate-300">
              {item.remediation || '暂无修复建议'}
            </p>
          </div>
        </div>

        {canEdit && (
          <footer className="flex flex-wrap items-center justify-end gap-1.5 border-t border-slate-200/80 bg-slate-50/70 px-4 py-3 sm:px-5 dark:border-white/[0.08] dark:bg-white/[0.03]">
            <AegisButton
              variant="outline"
              size="table"
              leftIcon={<ShieldBan className={ACTION_ICON} />}
              onClick={() => onDeployRule('block')}
              disabled={item.ruleAction === 'block'}
            >
              下发阻断
            </AegisButton>
            <AegisButton
              variant="outline"
              size="table"
              leftIcon={<BellRing className={ACTION_ICON} />}
              onClick={() => onDeployRule('alert')}
              disabled={item.ruleAction === 'alert'}
            >
              下发告警
            </AegisButton>
            <AegisButton
              variant="outline"
              size="table"
              leftIcon={<ShieldCheck className={ACTION_ICON} />}
              onClick={onVerify}
            >
              复测
            </AegisButton>
          </footer>
        )}
      </section>
    );
  }

  if (item.dimension === 'port') {
    const vulnCount = relatedVulns.length || item.linkedVulnCves.length;
    const target = `${host}:${item.port}`;
    const statusLabel = { open: '未收敛', converged: '已收敛', resolved: '已关闭' }[item.status];

    return (
      <section
        aria-label={item.portType}
        className="flex min-h-0 min-w-0 flex-col overflow-hidden rounded-2xl border border-slate-200/90 bg-white/92 backdrop-blur-xl dark:border-white/[0.08] dark:bg-[#161F33]/88"
      >
        <header className="shrink-0 border-b border-slate-200/75 px-4 py-3.5 sm:px-5 dark:border-white/[0.07]">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 space-y-2">
              <p className="flex items-center gap-2 text-xs font-semibold text-slate-600 dark:text-slate-300">
                <span className="grid size-7 place-items-center rounded-lg bg-amber-50 text-amber-700 dark:bg-amber-500/15 dark:text-amber-300">
                  <Network className="size-3.5" aria-hidden="true" />
                </span>
                {item.portType}
              </p>
              <h3 className="flex flex-wrap items-baseline gap-x-2 text-[15px] font-semibold leading-snug tracking-tight text-slate-950 dark:text-white">
                <span className="font-mono tabular-nums">:{item.port}</span>
                <span>{item.service}</span>
              </h3>
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[12px] text-slate-500 dark:text-slate-400">
                <span>
                  版本 <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200">{item.version || '未知'}</span>
                </span>
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                <span>
                  指纹 <span className="font-mono text-slate-700 dark:text-slate-200">{item.fingerprint || item.service || '—'}</span>
                </span>
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                <span>
                  漏洞 <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200">{vulnCount}</span>
                </span>
              </div>
            </div>
            <div className="flex shrink-0 flex-wrap items-center gap-1.5">
              <span
                className={`rounded px-1.5 py-0.5 text-[11px] font-medium ${
                  item.liveness === 'alive'
                    ? 'bg-rose-500/10 text-rose-700 dark:text-rose-300'
                    : item.liveness === 'dead'
                      ? 'bg-slate-100 text-slate-600 dark:bg-white/[0.06] dark:text-slate-400'
                      : 'bg-amber-500/10 text-amber-700 dark:text-amber-300'
                }`}
              >
                {{ alive: '存活', dead: '不存活', unknown: '待核验' }[item.liveness]}
              </span>
              <span
                className={[
                  'inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[11px] font-semibold',
                  isClosed
                    ? 'bg-emerald-50 text-emerald-800 dark:bg-emerald-400/12 dark:text-emerald-300'
                    : 'bg-amber-50 text-amber-800 dark:bg-amber-400/12 dark:text-amber-300',
                ].join(' ')}
                aria-live="polite"
              >
                {isClosed ? <CheckCircle2 className="size-3" aria-hidden="true" /> : <span className="size-1.5 rounded-full bg-current" aria-hidden="true" />}
                {statusLabel}
              </span>
            </div>
          </div>
        </header>

        <div className="min-h-0 flex-1 space-y-3 overflow-y-auto px-4 py-4 workspace-scroll sm:px-5">
          <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
            端口关联漏洞 · {relatedVulns.length || item.linkedVulnCves.length} 项
          </p>
          {relatedVulns.length === 0 ? (
            <p className="rounded-xl border border-dashed border-slate-200/90 px-3.5 py-4 text-[12px] text-slate-500 dark:border-white/10 dark:text-slate-400">
              {item.linkedVulnCves.length > 0
                ? `关联 CVE：${item.linkedVulnCves.join(' · ')}（明细未同步到工单）`
                : '当前端口暂无关联漏洞明细。'}
            </p>
          ) : (
            relatedVulns.map((vuln) => (
              <article
                key={vuln.id}
                className="rounded-xl border border-slate-200/80 bg-slate-50/60 px-3.5 py-3 dark:border-white/[0.07] dark:bg-white/[0.025]"
              >
                <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                  <p className="min-w-0 text-[13px] font-semibold leading-5 text-slate-900 dark:text-white">
                    {vuln.title}
                  </p>
                  {vuln.cve && (
                    <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums text-slate-700 dark:bg-white/[0.07] dark:text-slate-200">
                      {vuln.cve}
                    </span>
                  )}
                  <span className="rounded-md bg-slate-100 px-1.5 py-0.5 text-[11px] font-semibold text-slate-700 dark:bg-white/[0.07] dark:text-slate-200">
                    {vulnStatusLabel(vuln)}
                  </span>
                  <VulnLevelText level={vuln.severity} />
                </div>
                <div className="mt-1.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11.5px] text-slate-500 dark:text-slate-400">
                  <span>
                    影响目标 <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200">{target}</span>
                  </span>
                  <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                  <span>风险类型 {inferVulnRiskType(vuln.title, vuln.description)}</span>
                </div>
                <div className="mt-2.5 grid grid-cols-[4.5rem_minmax(0,1fr)] gap-x-3 gap-y-2 text-[12px] leading-relaxed">
                  <span className="pt-0.5 text-slate-400 dark:text-slate-500">漏洞描述</span>
                  <p className="text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
                    {vuln.description || '暂无漏洞描述'}
                  </p>
                  <span className="pt-0.5 text-slate-400 dark:text-slate-500">修复建议</span>
                  <p className="text-slate-600 [overflow-wrap:anywhere] dark:text-slate-300">
                    {vuln.remediation || '暂无修复建议'}
                  </p>
                </div>
              </article>
            ))
          )}
        </div>

        {!readOnly && (
          <footer className="flex shrink-0 flex-wrap items-center justify-end gap-1.5 border-t border-slate-200/80 bg-slate-50/70 px-4 py-3 sm:px-5 dark:border-white/[0.08] dark:bg-white/[0.03]">
            {canEdit && (
              <AegisButton variant="subtle" size="table" leftIcon={<ShieldBan className={ACTION_ICON} />} onClick={onConverge}>
                收敛
              </AegisButton>
            )}
            <AegisButton variant="outline" size="table" leftIcon={<Radar className={ACTION_ICON} />} onClick={onProbe}>
              记录探测
            </AegisButton>
          </footer>
        )}
      </section>
    );
  }

  const statusLabel = isClosed ? '已改密关闭' : item.notified ? '待改密复测' : '待整改';

  return (
    <section
      aria-label="弱口令"
      className="min-h-0 min-w-0 overflow-hidden rounded-2xl border border-slate-200/90 bg-white/92 backdrop-blur-xl dark:border-white/[0.08] dark:bg-[#161F33]/88"
    >
      <header className="border-b border-slate-200/75 px-4 py-3.5 sm:px-5 dark:border-white/[0.07]">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 space-y-2">
            <p className="flex items-center gap-2 text-xs font-semibold text-slate-600 dark:text-slate-300">
              <span className="grid size-7 place-items-center rounded-lg bg-violet-50 text-violet-700 dark:bg-violet-500/15 dark:text-violet-300">
                <KeyRound className="size-3.5" aria-hidden="true" />
              </span>
              弱口令
            </p>
            <h3 className="text-[15px] font-semibold leading-snug tracking-tight text-slate-950 [overflow-wrap:anywhere] dark:text-white">
              {item.title}
            </h3>
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[12px] text-slate-500 dark:text-slate-400">
              <span className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-[11px] font-medium tabular-nums text-slate-700 dark:bg-white/[0.07] dark:text-slate-200">
                {item.cve || item.id}
              </span>
              <span>
                影响目标 <span className="font-mono tabular-nums text-slate-700 dark:text-slate-200">{host}</span>
              </span>
            </div>
          </div>
          <span
            className={[
              'inline-flex shrink-0 items-center gap-1 rounded-md px-1.5 py-0.5 text-[11px] font-semibold',
              isClosed
                ? 'bg-emerald-50 text-emerald-800 dark:bg-emerald-400/12 dark:text-emerald-300'
                : item.notified
                  ? 'bg-sky-50 text-sky-800 dark:bg-sky-400/12 dark:text-sky-300'
                  : 'bg-amber-50 text-amber-800 dark:bg-amber-400/12 dark:text-amber-300',
            ].join(' ')}
            aria-live="polite"
          >
            {isClosed ? <CheckCircle2 className="size-3" aria-hidden="true" /> : <span className="size-1.5 rounded-full bg-current" aria-hidden="true" />}
            {statusLabel}
          </span>
        </div>
      </header>

      <div className="space-y-3 px-4 py-4 sm:px-5">
        <div className="grid grid-cols-[4.5rem_minmax(0,1fr)] gap-x-3 gap-y-2.5 rounded-xl border border-slate-200/80 bg-slate-50/60 px-3.5 py-3 text-[12.5px] leading-relaxed dark:border-white/[0.07] dark:bg-white/[0.025]">
          <span className="pt-0.5 text-slate-400 dark:text-slate-500">漏洞描述</span>
          <p className="text-slate-700 [overflow-wrap:anywhere] dark:text-slate-300">
            {item.description || '口令强度不足或复用默认凭据，存在未授权接入风险。'}
          </p>
          <span className="pt-0.5 text-slate-400 dark:text-slate-500">账号密码</span>
          <p className="font-mono font-medium text-slate-800 dark:text-slate-100">
            <span className="rounded bg-slate-100/90 px-1.5 py-[1px] dark:bg-white/[0.06]">
              {item.account} / {item.maskedSecret}
            </span>
          </p>
        </div>
      </div>

      {canEdit && (
        <footer className="flex flex-wrap items-center justify-end gap-1.5 border-t border-slate-200/80 bg-slate-50/70 px-4 py-3 sm:px-5 dark:border-white/[0.08] dark:bg-white/[0.03]">
          <AegisButton variant="outline" size="table" leftIcon={<ClipboardCheck className={ACTION_ICON} />} onClick={onVerify}>
            复测
          </AegisButton>
          <AegisButton variant="outline" size="table" leftIcon={<BellRing className={ACTION_ICON} />} onClick={onNotify}>
            {item.notified ? '再次催办' : '通知改密'}
          </AegisButton>
        </footer>
      )}
    </section>
  );
}
