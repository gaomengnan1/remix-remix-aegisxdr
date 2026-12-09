import React, { useEffect, useMemo, useState } from 'react';
import { BellRing, ShieldBan } from 'lucide-react';
import {
  getVulnLinkedRule,
  type HighRiskVulnRow,
} from '../../../data/workbenchData';
import { AegisButton, AegisModal } from '../../ui';

export type VulnRuleAction = 'alert' | 'reject';

interface VulnRuleDeployModalProps {
  open: boolean;
  vuln: HighRiskVulnRow | null;
  onClose: () => void;
  onDeploy?: (payload: {
    vuln: HighRiskVulnRow;
    action: VulnRuleAction;
    ruleName: string;
    ruleText: string;
  }) => void;
}

const ACTION_OPTIONS: {
  id: VulnRuleAction;
  label: string;
  hint: string;
  icon: React.ReactNode;
  activeClass: string;
  iconClass: string;
  ringClass: string;
}[] = [
  {
    id: 'alert',
    label: '告警',
    hint: '命中后记录并告警，不中断流量',
    icon: <BellRing className="w-4 h-4" />,
    activeClass:
      'border-amber-400/70 bg-amber-50/90 dark:border-amber-400/45 dark:bg-amber-500/[0.14] shadow-[0_8px_20px_-12px_rgba(245,158,11,0.55)]',
    iconClass: 'bg-amber-500/15 text-amber-700 dark:bg-amber-500/25 dark:text-amber-300',
    ringClass: 'ring-amber-400/40',
  },
  {
    id: 'reject',
    label: '阻断',
    hint: '命中后直接拦截，阻止访问落地',
    icon: <ShieldBan className="w-4 h-4" />,
    activeClass:
      'border-rose-400/70 bg-rose-50/90 dark:border-rose-400/45 dark:bg-rose-500/[0.14] shadow-[0_8px_20px_-12px_rgba(244,63,94,0.55)]',
    iconClass: 'bg-rose-500/15 text-rose-700 dark:bg-rose-500/25 dark:text-rose-300',
    ringClass: 'ring-rose-400/40',
  },
];

function MetaCell({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0">
      <p className="text-[10px] text-slate-400 dark:text-slate-500">{label}</p>
      <p
        title={value}
        className="mt-0.5 text-[12px] font-mono tabular-nums text-slate-700 dark:text-slate-200 truncate"
      >
        {value}
      </p>
    </div>
  );
}

export function VulnRuleDeployModal({
  open,
  vuln,
  onClose,
  onDeploy,
}: VulnRuleDeployModalProps) {
  const [action, setAction] = useState<VulnRuleAction>('alert');

  useEffect(() => {
    setAction('alert');
  }, [vuln?.id]);

  const linked = useMemo(
    () => (vuln ? getVulnLinkedRule(vuln.linkedRuleId) : null),
    [vuln],
  );

  if (!vuln || !linked) return null;

  const srcIp = 'any';
  const srcPort = 'ANY';
  const dstIp = vuln.assetIp;
  const dstPort = String(vuln.assetPort);
  const ruleName = linked.name;
  const proto = linked.protocol || 'tcp';
  const sidHint = vuln.linkedRuleId?.replace(/\D/g, '') || '900001';
  const msg = `${vuln.cve?.trim() || vuln.title || vuln.id} ${ruleName}`.trim();
  const ruleText = `${action} ${proto} ${srcIp} ${srcPort.toLowerCase()} -> ${dstIp} ${dstPort} (msg:"${msg}"; sid:${sidHint}; rev:1;)`;
  const actionLabel = action === 'alert' ? '告警' : '阻断';

  return (
    <AegisModal
      open={open}
      onClose={onClose}
      size="standard"
      title="下发防护规则"
      subtitle={`${vuln.cve?.trim() || '未命名漏洞'} · ${vuln.assetName}`}
      footer={
        <div className="flex items-center justify-between gap-3 w-full">
          <p className="text-[11.5px] text-slate-400 dark:text-slate-500 truncate">
            将以「
            <span
              className={
                action === 'alert'
                  ? 'text-amber-600 dark:text-amber-400 font-medium'
                  : 'text-rose-600 dark:text-rose-400 font-medium'
              }
            >
              {actionLabel}
            </span>
            」动作下发
          </p>
          <div className="flex items-center gap-2 shrink-0">
            <AegisButton variant="default" onClick={onClose}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              onClick={() => {
                onDeploy?.({ vuln, action, ruleName, ruleText });
                onClose();
              }}
            >
              确认下发
            </AegisButton>
          </div>
        </div>
      }
    >
      <div className="space-y-4">
        {/* 处置动作：主焦点 */}
        <section>
          <div className="flex items-end justify-between gap-2 mb-2">
            <div>
              <p className="text-[13px] font-semibold text-slate-900 dark:text-white">
                处置动作
              </p>
              <p className="mt-0.5 text-[11.5px] text-slate-400 dark:text-slate-500">
                请选择规则命中后的执行策略，这是本次下发的核心配置
              </p>
            </div>
            <span className="shrink-0 text-[10.5px] font-medium text-violet-600 dark:text-violet-300 bg-violet-500/10 dark:bg-violet-500/15 px-1.5 py-0.5 rounded-md">
              必选
            </span>
          </div>

          <div className="grid grid-cols-2 gap-2.5" role="radiogroup" aria-label="处置动作">
            {ACTION_OPTIONS.map((opt) => {
              const selected = action === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  onClick={() => setAction(opt.id)}
                  className={`relative text-left rounded-2xl border px-3.5 py-3 transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 ${
                    selected
                      ? `${opt.activeClass} ${opt.ringClass} ring-2`
                      : 'border-slate-200/85 dark:border-white/[0.10] bg-white/70 dark:bg-white/[0.03] hover:border-slate-300 dark:hover:border-white/20 hover:bg-white dark:hover:bg-white/[0.05]'
                  }`}
                >
                  <div className="flex items-start gap-2.5">
                    <span
                      className={`w-8 h-8 rounded-xl flex items-center justify-center shrink-0 ${
                        selected
                          ? opt.iconClass
                          : 'bg-slate-100/90 dark:bg-white/[0.06] text-slate-500 dark:text-slate-400'
                      }`}
                    >
                      {opt.icon}
                    </span>
                    <div className="min-w-0 pt-0.5">
                      <div className="flex items-center gap-1.5">
                        <span
                          className={`text-[14px] font-semibold tracking-tight ${
                            selected
                              ? 'text-slate-900 dark:text-white'
                              : 'text-slate-700 dark:text-slate-200'
                          }`}
                        >
                          {opt.label}
                        </span>
                        {selected && (
                          <span className="text-[10px] font-medium px-1.5 py-0.5 rounded-full bg-white/80 dark:bg-black/20 text-slate-600 dark:text-slate-200">
                            已选
                          </span>
                        )}
                      </div>
                      <p className="mt-1 text-[11.5px] leading-snug text-slate-500 dark:text-slate-400">
                        {opt.hint}
                      </p>
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </section>

        {/* 规则上下文：次要信息 */}
        <section className="rounded-2xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/70 dark:bg-white/[0.025] px-3.5 py-3 space-y-3">
          <div className="flex items-start justify-between gap-3">
            <div className="min-w-0">
              <p className="text-[11px] text-slate-400 dark:text-slate-500">关联规则</p>
              <p className="mt-0.5 text-[13px] font-medium text-slate-800 dark:text-slate-100 truncate">
                {ruleName}
              </p>
            </div>
            <span className="shrink-0 px-2 py-0.5 rounded-md bg-white/90 dark:bg-white/[0.06] border border-slate-200/70 dark:border-white/[0.08] font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
              {vuln.linkedRuleId}
            </span>
          </div>

          <div className="grid grid-cols-4 gap-x-3 gap-y-2 pt-2.5 border-t border-slate-200/70 dark:border-white/[0.06]">
            <MetaCell label="源 IP" value={srcIp} />
            <MetaCell label="源端口" value={srcPort} />
            <MetaCell label="目的 IP" value={dstIp} />
            <MetaCell label="目的端口" value={dstPort} />
          </div>
        </section>

        {/* 规则预览 */}
        <section>
          <div className="flex items-center justify-between gap-2 mb-1.5">
            <p className="text-[12px] font-medium text-slate-600 dark:text-slate-300">规则预览</p>
            <span className="text-[10.5px] font-mono text-slate-400 dark:text-slate-500">
              {proto.toUpperCase()} · sid:{sidHint}
            </span>
          </div>
          <pre className="rounded-xl border border-slate-800/80 dark:border-white/[0.08] bg-[#0b1020] px-3 py-2.5 text-[11px] leading-[1.55] font-mono text-sky-200/90 whitespace-pre-wrap break-all max-h-[76px] overflow-y-auto workspace-scroll">
            {ruleText}
          </pre>
        </section>
      </div>
    </AegisModal>
  );
}
