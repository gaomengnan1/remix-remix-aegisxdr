import React, { useEffect, useMemo, useState } from 'react';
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

  return (
    <AegisModal
      open={open}
      onClose={onClose}
      size="wide"
      title="下发防护规则"
      subtitle={`${vuln.cve?.trim() || '未命名漏洞'} · ${vuln.assetName}`}
      footer={
        <div className="flex items-center justify-end gap-2 w-full">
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
      }
    >
      <div className="space-y-4">
        <div className="rounded-xl border border-slate-200/80 dark:border-slate-700/60 bg-slate-50/80 dark:bg-slate-950/30 px-3 py-2.5 space-y-1">
          <p className="text-[11px] text-slate-400">关联规则</p>
          <p className="text-[13px] font-medium text-slate-800 dark:text-slate-100">{ruleName}</p>
          <p className="text-[11px] font-mono text-slate-500">{vuln.linkedRuleId}</p>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
          <div className="rounded-lg border border-slate-200/80 dark:border-slate-700/60 px-2.5 py-2">
            <p className="text-[10px] text-slate-400">源 IP</p>
            <p className="mt-0.5 text-[12px] font-mono text-slate-800 dark:text-slate-100">{srcIp}</p>
          </div>
          <div className="rounded-lg border border-slate-200/80 dark:border-slate-700/60 px-2.5 py-2">
            <p className="text-[10px] text-slate-400">源端口</p>
            <p className="mt-0.5 text-[12px] font-mono text-slate-800 dark:text-slate-100">{srcPort}</p>
          </div>
          <div className="rounded-lg border border-slate-200/80 dark:border-slate-700/60 px-2.5 py-2">
            <p className="text-[10px] text-slate-400">目的 IP</p>
            <p className="mt-0.5 text-[12px] font-mono text-slate-800 dark:text-slate-100">{dstIp}</p>
          </div>
          <div className="rounded-lg border border-slate-200/80 dark:border-slate-700/60 px-2.5 py-2">
            <p className="text-[10px] text-slate-400">目的端口</p>
            <p className="mt-0.5 text-[12px] font-mono text-slate-800 dark:text-slate-100">{dstPort}</p>
          </div>
        </div>

        <div className="space-y-2">
          <p className="text-[12px] font-medium text-slate-700 dark:text-slate-200">动作</p>
          <div className="flex flex-wrap gap-2">
            <AegisButton
              variant={action === 'alert' ? 'primary' : 'default'}
              size="table"
              onClick={() => setAction('alert')}
            >
              alert（默认）
            </AegisButton>
            <AegisButton
              variant={action === 'reject' ? 'primary' : 'default'}
              size="table"
              onClick={() => setAction('reject')}
            >
              reject（可选）
            </AegisButton>
          </div>
        </div>

        <div className="space-y-1.5">
          <p className="text-[12px] font-medium text-slate-700 dark:text-slate-200">规则预览</p>
          <pre className="rounded-xl border border-slate-800 bg-[#0b1020] px-3 py-3 text-[11px] leading-5 font-mono text-sky-200 whitespace-pre-wrap break-all">
            {ruleText}
          </pre>
        </div>
      </div>
    </AegisModal>
  );
}
