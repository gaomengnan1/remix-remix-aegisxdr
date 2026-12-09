import React, { useMemo, useState } from 'react';
import { KeyRound, Layers3, Network, Plus, ShieldAlert } from 'lucide-react';
import {
  getIncidentAssetRisks,
  getSingleIncidentScope,
  INCIDENT_SCOPE_LABELS,
  IncidentRiskItem,
  IncidentScope,
  IncidentTicket,
  useIncident,
} from '../../context/IncidentContext';
import { useRiskDiscovery } from '../../context/RiskDiscoveryContext';
import { getIncidentAssetOptions, resolveIncidentAsset } from '../../data/incidentAssets';
import { AegisButton, AegisModal, AegisSelect } from '../ui';

export const INCIDENT_SCOPE_ICONS = {
  'ip-comprehensive': Layers3,
  'single-vuln': ShieldAlert,
  'single-port': Network,
  'single-weak-password': KeyRound,
};

const SCOPE_OPTIONS = [
  { id: 'ip-comprehensive', description: '该 IP 下的全部漏洞、弱口令与端口' },
  { id: 'single-vuln', description: '一条关键漏洞记录' },
  { id: 'single-port', description: '一个高危端口及协议' },
  { id: 'single-weak-password', description: '一个受影响的账号及服务' },
] as const;

export function getIncidentRiskTitle(item: IncidentRiskItem) {
  switch (item.dimension) {
    case 'vuln':
      return [item.cve, item.title].filter(Boolean).join(' · ');
    case 'port':
      return `:${item.port} · ${item.protocol}${item.service ? ` · ${item.service}` : ''}`;
    case 'weak-password':
      return [item.account, item.protocol, item.title].filter(Boolean).join(' · ');
  }
}

interface IncidentCreateModalProps {
  onClose: () => void;
  onCreated: (ticket: IncidentTicket, isNew: boolean) => void;
}

export function IncidentCreateModal({ onClose, onCreated }: IncidentCreateModalProps) {
  const { createOrUpdateIpIncident, createSingleRiskIncident } = useIncident();
  const { vulnRecords, assetVulns } = useRiskDiscovery();
  const [scope, setScope] = useState<IncidentScope>('ip-comprehensive');
  const [ip, setIp] = useState('');
  const [riskId, setRiskId] = useState('');

  const assetOptions = useMemo(
    () => getIncidentAssetOptions(vulnRecords, assetVulns).map((option) => ({ value: option.ip, label: option.label })),
    [vulnRecords, assetVulns]
  );
  const asset = useMemo(() => resolveIncidentAsset(ip, vulnRecords, assetVulns), [ip, vulnRecords, assetVulns]);
  const risks = asset ? getIncidentAssetRisks(asset) : [];
  const eligible = risks.filter((item) => getSingleIncidentScope(item) === scope);
  const risk = eligible.find((item) => item.id === riskId);
  const isWholeAsset = scope === 'ip-comprehensive';
  const canCreate = Boolean(asset && (isWholeAsset ? risks.length > 0 : risk));

  const submit = () => {
    if (!asset) return;
    if (isWholeAsset && risks.length > 0) {
      const { ticket, isNew } = createOrUpdateIpIncident({ ...asset, sourceModule: '主动协同' });
      onCreated(ticket, isNew);
    } else if (risk) {
      const { assetIp, hostname, businessUnit, owner } = asset;
      const { ticket, isNew } = createSingleRiskIncident({
        assetIp, hostname, businessUnit, owner, sourceModule: '主动协同', riskItem: risk,
      });
      onCreated(ticket, isNew);
    }
  };

  return (
    <AegisModal
      open
      onClose={onClose}
      size="wide"
      title="生成事件工单"
      footer={
        <>
          <AegisButton variant="default" onClick={onClose}>取消</AegisButton>
          <AegisButton variant="primary" disabled={!canCreate} leftIcon={<Plus className="size-4" />} onClick={submit}>
            生成并进入处置
          </AegisButton>
        </>
      }
    >
      <div className="space-y-5">
        <fieldset>
          <legend className="mb-2 text-xs font-semibold text-slate-700 dark:text-slate-200">事件类型</legend>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {SCOPE_OPTIONS.map(({ id, description }) => {
              const Icon = INCIDENT_SCOPE_ICONS[id];
              return (
                <label
                  key={id}
                  className="flex cursor-pointer items-center gap-3 rounded-xl border border-slate-200 p-3 text-slate-700 transition-colors has-checked:border-violet-500 has-checked:bg-violet-50 has-checked:text-violet-900 dark:border-white/10 dark:text-slate-200 dark:has-checked:border-violet-400 dark:has-checked:bg-violet-500/10 dark:has-checked:text-violet-200"
                >
                  <input
                    type="radio"
                    name="incident-scope"
                    value={id}
                    checked={scope === id}
                    onChange={() => { setScope(id); setRiskId(''); }}
                    className="accent-violet-600"
                  />
                  <Icon className="size-4 shrink-0" aria-hidden="true" />
                  <span className="min-w-0">
                    <span className="block text-[13px] font-semibold">{INCIDENT_SCOPE_LABELS[id]}</span>
                    <span className="block text-[11px] text-slate-500 dark:text-slate-400">{description}</span>
                  </span>
                </label>
              );
            })}
          </div>
        </fieldset>

        <AegisSelect
          label="资产 IP"
          required
          variant="searchable"
          value={ip}
          placeholder="选择或搜索资产 IP"
          onChange={(value) => { setIp(value); setRiskId(''); }}
          options={assetOptions}
        />

        {asset && (
          <div className="rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs text-slate-600 dark:border-white/10 dark:bg-white/[0.03] dark:text-slate-300">
            <span className="font-medium text-slate-900 dark:text-slate-100">{asset.hostname}</span>
            <span className="mx-2 text-slate-400">·</span>
            <span>责任人 {asset.owner}</span>
            <span className="mx-2 text-slate-400">·</span>
            <span>{asset.businessUnit}</span>
          </div>
        )}

        {asset && isWholeAsset && (
          <p className="text-[13px] text-slate-600 dark:text-slate-300" aria-live="polite">
            {risks.length === 0
              ? '该 IP 暂无可纳入工单的漏洞、弱口令或端口记录。'
              : `纳入 ${asset.vulns.length} 项漏洞、${asset.weakPasswords.length} 项弱口令、${asset.ports.filter((item) => item.portType === '高危端口').length} 个高危端口和 ${asset.ports.filter((item) => item.portType === '常规端口').length} 个常规端口。`}
          </p>
        )}

        {!isWholeAsset && (
          <AegisSelect
            label={INCIDENT_SCOPE_LABELS[scope]}
            required
            variant="searchable"
            value={riskId}
            onChange={setRiskId}
            disabled={eligible.length === 0}
            placeholder={!asset ? '请先选择资产 IP' : eligible.length ? '选择一条风险记录' : '该资产暂无此类风险'}
            options={eligible.map((item) => ({ value: item.id, label: getIncidentRiskTitle(item) }))}
          />
        )}
      </div>
    </AegisModal>
  );
}
