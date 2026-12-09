import React, { useMemo, useState } from 'react';
import { Check, KeyRound, Layers3, Network, Plus, ShieldAlert } from 'lucide-react';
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
  { id: 'ip-comprehensive', description: '纳管该 IP 下全部漏洞、弱口令与暴露端口' },
  { id: 'single-vuln', description: '针对单条关键漏洞发起专项阻断与复测' },
  { id: 'single-port', description: '针对单个高危端口执行微隔离收敛' },
  { id: 'single-weak-password', description: '针对单个弱口令账号限期催办改密' },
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
    () =>
      getIncidentAssetOptions(vulnRecords, assetVulns).map((option) => ({
        value: option.ip,
        label: option.label,
      })),
    [vulnRecords, assetVulns]
  );
  const asset = useMemo(
    () => resolveIncidentAsset(ip, vulnRecords, assetVulns),
    [ip, vulnRecords, assetVulns]
  );
  const risks = asset ? getIncidentAssetRisks(asset) : [];
  const eligible = risks.filter((item) => getSingleIncidentScope(item) === scope);
  const risk = eligible.find((item) => item.id === riskId);
  const isWholeAsset = scope === 'ip-comprehensive';
  const canCreate = Boolean(asset && (isWholeAsset ? risks.length > 0 : risk));

  const submit = () => {
    if (!asset) return;
    if (isWholeAsset && risks.length > 0) {
      const { ticket, isNew } = createOrUpdateIpIncident({
        ...asset,
        sourceModule: '主动协同',
      });
      onCreated(ticket, isNew);
    } else if (risk) {
      const { assetIp, hostname, businessUnit, owner } = asset;
      const { ticket, isNew } = createSingleRiskIncident({
        assetIp,
        hostname,
        businessUnit,
        owner,
        sourceModule: '主动协同',
        riskItem: risk,
      });
      onCreated(ticket, isNew);
    }
  };

  const highPortCount = asset
    ? asset.ports.filter((item) => item.portType === '高危端口').length
    : 0;
  const regularPortCount = asset ? asset.ports.length - highPortCount : 0;

  return (
    <AegisModal
      open
      onClose={onClose}
      size="wide"
      title="生成事件工单"
      subtitle="选择处置维度与目标资产，自动关联已有风险证据与责任人"
      footer={
        <>
          <AegisButton variant="default" onClick={onClose}>
            取消
          </AegisButton>
          <AegisButton
            variant="primary"
            disabled={!canCreate}
            leftIcon={<Plus className="size-3.5" />}
            onClick={submit}
          >
            生成并进入处置
          </AegisButton>
        </>
      }
    >
      <div className="space-y-4">
        <fieldset>
          <legend className="mb-2 text-xs font-semibold text-slate-700 dark:text-slate-200">
            工单类型
          </legend>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {SCOPE_OPTIONS.map(({ id, description }) => {
              const Icon = INCIDENT_SCOPE_ICONS[id];
              const selected = scope === id;
              return (
                <label
                  key={id}
                  className={`relative flex cursor-pointer items-start gap-3 rounded-xl border p-3 transition-colors ${
                    selected
                      ? 'border-violet-500/80 bg-violet-50/75 text-violet-950 dark:border-violet-400/60 dark:bg-violet-500/12 dark:text-white'
                      : 'border-slate-200/90 bg-white/60 text-slate-700 hover:border-slate-300 dark:border-white/[0.08] dark:bg-white/[0.02] dark:text-slate-200 dark:hover:border-white/[0.16]'
                  }`}
                >
                  <input
                    type="radio"
                    name="incident-scope"
                    value={id}
                    checked={selected}
                    onChange={() => {
                      setScope(id);
                      setRiskId('');
                    }}
                    className="sr-only"
                  />
                  <span
                    className={`mt-0.5 grid size-7 shrink-0 place-items-center rounded-lg ${
                      selected
                        ? 'bg-violet-600 text-white dark:bg-violet-500'
                        : 'bg-slate-100 text-slate-500 dark:bg-white/[0.06] dark:text-slate-400'
                    }`}
                  >
                    <Icon className="size-3.5" aria-hidden="true" />
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="flex items-center justify-between gap-2 text-[13px] font-semibold">
                      {INCIDENT_SCOPE_LABELS[id]}
                      {selected && (
                        <Check className="size-3.5 text-violet-600 dark:text-violet-300" aria-hidden="true" />
                      )}
                    </span>
                    <span className="mt-0.5 block text-[11px] leading-relaxed text-slate-500 dark:text-slate-400">
                      {description}
                    </span>
                  </span>
                </label>
              );
            })}
          </div>
        </fieldset>

        <AegisSelect
          label="目标资产 IP"
          required
          variant="searchable"
          value={ip}
          placeholder="选择或搜索资产 IP"
          onChange={(value) => {
            setIp(value);
            setRiskId('');
          }}
          options={assetOptions}
        />

        {asset && (
          <div className="rounded-xl border border-slate-200/80 bg-slate-50/70 px-3.5 py-2.5 text-xs dark:border-white/[0.08] dark:bg-white/[0.03]">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-slate-600 dark:text-slate-300">
              <span className="font-semibold text-slate-900 dark:text-white">{asset.hostname}</span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <span>责任人 {asset.owner}</span>
              <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
              <span>{asset.businessUnit}</span>
            </div>
            {isWholeAsset && (
              <p className="mt-1.5 font-mono text-[11.5px] tabular-nums text-slate-500 dark:text-slate-400" aria-live="polite">
                {risks.length === 0
                  ? '该 IP 暂无可纳入工单的漏洞、弱口令或端口记录。'
                  : `预计纳入：漏洞 ${asset.vulns.length} · 弱口令 ${asset.weakPasswords.length} · 高危端口 ${highPortCount} · 常规端口 ${regularPortCount}`}
              </p>
            )}
          </div>
        )}

        {!isWholeAsset && (
          <AegisSelect
            label={`选择${INCIDENT_SCOPE_LABELS[scope]}`}
            required
            variant="searchable"
            value={riskId}
            onChange={setRiskId}
            disabled={eligible.length === 0}
            placeholder={
              !asset
                ? '请先选择资产 IP'
                : eligible.length
                  ? '选择一条待处置风险记录'
                  : '该资产暂无此类风险'
            }
            options={eligible.map((item) => ({
              value: item.id,
              label: getIncidentRiskTitle(item),
            }))}
          />
        )}
      </div>
    </AegisModal>
  );
}
