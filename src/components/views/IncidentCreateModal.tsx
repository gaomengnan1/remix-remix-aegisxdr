import React, { useMemo, useState } from 'react';
import { KeyRound, Layers3, Network, Plus, Radar, ShieldAlert } from 'lucide-react';
import {
  collectAttackSurfaceItems,
  getIncidentAssetRisks,
  getSingleIncidentScope,
  INCIDENT_SCOPE_LABELS,
  IncidentPortRisk,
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
  'attack-surface': Radar,
  'single-vuln': ShieldAlert,
  'single-port': Network,
  'single-weak-password': KeyRound,
};

const SCOPE_OPTIONS: { id: IncidentScope; description: string }[] = [
  { id: 'ip-comprehensive', description: '按资产 IP 选择，一次纳入该主机全部风险' },
  { id: 'attack-surface', description: '从攻击面端口清单中选择，并带上同端口风险' },
  { id: 'single-vuln', description: '从关键漏洞清单中选择一条进行阻断与复测' },
  { id: 'single-port', description: '从高危端口清单中选择一个进行收敛' },
  { id: 'single-weak-password', description: '从弱口令清单中选择一个账号催办改密' },
];

const PICKER_META: Record<Exclude<IncidentScope, 'ip-comprehensive'>, { label: string; placeholder: string }> = {
  'attack-surface': { label: '攻击面', placeholder: '搜索 IP、端口或服务' },
  'single-vuln': { label: '关键漏洞', placeholder: '搜索 CVE、漏洞名称或 IP' },
  'single-port': { label: '高危端口', placeholder: '搜索 IP、端口或服务' },
  'single-weak-password': { label: '弱口令', placeholder: '搜索账号、协议或 IP' },
};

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

type ResolvedAsset = NonNullable<ReturnType<typeof resolveIncidentAsset>>;

interface RiskPick {
  key: string;
  asset: ResolvedAsset;
  item: IncidentRiskItem;
}

function isAttackSurfacePort(port: IncidentPortRisk, risks: IncidentRiskItem[]) {
  if (port.portType === '高危端口' || /公网/.test(port.exposureLabel) || port.linkedVulnCves.length > 0) {
    return true;
  }
  return risks.some(
    (item) =>
      (item.dimension === 'vuln' && item.linkedPort === port.port) ||
      (item.dimension === 'weak-password' && item.port === port.port),
  );
}

function riskOptionLabel(asset: ResolvedAsset, item: IncidentRiskItem) {
  const host =
    asset.hostname && asset.hostname !== asset.assetIp
      ? `${asset.assetIp} · ${asset.hostname}`
      : asset.assetIp;
  if (item.dimension === 'port') {
    return `${asset.assetIp}:${item.port} · ${item.protocol}${item.service ? ` · ${item.service}` : ''} · ${item.exposureLabel || item.portType}`;
  }
  if (item.dimension === 'vuln') {
    return `${item.cve || item.title} · ${item.title} · ${host}`;
  }
  return `${item.account} · ${item.protocol} · ${host}`;
}

interface IncidentCreateModalProps {
  onClose: () => void;
  onCreated: (ticket: IncidentTicket, isNew: boolean) => void;
}

export function IncidentCreateModal({ onClose, onCreated }: IncidentCreateModalProps) {
  const { createOrUpdateIpIncident, createSingleRiskIncident, createAttackSurfaceIncident } = useIncident();
  const { vulnRecords, assetVulns } = useRiskDiscovery();
  const [scope, setScope] = useState<IncidentScope>('ip-comprehensive');
  const [pickKey, setPickKey] = useState('');

  const catalog = useMemo(() => {
    return getIncidentAssetOptions(vulnRecords, assetVulns).flatMap((option) => {
      const asset = resolveIncidentAsset(option.ip, vulnRecords, assetVulns);
      if (!asset) return [];
      return [{ asset, risks: getIncidentAssetRisks(asset) }];
    });
  }, [vulnRecords, assetVulns]);

  const assetOptions = useMemo(
    () =>
      catalog.map(({ asset }) => ({
        value: asset.assetIp,
        label:
          asset.hostname && asset.hostname !== asset.assetIp
            ? `${asset.assetIp} · ${asset.hostname}`
            : asset.assetIp,
      })),
    [catalog],
  );

  const riskPicks = useMemo(() => {
    const picks: Record<Exclude<IncidentScope, 'ip-comprehensive'>, RiskPick[]> = {
      'attack-surface': [],
      'single-vuln': [],
      'single-port': [],
      'single-weak-password': [],
    };
    catalog.forEach(({ asset, risks }) => {
      risks.forEach((item) => {
        const singleScope = getSingleIncidentScope(item);
        if (singleScope) {
          picks[singleScope].push({
            key: `${asset.assetIp}:${item.dimension}:${item.id}`,
            asset,
            item,
          });
        }
        if (item.dimension === 'port' && isAttackSurfacePort(item, risks)) {
          picks['attack-surface'].push({
            key: `${asset.assetIp}:surface:${item.id}`,
            asset,
            item,
          });
        }
      });
    });
    const portRank = (item: IncidentRiskItem) =>
      item.dimension === 'port'
        ? (item.portType === '高危端口' ? 0 : 2) + (/公网/.test(item.exposureLabel) ? 0 : 1)
        : 9;
    picks['attack-surface'].sort(
      (a, b) => portRank(a.item) - portRank(b.item) || a.asset.assetIp.localeCompare(b.asset.assetIp),
    );
    picks['single-port'].sort(
      (a, b) => portRank(a.item) - portRank(b.item) || a.asset.assetIp.localeCompare(b.asset.assetIp),
    );
    return picks;
  }, [catalog]);

  const scopeCounts: Record<IncidentScope, number> = {
    'ip-comprehensive': assetOptions.length,
    'attack-surface': riskPicks['attack-surface'].length,
    'single-vuln': riskPicks['single-vuln'].length,
    'single-port': riskPicks['single-port'].length,
    'single-weak-password': riskPicks['single-weak-password'].length,
  };

  const isWholeAsset = scope === 'ip-comprehensive';
  const selectedAsset = isWholeAsset ? catalog.find((entry) => entry.asset.assetIp === pickKey) : undefined;
  const selectedPick = !isWholeAsset
    ? riskPicks[scope].find((entry) => entry.key === pickKey)
    : undefined;
  const selectedRisks = selectedAsset?.risks ?? (selectedPick ? getIncidentAssetRisks(selectedPick.asset) : []);
  const selectedPort =
    selectedPick?.item.dimension === 'port' ? selectedPick.item : undefined;
  const surfaceBundle =
    scope === 'attack-surface' && selectedPort
      ? collectAttackSurfaceItems(selectedPort, selectedRisks)
      : [];
  const comprehensiveItems = selectedRisks.filter(
    (item) => item.dimension !== 'vuln' || item.severity === 'key-vuln',
  );
  const keyVulnCount = comprehensiveItems.filter((item) => item.dimension === 'vuln').length;
  const canCreate = isWholeAsset
    ? Boolean(selectedAsset && comprehensiveItems.length > 0)
    : Boolean(selectedPick);

  const submit = () => {
    if (isWholeAsset && selectedAsset && comprehensiveItems.length > 0) {
      const { ticket, isNew } = createOrUpdateIpIncident({
        ...selectedAsset.asset,
        sourceModule: '主动协同',
      });
      onCreated(ticket, isNew);
      return;
    }
    if (!selectedPick) return;
    const { asset, item } = selectedPick;
    if (scope === 'attack-surface' && item.dimension === 'port') {
      const { ticket, isNew } = createAttackSurfaceIncident({
        assetIp: asset.assetIp,
        hostname: asset.hostname,
        businessUnit: asset.businessUnit,
        owner: asset.owner,
        sourceModule: '主动协同',
        port: item,
        summaryNote: `${item.exposureLabel} · ${item.service || item.protocol}`,
      });
      onCreated(ticket, isNew);
      return;
    }
    const { ticket, isNew } = createSingleRiskIncident({
      assetIp: asset.assetIp,
      hostname: asset.hostname,
      businessUnit: asset.businessUnit,
      owner: asset.owner,
      sourceModule: '主动协同',
      riskItem: item,
    });
    onCreated(ticket, isNew);
  };

  const highPortCount = selectedRisks.filter(
    (item) => item.dimension === 'port' && item.portType === '高危端口',
  ).length;
  const surfaceVulnCount = surfaceBundle.filter((item) => item.dimension === 'vuln').length;
  const surfaceWeakCount = surfaceBundle.filter((item) => item.dimension === 'weak-password').length;
  const currentCount = scopeCounts[scope];
  const picker = isWholeAsset ? null : PICKER_META[scope];

  const footerSummary = !pickKey
    ? isWholeAsset
      ? '从资产列表中选择一台主机'
      : `从${picker?.label}清单中选择一条记录`
    : isWholeAsset && selectedAsset && selectedRisks.length === 0
      ? '该资产暂无可纳入工单的风险'
      : isWholeAsset && selectedAsset
        ? `整机综合 · ${selectedAsset.asset.assetIp} · 关键漏洞 ${keyVulnCount} · 共 ${comprehensiveItems.length} 项`
        : scope === 'attack-surface' && selectedPort
          ? `攻击面 · ${selectedPick?.asset.assetIp}:${selectedPort.port} · ${surfaceBundle.length} 项`
          : selectedPick
            ? `${INCIDENT_SCOPE_LABELS[scope]} · ${getIncidentRiskTitle(selectedPick.item)}`
            : '确认处置对象后即可生成';

  return (
    <AegisModal
      open
      onClose={onClose}
      size="ultra"
      title="手动创建事件工单"
      subtitle="整机综合按资产 IP 选择。攻击面、关键漏洞、高危端口和弱口令直接从对应清单中选择。"
      footerLeft={
        <p className="truncate text-[12px] text-slate-500 dark:text-slate-400">{footerSummary}</p>
      }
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
      <div className="grid items-start gap-4 lg:grid-cols-[228px_minmax(0,1fr)]">
        <fieldset className="min-w-0">
          <legend className="mb-2 text-xs font-semibold text-slate-700 dark:text-slate-200">
            工单类型
          </legend>
          <div className="flex flex-col gap-1.5" role="radiogroup" aria-label="工单类型">
            {SCOPE_OPTIONS.map(({ id, description }) => {
              const Icon = INCIDENT_SCOPE_ICONS[id];
              const selected = scope === id;
              const count = scopeCounts[id];
              return (
                <label
                  key={id}
                  className={`flex h-[76px] cursor-pointer items-center gap-2.5 rounded-xl border px-2.5 transition-colors ${
                    selected
                      ? 'border-violet-500/80 bg-violet-50/80 text-violet-950 dark:border-violet-400/60 dark:bg-violet-500/12 dark:text-white'
                      : 'border-slate-200/90 bg-white/70 text-slate-700 hover:border-slate-300 dark:border-white/[0.08] dark:bg-white/[0.02] dark:text-slate-200 dark:hover:border-white/[0.16]'
                  }`}
                >
                  <input
                    type="radio"
                    name="incident-scope"
                    value={id}
                    checked={selected}
                    onChange={() => {
                      setScope(id);
                      setPickKey('');
                    }}
                    className="sr-only"
                  />
                  <span
                    className={`grid size-7 shrink-0 place-items-center rounded-lg ${
                      selected
                        ? 'bg-violet-600 text-white dark:bg-violet-500'
                        : 'bg-slate-100 text-slate-500 dark:bg-white/[0.06] dark:text-slate-400'
                    }`}
                  >
                    <Icon className="size-3.5" aria-hidden="true" />
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="flex items-center justify-between gap-2 text-[13px] font-semibold leading-5">
                      <span className="truncate">{INCIDENT_SCOPE_LABELS[id]}</span>
                      <span
                        className={`shrink-0 text-right font-mono text-[11px] font-medium tabular-nums ${
                          selected
                            ? 'text-violet-600 dark:text-violet-300'
                            : 'text-slate-400 dark:text-slate-500'
                        }`}
                      >
                        {count}
                      </span>
                    </span>
                    <span className="mt-0.5 line-clamp-2 block min-h-8 text-[11px] leading-4 text-slate-500 dark:text-slate-400">
                      {description}
                    </span>
                  </span>
                </label>
              );
            })}
          </div>
        </fieldset>

        <div className="min-w-0 space-y-3">
          {isWholeAsset ? (
            <AegisSelect
              label="目标资产"
              required
              variant="searchable"
              value={pickKey}
              placeholder="搜索 IP 或主机名"
              onChange={setPickKey}
              options={assetOptions}
            />
          ) : (
            <AegisSelect
              key={scope}
              label={picker?.label}
              required
              variant="searchable"
              value={pickKey}
              placeholder={currentCount ? picker?.placeholder : '暂无可用记录'}
              disabled={currentCount === 0}
              onChange={setPickKey}
              options={riskPicks[scope].map((entry) => ({
                value: entry.key,
                label: riskOptionLabel(entry.asset, entry.item),
              }))}
            />
          )}

          {isWholeAsset && selectedAsset && (
            <>
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-xl border border-slate-200/80 bg-slate-50/80 px-3 py-2 text-xs dark:border-white/[0.08] dark:bg-white/[0.03]">
                <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-white">
                  {selectedAsset.asset.assetIp}
                </span>
                <span className="font-medium text-slate-800 dark:text-slate-100">
                  {selectedAsset.asset.hostname}
                </span>
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                <span className="text-slate-500 dark:text-slate-400">
                  {selectedAsset.asset.businessUnit || '未标注业务域'}
                </span>
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                <span className="text-slate-500 dark:text-slate-400">
                  责任人 {selectedAsset.asset.owner || '未指定'}
                </span>
              </div>
              <div className="grid grid-cols-3 gap-2">
                {[
                  { label: '关键漏洞', value: keyVulnCount, hint: '独立处置' },
                  { label: '弱口令', value: selectedAsset.asset.weakPasswords.length },
                  {
                    label: '端口',
                    value: selectedRisks.filter((item) => item.dimension === 'port').length,
                    hint: `高危 ${highPortCount}`,
                  },
                ].map((item) => (
                  <div
                    key={item.label}
                    className="rounded-xl border border-slate-200/80 bg-white/80 px-3 py-2.5 dark:border-white/[0.08] dark:bg-white/[0.03]"
                  >
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">{item.label}</p>
                    <p className="mt-0.5 font-mono text-lg font-semibold tabular-nums text-slate-900 dark:text-white">
                      {item.value}
                    </p>
                    <p className="text-[11px] text-slate-400 dark:text-slate-500">
                      {item.hint ?? (item.value > 0 ? '全部纳入' : '暂无记录')}
                    </p>
                  </div>
                ))}
              </div>
            </>
          )}

          {!isWholeAsset && !selectedPick && (
            <div className="rounded-xl border border-dashed border-slate-200 px-3 py-6 text-center text-xs text-slate-400 dark:border-white/[0.08] dark:text-slate-500">
              {currentCount
                ? `清单共 ${currentCount} 条，搜索后选择一条${picker?.label}。`
                : `当前没有可建单的${picker?.label}。`}
            </div>
          )}

          {selectedPick && (
            <div className="space-y-2 rounded-xl border border-slate-200/80 bg-slate-50/80 px-3 py-2.5 text-xs dark:border-white/[0.08] dark:bg-white/[0.03]">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-white">
                  {selectedPick.asset.assetIp}
                </span>
                <span className="font-medium text-slate-800 dark:text-slate-100">
                  {selectedPick.asset.hostname}
                </span>
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                <span className="text-slate-500 dark:text-slate-400">
                  责任人 {selectedPick.asset.owner || '未指定'}
                </span>
              </div>
              <p className="text-[13px] font-medium text-slate-900 dark:text-white">
                {getIncidentRiskTitle(selectedPick.item)}
              </p>
              <p className="text-[11.5px] leading-5 text-slate-500 dark:text-slate-400">
                {scope === 'attack-surface' && selectedPort
                  ? `将纳入该端口${surfaceVulnCount ? `、关联漏洞 ${surfaceVulnCount} 项` : ''}${surfaceWeakCount ? `、弱口令 ${surfaceWeakCount} 项` : ''}。`
                  : selectedPick.item.remediation || '按该条记录单独生成工单。'}
              </p>
            </div>
          )}
        </div>
      </div>
    </AegisModal>
  );
}
