import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  History,
  RotateCcw,
  Send,
  Shield,
  ShieldAlert,
  X,
  XCircle,
} from 'lucide-react';
import { AssetPort, NetworkAsset, NetworkSubnet, NetworkZone } from '../types/topology';
import {
  DeleteAllImpactPreview,
  EnrichedRealRelation,
  HiddenRelationItem,
  PolicyDeployItemResult,
  PolicyEngineKind,
  PolicyKind,
  PolicyScopeType,
  PolicySimulationDelta,
  RelationDecision,
  UnifiedPolicyRule,
  View1Snapshot,
  View2HistoryLog,
  View2VersionSnapshot,
  View3VersionSnapshot,
  ViewKey,
} from '../types/threeView';

// =========================================================================
// 1. POLICY ADD / EDIT MODAL
// =========================================================================
interface PolicyEditorModalProps {
  open: boolean;
  initialPolicy: UnifiedPolicyRule | null;
  presetTarget?: { asset: NetworkAsset; port: AssetPort; kind: PolicyKind } | null;
  zones: NetworkZone[];
  subnets: NetworkSubnet[];
  assets: NetworkAsset[];
  onClose: () => void;
  onSaveDraft: (draft: {
    id?: string;
    kind: PolicyKind;
    engine: PolicyEngineKind;
    srcScopeType: PolicyScopeType;
    srcScopeId: string;
    srcLabel: string;
    dstAsset: NetworkAsset;
    dstPort: AssetPort;
    note: string;
  }) => void;
}

export const PolicyEditorModal: React.FC<PolicyEditorModalProps> = ({
  open,
  initialPolicy,
  presetTarget,
  zones,
  subnets,
  assets,
  onClose,
  onSaveDraft,
}) => {
  const firstAsset = presetTarget?.asset ?? assets.find((a) => a.ip === initialPolicy?.dstIp) ?? assets[0];
  const [kind, setKind] = useState<PolicyKind>(
    initialPolicy?.kind ?? presetTarget?.kind ?? 'whitelist'
  );
  const [engine, setEngine] = useState<PolicyEngineKind>(initialPolicy?.engine ?? 'microseg');
  const [srcScopeType, setSrcScopeType] = useState<PolicyScopeType>(
    initialPolicy?.kind === 'all_blacklist' || presetTarget?.kind === 'all_blacklist'
      ? 'all'
      : initialPolicy?.srcScopeType ?? 'ip'
  );
  const [srcScopeId, setSrcScopeId] = useState<string>(
    initialPolicy?.srcScopeId ?? assets[1]?.ip ?? assets[0]?.ip ?? ''
  );
  const [dstAssetId, setDstAssetId] = useState<string>(firstAsset?.id ?? '');
  const selectedDstAsset = assets.find((a) => a.id === dstAssetId) ?? firstAsset;
  const [dstPortId, setDstPortId] = useState<string>(
    initialPolicy?.dstPortId ?? presetTarget?.port.id ?? selectedDstAsset?.ports[0]?.id ?? ''
  );
  const [note, setNote] = useState<string>(initialPolicy?.note ?? '');

  if (!open || !selectedDstAsset) return null;

  const isAll = kind === 'all_blacklist';
  const effectiveSrcType: PolicyScopeType = isAll ? 'all' : srcScopeType === 'all' ? 'ip' : srcScopeType;
  const effectiveDstPort =
    selectedDstAsset.ports.find((p) => p.id === dstPortId) ?? selectedDstAsset.ports[0];

  const resolveSrcLabel = () => {
    if (effectiveSrcType === 'all') return 'ALL (0.0.0.0/0)';
    if (effectiveSrcType === 'zone') {
      return zones.find((z) => z.id === srcScopeId)?.name ?? zones[0]?.name ?? '区域';
    }
    if (effectiveSrcType === 'subnet') {
      return subnets.find((s) => s.id === srcScopeId)?.cidr ?? subnets[0]?.cidr ?? '网段';
    }
    return srcScopeId || assets[0]?.ip || '';
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm">
      <div className="aegis-panel w-full max-w-md rounded-2xl p-4 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-700/60 pb-2.5">
          <div className="text-[13px] font-semibold text-white">
            {initialPolicy ? '编辑策略（生成修改草稿）' : '新增策略草稿'}
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-3 space-y-3 text-[11.5px]">
          <div className="grid grid-cols-3 gap-1.5">
            {(
              [
                ['whitelist', '白名单允许'],
                ['single_blacklist', '单条黑名单'],
                ['all_blacklist', 'ALL 兜底黑名单'],
              ] as const
            ).map(([k, lbl]) => (
              <button
                key={k}
                type="button"
                onClick={() => {
                  setKind(k);
                  if (k === 'all_blacklist') setSrcScopeType('all');
                  else if (srcScopeType === 'all') setSrcScopeType('ip');
                }}
                className={`rounded-xl border px-2 py-1.5 text-[10.5px] font-medium cursor-pointer ${
                  kind === k
                    ? 'border-indigo-400 bg-indigo-500/25 text-white'
                    : 'border-slate-700 bg-slate-950/60 text-slate-400'
                }`}
              >
                {lbl}
              </button>
            ))}
          </div>

          <div className="grid grid-cols-2 gap-2">
            <div>
              <div className="mb-1 text-[10.5px] text-slate-400">执行引擎</div>
              <select
                value={engine}
                onChange={(e) => setEngine(e.target.value as PolicyEngineKind)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100 outline-none"
              >
                <option value="microseg">主机微隔离 (Agent)</option>
                <option value="firewall">边界防火墙控制器</option>
              </select>
            </div>
            <div>
              <div className="mb-1 text-[10.5px] text-slate-400">源范围类型</div>
              <select
                disabled={isAll}
                value={effectiveSrcType}
                onChange={(e) => {
                  const t = e.target.value as PolicyScopeType;
                  setSrcScopeType(t);
                  if (t === 'zone') setSrcScopeId(zones[0]?.id ?? '');
                  else if (t === 'subnet') setSrcScopeId(subnets[0]?.id ?? '');
                  else if (t === 'ip') setSrcScopeId(assets[0]?.ip ?? '');
                }}
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100 outline-none disabled:opacity-50"
              >
                {isAll ? (
                  <option value="all">ALL (0.0.0.0/0)</option>
                ) : (
                  <>
                    <option value="ip">指定源 IP</option>
                    <option value="subnet">指定源网段</option>
                    <option value="zone">指定源区域</option>
                  </>
                )}
              </select>
            </div>
          </div>

          {!isAll && (
            <div>
              <div className="mb-1 text-[10.5px] text-slate-400">源对象</div>
              {effectiveSrcType === 'zone' ? (
                <select
                  value={srcScopeId}
                  onChange={(e) => setSrcScopeId(e.target.value)}
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100"
                >
                  {zones.map((z) => (
                    <option key={z.id} value={z.id}>
                      {z.name}
                    </option>
                  ))}
                </select>
              ) : effectiveSrcType === 'subnet' ? (
                <select
                  value={srcScopeId}
                  onChange={(e) => setSrcScopeId(e.target.value)}
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                >
                  {subnets.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.cidr} ({s.name})
                    </option>
                  ))}
                </select>
              ) : (
                <select
                  value={srcScopeId}
                  onChange={(e) => setSrcScopeId(e.target.value)}
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
                >
                  {assets.slice(0, 120).map((a) => (
                    <option key={a.id} value={a.ip}>
                      {a.ip} ({a.hostname})
                    </option>
                  ))}
                </select>
              )}
            </div>
          )}

          <div className="grid grid-cols-2 gap-2">
            <div>
              <div className="mb-1 text-[10.5px] text-slate-400">目的 IP</div>
              <select
                value={selectedDstAsset.id}
                onChange={(e) => {
                  const nextA = assets.find((a) => a.id === e.target.value);
                  setDstAssetId(e.target.value);
                  if (nextA?.ports[0]) setDstPortId(nextA.ports[0].id);
                }}
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              >
                {assets.slice(0, 120).map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.ip}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <div className="mb-1 text-[10.5px] text-slate-400">目的端口</div>
              <select
                value={effectiveDstPort?.id ?? ''}
                onChange={(e) => setDstPortId(e.target.value)}
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-slate-100"
              >
                {selectedDstAsset.ports.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.protocol}/{p.port} ({p.service})
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div>
            <div className="mb-1 text-[10.5px] text-slate-400">策略说明</div>
            <input
              type="text"
              value={note}
              onChange={(e) => setNote(e.target.value)}
              placeholder="例如：允许核心业务访问主库 / 端口 ALL 兜底防护"
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-slate-100 placeholder-slate-500 outline-none"
            />
          </div>

          {isAll && (
            <div className="rounded-xl border border-teal-500/35 bg-teal-950/30 px-2.5 py-2 text-[10.5px] text-teal-200">
              <Shield className="mr-1 inline h-3.5 w-3.5" />
              ALL 兜底黑名单在模拟预览时显示虚线预览护罩，正式下发生效后显示正式青绿色薄膜防护罩。
            </div>
          )}
        </div>

        <div className="mt-4 flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-xl border border-slate-700 px-3 py-1.5 text-[11.5px] text-slate-300 hover:bg-slate-800 cursor-pointer"
          >
            取消
          </button>
          <button
            type="button"
            disabled={!effectiveDstPort}
            onClick={() => {
              if (!effectiveDstPort) return;
              onSaveDraft({
                id: initialPolicy?.id,
                kind,
                engine,
                srcScopeType: effectiveSrcType,
                srcScopeId: effectiveSrcType === 'all' ? 'ALL' : srcScopeId || assets[0]?.ip || '',
                srcLabel: resolveSrcLabel(),
                dstAsset: selectedDstAsset,
                dstPort: effectiveDstPort,
                note: note.trim() || (isAll ? 'ALL 兜底黑名单' : '手动配置策略'),
              });
              onClose();
            }}
            className="aegis-btn-primary rounded-xl px-4 py-1.5 text-[11.5px] font-medium cursor-pointer"
          >
            保存为草稿
          </button>
        </div>
      </div>
    </div>
  );
};

// =========================================================================
// 2. DELETE ALL BLACKLIST RISK WARNING MODAL (PRD 4.6)
// =========================================================================
interface DeleteAllWarningModalProps {
  impact: DeleteAllImpactPreview | null;
  onCancel: () => void;
  onConfirmDraftDelete: (policyId: string) => void;
}

export const DeleteAllWarningModal: React.FC<DeleteAllWarningModalProps> = ({
  impact,
  onCancel,
  onConfirmDraftDelete,
}) => {
  const [ack, setAck] = useState(false);
  if (!impact) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
      <div className="aegis-panel w-full max-w-md rounded-2xl border border-amber-400/45 p-4 shadow-2xl">
        <div className="flex items-center gap-2 text-amber-300">
          <ShieldAlert className="h-5 w-5" />
          <div className="text-[13.5px] font-semibold">高风险操作：删除 ALL 兜底黑名单</div>
        </div>

        <div className="mt-3 space-y-2.5 text-[11.5px] text-slate-200">
          <div className="rounded-xl bg-slate-950/70 p-2.5 font-mono text-[11px]">
            目标端口：{impact.policy.dstLabel}
          </div>

          <div className="grid grid-cols-2 gap-2 text-[11px]">
            <div className="rounded-xl border border-slate-700/60 bg-slate-900/60 p-2">
              <div className="text-[10px] text-slate-400">保留既有白名单</div>
              <div className="font-mono text-base font-bold text-emerald-300">
                {impact.keptWhitelistCount} 条
              </div>
            </div>
            <div className="rounded-xl border border-slate-700/60 bg-slate-900/60 p-2">
              <div className="text-[10px] text-slate-400">保留单条黑名单</div>
              <div className="font-mono text-base font-bold text-slate-200">
                {impact.keptSingleBlacklistCount} 条
              </div>
            </div>
          </div>

          <div className="rounded-xl border border-amber-500/35 bg-amber-950/30 p-2.5 space-y-1 text-[10.5px] text-amber-100">
            <div>
              • 当前真实默认访问规则：
              <span className="font-semibold">
                {impact.defaultAction === 'allow' ? '默认允许' : '默认拒绝'}
              </span>
            </div>
            <div>
              • 预计可能恢复可达的未配置源 IP：
              <span className="font-mono font-bold text-amber-300">
                {impact.estimatedRestoredSources} 个
              </span>
            </div>
            {impact.sampleRestoredIps.length > 0 && (
              <div className="font-mono text-[10px] text-amber-200/90">
                示例：{impact.sampleRestoredIps.join(', ')}
              </div>
            )}
            <div>• 删除后将移除该端口的防护罩，但不会自动恢复历史流量记录。</div>
          </div>

          <label className="flex items-start gap-2 rounded-xl border border-slate-700/60 bg-slate-950/50 p-2 text-[10.5px] text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={ack}
              onChange={(e) => setAck(e.target.checked)}
              className="mt-0.5 accent-amber-400"
            />
            <span>我已知晓删除 ALL 兜底黑名单的影响范围，先加入待删除草稿并进入模拟预览。</span>
          </label>
        </div>

        <div className="mt-4 flex justify-end gap-2">
          <button
            type="button"
            onClick={() => {
              setAck(false);
              onCancel();
            }}
            className="rounded-xl border border-slate-700 px-3 py-1.5 text-[11.5px] text-slate-300 hover:bg-slate-800 cursor-pointer"
          >
            取消
          </button>
          <button
            type="button"
            disabled={!ack}
            onClick={() => {
              setAck(false);
              onConfirmDraftDelete(impact.policy.id);
            }}
            className="rounded-xl bg-amber-500/30 px-4 py-1.5 text-[11.5px] font-semibold text-amber-100 ring-1 ring-amber-400/60 hover:bg-amber-500/45 disabled:opacity-40 cursor-pointer"
          >
            加入删除草稿并预览
          </button>
        </div>
      </div>
    </div>
  );
};

// =========================================================================
// 3. DOUBLE-CONFIRM DEPLOY & HONEST EXECUTION RESULT MODAL (PRD 4.8)
// =========================================================================
interface DeployConfirmModalProps {
  open: boolean;
  policies: UnifiedPolicyRule[];
  isIsolatedBatch?: boolean;
  delta: PolicySimulationDelta;
  results: PolicyDeployItemResult[] | null;
  onClose: () => void;
  onExecuteDeploy: () => void;
}

export const DeployConfirmModal: React.FC<DeployConfirmModalProps> = ({
  open,
  policies,
  isIsolatedBatch = false,
  delta,
  results,
  onClose,
  onExecuteDeploy,
}) => {
  const [confirmed, setConfirmed] = useState(false);
  if (!open) return null;

  const drafts = policies.filter(
    (p) => p.status === 'draft_add' || p.status === 'draft_edit' || p.status === 'draft_delete'
  );

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
      <div className="aegis-panel w-full max-w-lg rounded-2xl p-4 shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-700/60 pb-2.5">
          <div>
            <div className="text-[13.5px] font-semibold text-white">
              {results
                ? '策略下发执行结果校验'
                : isIsolatedBatch
                ? `二次确认：仅下发本次 ${drafts.length} 条策略`
                : '二次确认：正式下发策略草稿'}
            </div>
            {!results && isIsolatedBatch && (
              <div className="mt-0.5 text-[10px] text-slate-400">
                独立下发，不影响图三其他草稿；点取消/关闭将直接撤销，不残留草稿
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={() => {
              setConfirmed(false);
              onClose();
            }}
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {!results ? (
          <div className="mt-3 space-y-3 text-[11.5px]">
            <div className="flex flex-wrap gap-2 text-[10.5px]">
              <span className="rounded-lg bg-cyan-500/20 px-2 py-1 text-cyan-200">
                新增 {delta.draftAddCount}
              </span>
              <span className="rounded-lg bg-amber-500/20 px-2 py-1 text-amber-200">
                修改 {delta.draftEditCount}
              </span>
              <span className="rounded-lg bg-rose-500/20 px-2 py-1 text-rose-200">
                删除 {delta.draftDeleteCount}
              </span>
              <span className="rounded-lg bg-emerald-500/15 px-2 py-1 text-emerald-300">
                可达变化 +{delta.addedReachableCount} / -{delta.removedReachableCount}
              </span>
            </div>

            {delta.deleteAllWarnings.length > 0 && (
              <div className="flex items-start gap-2 rounded-xl border border-amber-500/40 bg-amber-950/35 p-2.5 text-[10.5px] text-amber-100">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
                <div>
                  本次包含 <span className="font-bold">{delta.deleteAllWarnings.length}</span> 条 ALL
                  兜底黑名单删除操作，生效后对应端口防护罩将被移除。
                </div>
              </div>
            )}

            <div className="aegis-scroll max-h-52 space-y-1.5 overflow-y-auto pr-1">
              {drafts.map((d) => (
                <div
                  key={d.id}
                  className="flex items-center justify-between rounded-xl border border-slate-700/50 bg-slate-950/60 px-2.5 py-1.5 text-[10.5px]"
                >
                  <div className="min-w-0">
                    <div className="truncate font-mono text-slate-100">
                      {d.srcLabel} → {d.dstLabel}
                    </div>
                    <div className="text-[9.5px] text-slate-400">
                      {d.engine === 'microseg' ? '微隔离 Agent' : '防火墙'} ·{' '}
                      {d.kind === 'whitelist'
                        ? '白名单'
                        : d.kind === 'all_blacklist'
                        ? 'ALL 兜底黑名单'
                        : '单条黑名单'}
                    </div>
                  </div>
                  <span
                    className={`shrink-0 rounded px-1.5 py-0.5 text-[9.5px] font-semibold ${
                      d.status === 'draft_delete'
                        ? 'bg-rose-500/20 text-rose-300'
                        : d.status === 'draft_edit'
                        ? 'bg-amber-500/20 text-amber-300'
                        : 'bg-cyan-500/20 text-cyan-300'
                    }`}
                  >
                    {d.status === 'draft_delete' ? '删除' : d.status === 'draft_edit' ? '修改' : '新增'}
                  </span>
                </div>
              ))}
            </div>

            <label className="flex items-start gap-2 rounded-xl border border-slate-700/60 bg-slate-900/55 p-2.5 text-[10.5px] text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={confirmed}
                onChange={(e) => setConfirmed(e.target.checked)}
                className="mt-0.5 accent-indigo-500"
              />
              <span>
                确认执行正式下发。系统将按真实 Agent 状态逐条校验，未安装 / 离线 / 异常的节点将如实标记为失败，不伪装为已生效。
              </span>
            </label>

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={onClose}
                className="rounded-xl border border-slate-700 px-3 py-1.5 text-[11.5px] text-slate-300 cursor-pointer"
              >
                返回调整
              </button>
              <button
                type="button"
                disabled={!confirmed}
                onClick={() => {
                  setConfirmed(false);
                  onExecuteDeploy();
                }}
                className="aegis-btn-primary flex items-center gap-1 rounded-xl px-4 py-1.5 text-[11.5px] font-medium disabled:opacity-40 cursor-pointer"
              >
                <Send className="h-3.5 w-3.5" />
                正式下发并生成版本快照
              </button>
            </div>
          </div>
        ) : (
          <div className="mt-3 space-y-3 text-[11px]">
            <div className="aegis-scroll max-h-60 space-y-1.5 overflow-y-auto pr-1">
              {results.map((r) => (
                <div
                  key={`${r.policyId}-${r.operation}`}
                  className={`flex items-start gap-2 rounded-xl border p-2.5 ${
                    r.success
                      ? 'border-emerald-500/35 bg-emerald-950/25'
                      : 'border-rose-500/45 bg-rose-950/30'
                  }`}
                >
                  {r.success ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                  ) : (
                    <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                  )}
                  <div className="min-w-0 flex-1">
                    <div className="truncate font-mono text-slate-100">{r.label}</div>
                    <div className={`mt-0.5 text-[10px] ${r.success ? 'text-emerald-300' : 'text-rose-300'}`}>
                      {r.reason}
                    </div>
                  </div>
                </div>
              ))}
            </div>
            <div className="flex justify-end">
              <button
                type="button"
                onClick={onClose}
                className="aegis-btn-primary rounded-xl px-4 py-1.5 text-[11.5px] font-medium cursor-pointer"
              >
                完成
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};

// =========================================================================
// 4. UNIFIED HISTORY & VERSION COMPARISON MODAL
// =========================================================================
interface HistoryDrawerModalProps {
  open: boolean;
  activeView: ViewKey;
  onClose: () => void;
  scopedAsset?: NetworkAsset | null;
  scopedPort?: AssetPort | null;
  // View 1
  view1Snapshots: View1Snapshot[];
  onRestoreView1Snapshot: (snap: View1Snapshot) => void;
  // View 2
  view2AllRelations: EnrichedRealRelation[];
  view2HiddenRelations: HiddenRelationItem[];
  view2Logs: View2HistoryLog[];
  view2Snapshots: View2VersionSnapshot[];
  onSaveView2Snapshot: (note: string) => void;
  // View 3
  view3Snapshots: View3VersionSnapshot[];
  onPreviewView3Snapshot: (snap: View3VersionSnapshot) => void;
  onRestoreView3Snapshot: (snap: View3VersionSnapshot) => void;
}

export const HistoryDrawerModal: React.FC<HistoryDrawerModalProps> = (props) => {
  const [v1LeftId, setV1LeftId] = useState('');
  const [v1RightId, setV1RightId] = useState('');
  const [v2Tab, setV2Tab] = useState<'snapshots' | 'hidden' | 'logs' | 'all'>('snapshots');
  const [v2CompareA, setV2CompareA] = useState('');
  const [v2CompareB, setV2CompareB] = useState('');
  const [v2SnapNote, setV2SnapNote] = useState('');
  const [scopeOnlyCurrent, setScopeOnlyCurrent] = useState(true);
  const [v3CompareA, setV3CompareA] = useState('');
  const [v3CompareB, setV3CompareB] = useState('');

  const hasScope = Boolean(props.scopedAsset);
  const scopeLabel = props.scopedPort && props.scopedAsset
    ? `${props.scopedAsset.ip}:${props.scopedPort.port}`
    : props.scopedAsset
    ? props.scopedAsset.ip
    : '';

  useEffect(() => {
    if (props.open && props.scopedAsset) {
      setScopeOnlyCurrent(true);
    }
  }, [props.open, props.scopedAsset, props.scopedPort]);

  const matchesRelScope = (r: EnrichedRealRelation) => {
    if (!hasScope || !scopeOnlyCurrent) return true;
    if (props.scopedPort) return r.dstPortId === props.scopedPort.id;
    if (props.scopedAsset) return r.dstIp === props.scopedAsset.ip;
    return true;
  };

  const relById = useMemo(
    () => new Map(props.view2AllRelations.map((r) => [r.id, r])),
    [props.view2AllRelations]
  );

  // Oldest (baseline v1.0) vs newest by default
  const v2A =
    props.view2Snapshots.find((s) => s.id === v2CompareA) ??
    props.view2Snapshots[props.view2Snapshots.length - 1];
  const v2B =
    props.view2Snapshots.find((s) => s.id === v2CompareB) ?? props.view2Snapshots[0];

  const v2Diff = useMemo(() => {
    if (!v2A || !v2B) return null;
    const visA = new Set(
      v2A.visibleRelationIds.filter((id) => {
        const r = relById.get(id);
        return r ? matchesRelScope(r) : false;
      })
    );
    const visB = new Set(
      v2B.visibleRelationIds.filter((id) => {
        const r = relById.get(id);
        return r ? matchesRelScope(r) : false;
      })
    );
    const converged: Array<{ rel: EnrichedRealRelation; reason?: HiddenRelationItem['reason'] }> = [];
    const restored: EnrichedRealRelation[] = [];
    const statusChanged: Array<{
      rel: EnrichedRealRelation;
      from: RelationDecision;
      to: RelationDecision;
    }> = [];

    visA.forEach((id) => {
      const r = relById.get(id);
      if (!r) return;
      if (!visB.has(id)) {
        converged.push({ rel: r, reason: v2B.hiddenReasons[id] });
      } else {
        const dA = v2A.decisions[id] ?? r.initialDecision;
        const dB = v2B.decisions[id] ?? r.initialDecision;
        if (dA !== dB) statusChanged.push({ rel: r, from: dA, to: dB });
      }
    });
    visB.forEach((id) => {
      if (!visA.has(id)) {
        const r = relById.get(id);
        if (r) restored.push(r);
      }
    });

    return {
      countA: visA.size,
      countB: visB.size,
      converged,
      restored,
      statusChanged,
    };
  }, [v2A, v2B, relById, hasScope, scopeOnlyCurrent, props.scopedPort, props.scopedAsset]);

  const scopedHiddenRels = useMemo(
    () => props.view2HiddenRelations.filter((h) => matchesRelScope(h.relation)),
    [props.view2HiddenRelations, hasScope, scopeOnlyCurrent, props.scopedPort, props.scopedAsset]
  );

  const scopedAllRels = useMemo(
    () => props.view2AllRelations.filter((r) => matchesRelScope(r)),
    [props.view2AllRelations, hasScope, scopeOnlyCurrent, props.scopedPort, props.scopedAsset]
  );

  const v1A = props.view1Snapshots.find((s) => s.id === v1LeftId) ?? props.view1Snapshots[1];
  const v1B = props.view1Snapshots.find((s) => s.id === v1RightId) ?? props.view1Snapshots[0];

  const v3A = props.view3Snapshots.find((s) => s.id === v3CompareA) ?? props.view3Snapshots[1];
  const v3B = props.view3Snapshots.find((s) => s.id === v3CompareB) ?? props.view3Snapshots[0];

  const v3Diff = useMemo(() => {
    if (!v3A || !v3B || v3A.id === v3B.id) return null;
    const matchPol = (p: UnifiedPolicyRule) => {
      if (!hasScope || !scopeOnlyCurrent) return true;
      if (props.scopedPort && props.scopedAsset) {
        return (
          p.dstPortId === props.scopedPort.id ||
          (p.dstIp === props.scopedAsset.ip && p.dstPort === props.scopedPort.port)
        );
      }
      if (props.scopedAsset) {
        return p.dstIp === props.scopedAsset.ip || p.srcScopeId === props.scopedAsset.ip;
      }
      return true;
    };
    const listA = v3A.policies.filter(matchPol);
    const listB = v3B.policies.filter(matchPol);
    const sig = (p: UnifiedPolicyRule) => `${p.kind}|${p.srcLabel}→${p.dstLabel}`;
    const setA = new Set(listA.map(sig));
    const setB = new Set(listB.map(sig));
    return {
      added: listB.filter((p) => !setA.has(sig(p))),
      removed: listA.filter((p) => !setB.has(sig(p))),
    };
  }, [v3A, v3B, hasScope, scopeOnlyCurrent, props.scopedPort, props.scopedAsset]);

  if (!props.open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm">
      <div className="aegis-panel flex max-h-[82vh] w-full max-w-3xl flex-col overflow-hidden rounded-2xl shadow-2xl">
        <div className="flex items-center justify-between border-b border-slate-700/60 px-4 py-3">
          <div className="flex items-center gap-2 text-[13.5px] font-semibold text-white">
            <History className="h-4 w-4 text-indigo-300" />
            {props.activeView === 'view1'
              ? '图一 · 模拟快照与对比'
              : props.activeView === 'view2'
              ? '图二 · 访问关系历史快照与治理审计'
              : '图三 · 只读策略版本快照与对比'}
          </div>
          <button
            type="button"
            onClick={props.onClose}
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="aegis-scroll flex-1 overflow-y-auto p-4 text-[11.5px]">
          {props.activeView === 'view1' && (
            <div className="space-y-4">
              {props.view1Snapshots.length >= 2 && v1A && v1B && (
                <div className="rounded-xl border border-indigo-500/30 bg-indigo-950/25 p-3 space-y-2">
                  <div className="flex flex-wrap items-center gap-2 text-[11px]">
                    <span className="font-semibold text-indigo-200">快照对比：</span>
                    <select
                      value={v1A.id}
                      onChange={(e) => setV1LeftId(e.target.value)}
                      className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-slate-100"
                    >
                      {props.view1Snapshots.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.version} · {s.name}
                        </option>
                      ))}
                    </select>
                    <span className="text-slate-400">vs</span>
                    <select
                      value={v1B.id}
                      onChange={(e) => setV1RightId(e.target.value)}
                      className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-slate-100"
                    >
                      {props.view1Snapshots.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.version} · {s.name}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="grid grid-cols-3 gap-2 text-center text-[10.5px]">
                    <div className="rounded-lg bg-slate-950/60 p-2">
                      <div className="text-slate-400">潜在关联对</div>
                      <div className="font-mono text-slate-100">
                        {v1A.stats.potentialPairCount} → {v1B.stats.potentialPairCount}
                      </div>
                    </div>
                    <div className="rounded-lg bg-slate-950/60 p-2">
                      <div className="text-slate-400">防火墙双向阻断</div>
                      <div className="font-mono text-teal-300">
                        {v1A.stats.blockedByFwPairCount} → {v1B.stats.blockedByFwPairCount}
                      </div>
                    </div>
                    <div className="rounded-lg bg-slate-950/60 p-2">
                      <div className="text-slate-400">防火墙规则数</div>
                      <div className="font-mono text-indigo-300">
                        {v1A.firewallRules.length} → {v1B.firewallRules.length}
                      </div>
                    </div>
                  </div>
                </div>
              )}

              <div className="space-y-2">
                {props.view1Snapshots.map((s) => (
                  <div
                    key={s.id}
                    className="flex items-center justify-between rounded-xl border border-slate-700/60 bg-slate-900/55 p-3"
                  >
                    <div>
                      <div className="font-semibold text-white">
                        {s.version} · {s.name}
                      </div>
                      <div className="text-[10.5px] text-slate-400">
                        {s.createdAt} · 关键漏洞 IP {s.stats.critAssetCount} · 潜在关联对{' '}
                        {s.stats.potentialPairCount} · 规则 {s.firewallRules.length} 条
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        props.onRestoreView1Snapshot(s);
                        props.onClose();
                      }}
                      className="flex items-center gap-1 rounded-lg bg-indigo-500/25 px-2.5 py-1 text-[10.5px] text-indigo-200 hover:bg-indigo-500/40 cursor-pointer"
                    >
                      <RotateCcw className="h-3 w-3" />
                      加载该沙盘
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {props.activeView === 'view2' && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap gap-1.5">
                  {(
                    [
                      ['snapshots', `版本快照对比 (${props.view2Snapshots.length})`],
                      ['hidden', `已隐藏拒绝/拦截 (${scopedHiddenRels.length})`],
                      ['logs', `治理日志 (${props.view2Logs.length})`],
                      ['all', `原始归档 (${scopedAllRels.length})`],
                    ] as const
                  ).map(([k, lbl]) => (
                    <button
                      key={k}
                      type="button"
                      onClick={() => setV2Tab(k)}
                      className={`rounded-lg px-2.5 py-1.5 text-[11px] font-medium cursor-pointer ${
                        v2Tab === k ? 'bg-indigo-500/30 text-white' : 'bg-slate-900 text-slate-400'
                      }`}
                    >
                      {lbl}
                    </button>
                  ))}
                </div>

                {hasScope && (
                  <div className="flex rounded-lg bg-slate-950/80 p-0.5 text-[10px]">
                    <button
                      type="button"
                      onClick={() => setScopeOnlyCurrent(true)}
                      className={`rounded-md px-2 py-1 font-mono cursor-pointer ${
                        scopeOnlyCurrent
                          ? 'bg-teal-500/25 text-teal-100'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      仅 {scopeLabel}
                    </button>
                    <button
                      type="button"
                      onClick={() => setScopeOnlyCurrent(false)}
                      className={`rounded-md px-2 py-1 cursor-pointer ${
                        !scopeOnlyCurrent
                          ? 'bg-indigo-500/30 text-white'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      全网
                    </button>
                  </div>
                )}
              </div>

              {v2Tab === 'snapshots' && (
                <div className="space-y-3">
                  {/* Manual snapshot bar */}
                  <div className="flex gap-1.5">
                    <input
                      type="text"
                      value={v2SnapNote}
                      onChange={(e) => setV2SnapNote(e.target.value)}
                      placeholder="输入备注手动保存当前访问关系快照（每次策略下发也会自动保存）"
                      className="min-w-0 flex-1 rounded-xl border border-slate-700/60 bg-slate-950/60 px-3 py-1.5 text-[11px] text-slate-100 placeholder-slate-500 outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => {
                        props.onSaveView2Snapshot(
                          v2SnapNote.trim() ||
                            (scopeOnlyCurrent && scopeLabel
                              ? `${scopeLabel} 手动快照`
                              : '手动保存访问关系快照')
                        );
                        setV2SnapNote('');
                      }}
                      className="shrink-0 rounded-xl bg-indigo-500/25 px-3 py-1.5 text-[11px] font-medium text-indigo-200 ring-1 ring-indigo-400/40 hover:bg-indigo-500/40 cursor-pointer"
                    >
                      + 保存快照
                    </button>
                  </div>

                  {/* Side-by-side version comparison */}
                  {v2A && v2B && v2Diff && (
                    <div className="rounded-xl border border-indigo-500/35 bg-indigo-950/25 p-3 space-y-2.5">
                      <div className="flex flex-wrap items-center gap-2 text-[11px]">
                        <span className="font-semibold text-indigo-200">
                          {hasScope && scopeOnlyCurrent ? `${scopeLabel} 版本对比：` : '全网版本对比：'}
                        </span>
                        <select
                          value={v2A.id}
                          onChange={(e) => setV2CompareA(e.target.value)}
                          className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-slate-100"
                        >
                          {props.view2Snapshots.map((s) => (
                            <option key={s.id} value={s.id}>
                              {s.version} · {s.summary}
                            </option>
                          ))}
                        </select>
                        <span className="text-slate-400">→</span>
                        <select
                          value={v2B.id}
                          onChange={(e) => setV2CompareB(e.target.value)}
                          className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-slate-100"
                        >
                          {props.view2Snapshots.map((s) => (
                            <option key={s.id} value={s.id}>
                              {s.version} · {s.summary}
                            </option>
                          ))}
                        </select>
                      </div>

                      <div className="grid grid-cols-3 gap-2 text-center text-[10.5px]">
                        <div className="rounded-lg bg-slate-950/65 p-2">
                          <div className="text-slate-400">可见访问关系</div>
                          <div className="font-mono text-sm font-bold text-white">
                            {v2Diff.countA} → {v2Diff.countB}
                          </div>
                        </div>
                        <div className="rounded-lg bg-slate-950/65 p-2">
                          <div className="text-slate-400">已收敛 / 隐藏</div>
                          <div className="font-mono text-sm font-bold text-rose-300">
                            -{v2Diff.converged.length}
                          </div>
                        </div>
                        <div className="rounded-lg bg-slate-950/65 p-2">
                          <div className="text-slate-400">状态确认变更</div>
                          <div className="font-mono text-sm font-bold text-emerald-300">
                            {v2Diff.statusChanged.length} 条
                          </div>
                        </div>
                      </div>

                      {v2Diff.converged.length === 0 &&
                      v2Diff.restored.length === 0 &&
                      v2Diff.statusChanged.length === 0 ? (
                        <div className="rounded-lg bg-slate-950/45 py-2 text-center text-[10.5px] text-slate-400">
                          {v2A.id === v2B.id
                            ? '当前仅选了同一版本，下发策略或保存新快照后即可对比差异'
                            : '这两个版本在当前范围内无访问关系差异'}
                        </div>
                      ) : (
                        <div className="max-h-44 space-y-1 overflow-y-auto pr-0.5 aegis-scroll text-[10.5px]">
                          {v2Diff.converged.map(({ rel, reason }) => (
                            <div
                              key={`conv-${rel.id}`}
                              className="flex items-center justify-between rounded-lg border border-rose-500/30 bg-rose-950/20 px-2.5 py-1.5"
                            >
                              <span className="font-mono text-slate-100">
                                - {rel.srcIp} → {rel.dstIp}:{rel.dstPort}
                              </span>
                              <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-[9.5px] text-rose-200">
                                {reason === 'blocked_by_all_blacklist'
                                  ? 'ALL 兜底拦截'
                                  : '已拒绝隐藏'}
                              </span>
                            </div>
                          ))}
                          {v2Diff.statusChanged.map(({ rel, from, to }) => (
                            <div
                              key={`chg-${rel.id}`}
                              className="flex items-center justify-between rounded-lg border border-emerald-500/30 bg-emerald-950/20 px-2.5 py-1.5"
                            >
                              <span className="font-mono text-slate-100">
                                ~ {rel.srcIp} → {rel.dstIp}:{rel.dstPort}
                              </span>
                              <span className="text-[9.5px] text-emerald-300">
                                {from === 'allowed' ? '已允许' : '待确认'} →{' '}
                                {to === 'allowed' ? '已允许' : '待确认'}
                              </span>
                            </div>
                          ))}
                          {v2Diff.restored.map((rel) => (
                            <div
                              key={`res-${rel.id}`}
                              className="flex items-center justify-between rounded-lg border border-cyan-500/30 bg-cyan-950/20 px-2.5 py-1.5"
                            >
                              <span className="font-mono text-slate-100">
                                + {rel.srcIp} → {rel.dstIp}:{rel.dstPort}
                              </span>
                              <span className="text-[9.5px] text-cyan-300">恢复可见</span>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}

                  {/* Timeline list */}
                  <div className="space-y-1.5">
                    {props.view2Snapshots.map((snap) => {
                      const visCount = snap.visibleRelationIds.filter((id) => {
                        const r = relById.get(id);
                        return r ? matchesRelScope(r) : false;
                      }).length;
                      const hiddenCount = Object.keys(snap.hiddenReasons).filter((id) => {
                        const r = relById.get(id);
                        return r ? matchesRelScope(r) : false;
                      }).length;
                      return (
                        <div
                          key={snap.id}
                          className="flex items-center justify-between rounded-xl border border-slate-700/55 bg-slate-900/55 px-3 py-2"
                        >
                          <div>
                            <div className="font-mono text-[11px] font-semibold text-white">
                              {snap.version}{' '}
                              <span className="font-sans font-normal text-slate-300">
                                · {snap.summary}
                              </span>
                            </div>
                            <div className="mt-0.5 text-[10px] text-slate-400">
                              {snap.createdAt} · 可见{' '}
                              <span className="font-mono text-emerald-300">{visCount}</span> 条 ·
                              隐藏 <span className="font-mono text-rose-300">{hiddenCount}</span> 条
                            </div>
                          </div>
                          <span className="rounded bg-slate-800 px-2 py-0.5 text-[9.5px] text-slate-300">
                            只读快照
                          </span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {v2Tab === 'hidden' && (
                <div className="space-y-1.5">
                  {scopedHiddenRels.length === 0 ? (
                    <div className="py-8 text-center text-slate-500">
                      当前范围内暂无被隐藏的拒绝/ALL 拦截关系
                    </div>
                  ) : (
                    scopedHiddenRels.map((h) => (
                      <div
                        key={h.relation.id}
                        className="flex items-center justify-between rounded-xl border border-slate-700/50 bg-slate-900/55 px-3 py-2"
                      >
                        <div>
                          <div className="font-mono text-slate-100">
                            {h.relation.srcIp} → {h.relation.dstIp}:{h.relation.dstPort} ({h.relation.service})
                          </div>
                          <div className="text-[10px] text-slate-400">
                            来源：{h.relation.sources.map((s) => (s === 'bypass' ? '旁路' : 'Agent')).join('+')} · 访问{' '}
                            {h.relation.accessCount} 次
                          </div>
                        </div>
                        <span className="rounded bg-rose-500/20 px-2 py-0.5 text-[10px] text-rose-300">
                          {h.reason === 'blocked_by_all_blacklist'
                            ? 'ALL 兜底拦截'
                            : h.reason === 'denied_enforced'
                            ? '已生效拒绝'
                            : '已确认拒绝(待下发)'}
                        </span>
                      </div>
                    ))
                  )}
                </div>
              )}

              {v2Tab === 'logs' && (
                <div className="space-y-1.5">
                  {props.view2Logs.map((log) => (
                    <div
                      key={log.id}
                      className="rounded-xl border border-slate-700/50 bg-slate-900/55 px-3 py-2"
                    >
                      <div className="flex justify-between text-[10.5px]">
                        <span className="font-medium text-slate-100">{log.summary}</span>
                        <span className="font-mono text-slate-500">{log.timestamp}</span>
                      </div>
                      {log.detail && <div className="mt-0.5 text-[10px] text-slate-400">{log.detail}</div>}
                    </div>
                  ))}
                </div>
              )}

              {v2Tab === 'all' && (
                <div className="space-y-1.5">
                  {scopedAllRels.slice(0, 100).map((r) => (
                    <div
                      key={r.id}
                      className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-900/45 px-3 py-1.5 text-[10.5px]"
                    >
                      <span className="font-mono text-slate-200">
                        {r.srcIp} → {r.dstIp}:{r.dstPort}
                      </span>
                      <span className="text-slate-400">
                        {r.srcAppName} · 合并 {r.rawRecordCount} 条
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {props.activeView === 'view3' && (
            <div className="space-y-4">
              <div className="rounded-xl border border-slate-700/60 bg-slate-900/45 px-3 py-2 text-[10.5px] text-slate-300">
                所有策略版本快照均为<span className="text-indigo-300 font-semibold">只读不可变</span>。恢复历史版本时，系统仅生成新的策略变更草稿，需经模拟预览与二次确认后下发。
              </div>

              {props.view3Snapshots.length >= 2 && v3A && v3B && (
                <div className="rounded-xl border border-indigo-500/30 bg-indigo-950/25 p-3 space-y-2">
                  <div className="flex flex-wrap items-center gap-2 text-[11px]">
                    <span className="font-semibold text-indigo-200">版本差异对比：</span>
                    <select
                      value={v3A.id}
                      onChange={(e) => setV3CompareA(e.target.value)}
                      className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-slate-100"
                    >
                      {props.view3Snapshots.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.version}
                        </option>
                      ))}
                    </select>
                    <span className="text-slate-400">→</span>
                    <select
                      value={v3B.id}
                      onChange={(e) => setV3CompareB(e.target.value)}
                      className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-slate-100"
                    >
                      {props.view3Snapshots.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.version}
                        </option>
                      ))}
                    </select>
                  </div>
                  {v3Diff && (
                    <div className="text-[10.5px] text-slate-300">
                      新增 <span className="text-emerald-300 font-mono">{v3Diff.added.length}</span> 条 · 移除{' '}
                      <span className="text-rose-300 font-mono">{v3Diff.removed.length}</span> 条
                    </div>
                  )}
                </div>
              )}

              <div className="space-y-2">
                {props.view3Snapshots.map((snap) => (
                  <div
                    key={snap.id}
                    className="rounded-xl border border-slate-700/60 bg-slate-900/55 p-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="font-mono font-semibold text-white">
                          {snap.version}{' '}
                          <span className="font-sans text-[11px] font-normal text-slate-300">
                            · {snap.summary}
                          </span>
                        </div>
                        <div className="mt-0.5 text-[10px] text-slate-400">
                          {snap.createdAt} · 生效 {snap.stats.totalEnforced} 条（白名单{' '}
                          {snap.stats.whitelistCount} / 单条黑 {snap.stats.singleBlacklistCount} / ALL{' '}
                          {snap.stats.allBlacklistCount}）· 护罩 {snap.stats.shieldedPortCount}
                        </div>
                      </div>
                      <div className="flex gap-1.5">
                        <button
                          type="button"
                          onClick={() => {
                            props.onPreviewView3Snapshot(snap);
                            props.onClose();
                          }}
                          className="flex items-center gap-1 rounded-lg border border-slate-600 px-2 py-1 text-[10.5px] text-slate-200 hover:bg-slate-800 cursor-pointer"
                        >
                          <Eye className="h-3 w-3" />
                          只读预览
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            props.onRestoreView3Snapshot(snap);
                            props.onClose();
                          }}
                          className="flex items-center gap-1 rounded-lg bg-indigo-500/25 px-2 py-1 text-[10.5px] text-indigo-200 hover:bg-indigo-500/40 cursor-pointer"
                        >
                          <RotateCcw className="h-3 w-3" />
                          生成恢复草稿
                        </button>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
