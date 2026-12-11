import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Eye,
  History,
  Plus,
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
  view2VisibleRelations?: EnrichedRealRelation[];
  view2CurrentDecisions?: Record<string, RelationDecision>;
  view2HiddenRelations: HiddenRelationItem[];
  view2Logs: View2HistoryLog[];
  view2Snapshots: View2VersionSnapshot[];
  onSaveView2Snapshot: (note: string) => void;
  // View 3
  view3Snapshots: View3VersionSnapshot[];
  onPreviewView3Snapshot: (snap: View3VersionSnapshot) => void;
  onRestoreView3Snapshot: (snap: View3VersionSnapshot) => void;
}

const LIVE_SNAPSHOT_ID = '__live_current__';

const formatDecisionLabel = (d: RelationDecision) => {
  if (d === 'allowed') return '已放行';
  if (d === 'denied') return '已拒绝';
  return '待确认';
};

const formatHideReasonLabel = (reason?: HiddenRelationItem['reason']) => {
  if (reason === 'blocked_by_all_blacklist') return '已被 ALL 兜底拦掉';
  if (reason === 'denied_enforced') return '已被策略拦掉';
  return '已拒绝并从图上隐藏';
};

const formatActionTypeBadge = (actionType: View2HistoryLog['actionType']) => {
  switch (actionType) {
    case 'confirm_allow':
      return { label: '放行', cls: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30' };
    case 'confirm_deny':
      return { label: '拦截', cls: 'bg-rose-500/20 text-rose-300 border-rose-500/30' };
    case 'reset_pending':
      return { label: '恢复待确认', cls: 'bg-slate-700/60 text-slate-300 border-slate-600/40' };
    case 'exposure_query':
      return { label: '暴露面排查', cls: 'bg-amber-500/20 text-amber-200 border-amber-500/30' };
    case 'handoff_draft':
      return { label: '生成策略草稿', cls: 'bg-indigo-500/20 text-indigo-200 border-indigo-500/30' };
    case 'save_intent':
      return { label: '暂存计划', cls: 'bg-violet-500/20 text-violet-200 border-violet-500/30' };
    case 'reuse_intent':
      return { label: '复用计划', cls: 'bg-cyan-500/20 text-cyan-200 border-cyan-500/30' };
    default:
      return { label: '系统记录', cls: 'bg-slate-800 text-slate-300 border-slate-700' };
  }
};

export const HistoryDrawerModal: React.FC<HistoryDrawerModalProps> = (props) => {
  const [v1LeftId, setV1LeftId] = useState('');
  const [v1RightId, setV1RightId] = useState('');
  const [v2Tab, setV2Tab] = useState<'changes' | 'steps'>('changes');
  const [showBaselineList, setShowBaselineList] = useState(false);
  const [showCustomCompare, setShowCustomCompare] = useState(false);
  const [v2CompareA, setV2CompareA] = useState('');
  const [v2CompareB, setV2CompareB] = useState(LIVE_SNAPSHOT_ID);
  const [v2SnapNote, setV2SnapNote] = useState('');
  const [expandedSnapIds, setExpandedSnapIds] = useState<Record<string, boolean>>({});
  const [expandedV3Ids, setExpandedV3Ids] = useState<Record<string, boolean>>({});
  const [scopeOnlyCurrent, setScopeOnlyCurrent] = useState(true);
  const [v3CompareA, setV3CompareA] = useState('');
  const [v3CompareB, setV3CompareB] = useState('');

  const hasScope = Boolean(props.scopedAsset);
  const scopeLabel =
    props.scopedPort && props.scopedAsset
      ? `${props.scopedAsset.ip}:${props.scopedPort.port}`
      : props.scopedAsset
      ? props.scopedAsset.ip
      : '';

  useEffect(() => {
    if (props.open) {
      if (props.scopedAsset) setScopeOnlyCurrent(true);
      setV2Tab('changes');
      setShowBaselineList(false);
      setShowCustomCompare(false);
      setV2CompareA('');
      setV2CompareB(LIVE_SNAPSHOT_ID);
      const latestSnap = props.view2Snapshots[0];
      if (latestSnap && props.view2Snapshots.length > 1) {
        setExpandedSnapIds({ [latestSnap.id]: true });
      } else {
        setExpandedSnapIds({});
      }
      const latestV3 = props.view3Snapshots[0];
      if (latestV3 && props.view3Snapshots.length > 1) {
        setExpandedV3Ids({ [latestV3.id]: true });
      } else {
        setExpandedV3Ids({});
      }
    }
  }, [props.open, props.scopedAsset, props.scopedPort, props.view2Snapshots.length, props.view3Snapshots.length]);

  const matchesRelScope = (r: EnrichedRealRelation) => {
    if (!hasScope || !scopeOnlyCurrent) return true;
    if (props.scopedPort) return r.dstPortId === props.scopedPort.id;
    if (props.scopedAsset) {
      return r.dstIp === props.scopedAsset.ip || r.srcIp === props.scopedAsset.ip;
    }
    return true;
  };

  const relById = useMemo(
    () => new Map(props.view2AllRelations.map((r) => [r.id, r])),
    [props.view2AllRelations]
  );

  // Synthetic "live current state" snapshot reflecting real-time topology state
  const liveView2Snapshot = useMemo<View2VersionSnapshot>(() => {
    const latest = props.view2Snapshots[0];
    const visibleIds = props.view2VisibleRelations
      ? props.view2VisibleRelations.map((r) => r.id)
      : latest?.visibleRelationIds ?? [];
    const decisions = props.view2CurrentDecisions ?? latest?.decisions ?? {};
    const hiddenReasons: Record<string, HiddenRelationItem['reason']> = {};
    props.view2HiddenRelations.forEach((h) => {
      hiddenReasons[h.relation.id] = h.reason;
    });
    return {
      id: LIVE_SNAPSHOT_ID,
      version: '现在',
      createdAt: '当前画面',
      operator: '当前会话',
      summary: '当前图上实时状态',
      visibleRelationIds: visibleIds,
      decisions,
      hiddenReasons,
    };
  }, [props.view2Snapshots, props.view2VisibleRelations, props.view2CurrentDecisions, props.view2HiddenRelations]);

  // Baseline = oldest snapshot (第 1 版)
  const baselineSnap = props.view2Snapshots[props.view2Snapshots.length - 1] ?? liveView2Snapshot;

  // Exact diff helper between any two snapshots within current scope
  const computeV2Diff = (snapA: View2VersionSnapshot, snapB: View2VersionSnapshot) => {
    const visA = new Set(
      snapA.visibleRelationIds.filter((id) => {
        const r = relById.get(id);
        return r ? matchesRelScope(r) : false;
      })
    );
    const visB = new Set(
      snapB.visibleRelationIds.filter((id) => {
        const r = relById.get(id);
        return r ? matchesRelScope(r) : false;
      })
    );

    const converged: Array<{
      rel: EnrichedRealRelation;
      fromDecision: RelationDecision;
      reason?: HiddenRelationItem['reason'];
    }> = [];
    const restored: Array<{
      rel: EnrichedRealRelation;
      toDecision: RelationDecision;
    }> = [];
    const statusChanged: Array<{
      rel: EnrichedRealRelation;
      from: RelationDecision;
      to: RelationDecision;
    }> = [];
    const unchanged: Array<{
      rel: EnrichedRealRelation;
      decision: RelationDecision;
    }> = [];

    visA.forEach((id) => {
      const r = relById.get(id);
      if (!r) return;
      const dA = snapA.decisions[id] ?? r.initialDecision;
      if (!visB.has(id)) {
        converged.push({ rel: r, fromDecision: dA, reason: snapB.hiddenReasons[id] });
      } else {
        const dB = snapB.decisions[id] ?? r.initialDecision;
        if (dA !== dB) {
          statusChanged.push({ rel: r, from: dA, to: dB });
        } else {
          unchanged.push({ rel: r, decision: dB });
        }
      }
    });

    visB.forEach((id) => {
      if (!visA.has(id)) {
        const r = relById.get(id);
        if (r) {
          restored.push({ rel: r, toDecision: snapB.decisions[id] ?? r.initialDecision });
        }
      }
    });

    return {
      countA: visA.size,
      countB: visB.size,
      delta: visB.size - visA.size,
      converged,
      restored,
      statusChanged,
      unchanged,
    };
  };

  // Baseline -> Now diff (the core story users care about)
  const baselineToNowDiff = useMemo(
    () => computeV2Diff(baselineSnap, liveView2Snapshot),
    [baselineSnap, liveView2Snapshot, relById, hasScope, scopeOnlyCurrent, props.scopedPort, props.scopedAsset]
  );

  // High-level summary counts
  const v2Summary = useMemo(() => {
    const baselineCount = baselineToNowDiff.countA;
    const currentVisibleCount = baselineToNowDiff.countB;
    const blockedCount = baselineToNowDiff.converged.length;
    const allowedNewlyCount = baselineToNowDiff.statusChanged.filter((s) => s.to === 'allowed').length;
    const restoredCount = baselineToNowDiff.restored.length;
    const totalChanged = blockedCount + baselineToNowDiff.statusChanged.length + restoredCount;
    const netReduced = Math.max(0, baselineCount - currentVisibleCount);
    const reductionPct = baselineCount > 0 ? Math.round((netReduced / baselineCount) * 100) : 0;

    let currentPendingCount = 0;
    let currentAllowedCount = 0;
    liveView2Snapshot.visibleRelationIds.forEach((id) => {
      const r = relById.get(id);
      if (!r || !matchesRelScope(r)) return;
      const d = liveView2Snapshot.decisions[id] ?? r.initialDecision;
      if (d === 'allowed') currentAllowedCount += 1;
      else currentPendingCount += 1;
    });

    return {
      baselineCount,
      currentVisibleCount,
      blockedCount,
      allowedNewlyCount,
      restoredCount,
      totalChanged,
      netReduced,
      reductionPct,
      currentPendingCount,
      currentAllowedCount,
    };
  }, [baselineToNowDiff, liveView2Snapshot, relById, hasScope, scopeOnlyCurrent, props.scopedPort, props.scopedAsset]);

  // Step-by-step entries (newest first)
  const v2TimelineEntries = useMemo(() => {
    const total = props.view2Snapshots.length;
    return props.view2Snapshots.map((snap, idx) => {
      const versionIndex = total - idx;
      const isBaseline = idx === total - 1;
      const prevSnap = idx < total - 1 ? props.view2Snapshots[idx + 1] : null;
      const visCount = snap.visibleRelationIds.filter((id) => {
        const r = relById.get(id);
        return r ? matchesRelScope(r) : false;
      }).length;
      const stepDiff = prevSnap ? computeV2Diff(prevSnap, snap) : null;
      const changedCount = stepDiff
        ? stepDiff.converged.length + stepDiff.restored.length + stepDiff.statusChanged.length
        : 0;

      return {
        snap,
        versionIndex,
        isBaseline,
        visCount,
        stepDiff,
        changedCount,
      };
    });
  }, [props.view2Snapshots, relById, hasScope, scopeOnlyCurrent, props.scopedPort, props.scopedAsset]);

  // Custom 2-version compare choices
  const allCompareChoices = useMemo(
    () => [liveView2Snapshot, ...props.view2Snapshots],
    [liveView2Snapshot, props.view2Snapshots]
  );

  const v2A = allCompareChoices.find((s) => s.id === v2CompareA) ?? baselineSnap;
  const v2B = allCompareChoices.find((s) => s.id === v2CompareB) ?? liveView2Snapshot;

  const v2CustomDiff = useMemo(() => {
    if (!v2A || !v2B) return null;
    return computeV2Diff(v2A, v2B);
  }, [v2A, v2B, relById, hasScope, scopeOnlyCurrent, props.scopedPort, props.scopedAsset]);

  const v1A = props.view1Snapshots.find((s) => s.id === v1LeftId) ?? props.view1Snapshots[1];
  const v1B = props.view1Snapshots.find((s) => s.id === v1RightId) ?? props.view1Snapshots[0];

  // View 3 helpers
  const matchPolScope = (p: UnifiedPolicyRule) => {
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

  const computeV3PairDiff = (a: View3VersionSnapshot, b: View3VersionSnapshot) => {
    const listA = a.policies.filter(matchPolScope);
    const listB = b.policies.filter(matchPolScope);
    const sig = (p: UnifiedPolicyRule) => `${p.kind}|${p.srcLabel}→${p.dstLabel}`;
    const setA = new Set(listA.map(sig));
    const setB = new Set(listB.map(sig));
    return {
      countA: listA.length,
      countB: listB.length,
      added: listB.filter((p) => !setA.has(sig(p))),
      removed: listA.filter((p) => !setB.has(sig(p))),
    };
  };

  const v3Baseline = props.view3Snapshots[props.view3Snapshots.length - 1];
  const v3Latest = props.view3Snapshots[0];
  const v3A = props.view3Snapshots.find((s) => s.id === v3CompareA) ?? v3Baseline;
  const v3B = props.view3Snapshots.find((s) => s.id === v3CompareB) ?? v3Latest;

  const v3Diff = useMemo(() => {
    if (!v3A || !v3B) return null;
    return computeV3PairDiff(v3A, v3B);
  }, [v3A, v3B, hasScope, scopeOnlyCurrent, props.scopedPort, props.scopedAsset]);

  const v3OverviewDiff = useMemo(() => {
    if (!v3Baseline || !v3Latest) return null;
    return computeV3PairDiff(v3Baseline, v3Latest);
  }, [v3Baseline, v3Latest, hasScope, scopeOnlyCurrent, props.scopedPort, props.scopedAsset]);

  if (!props.open) return null;

  const toggleSnapExpand = (id: string) => {
    setExpandedSnapIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const toggleV3Expand = (id: string) => {
    setExpandedV3Ids((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const scopeTitle = hasScope && scopeOnlyCurrent ? `当前对象（${scopeLabel}）` : '全网范围';

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
      <div className="aegis-panel flex max-h-[86vh] w-full max-w-3xl flex-col overflow-hidden rounded-2xl border border-slate-700/70 shadow-2xl">
        {/* Header */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-700/60 bg-slate-950/55 px-5 py-3.5">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-xl bg-indigo-500/20 text-indigo-300 ring-1 ring-indigo-400/30">
              <History className="h-4 w-4" />
            </div>
            <div>
              <div className="text-[14px] font-semibold text-white">
                {props.activeView === 'view1'
                  ? '全网可达 · 历史沙盘对比'
                  : props.activeView === 'view2'
                  ? '访问关系变化记录（最初 → 现在）'
                  : '策略变更历史记录'}
              </div>
              <div className="text-[11px] text-slate-400">
                {props.activeView === 'view2'
                  ? '一眼看清最初扫出多少条访问、你拦掉了哪些、放行了哪些、现在还剩多少条'
                  : props.activeView === 'view3'
                  ? '查看策略从最初到现在一共新增或移除了哪些规则，支持随时回看与恢复'
                  : '对比不同推演快照下的防火墙阻断效果'}
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {hasScope && (props.activeView === 'view2' || props.activeView === 'view3') && (
              <div className="flex items-center rounded-xl border border-slate-700/70 bg-slate-950/80 p-0.5 text-[11px]">
                <button
                  type="button"
                  onClick={() => setScopeOnlyCurrent(true)}
                  className={`rounded-lg px-2.5 py-1 font-mono transition cursor-pointer ${
                    scopeOnlyCurrent
                      ? 'bg-teal-500/25 text-teal-100 font-medium'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  只看 {scopeLabel}
                </button>
                <button
                  type="button"
                  onClick={() => setScopeOnlyCurrent(false)}
                  className={`rounded-lg px-2.5 py-1 transition cursor-pointer ${
                    !scopeOnlyCurrent
                      ? 'bg-indigo-500/30 text-white font-medium'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  看全网
                </button>
              </div>
            )}
            <button
              type="button"
              onClick={props.onClose}
              className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="aegis-scroll flex-1 overflow-y-auto p-5 text-[11.5px]">
          {/* ================= VIEW 1 ================= */}
          {props.activeView === 'view1' && (
            <div className="space-y-4">
              {props.view1Snapshots.length >= 2 && v1A && v1B ? (
                <div className="rounded-2xl border border-indigo-500/30 bg-indigo-950/25 p-4 space-y-3">
                  <div className="text-[12px] leading-relaxed text-slate-200">
                    对比 <strong className="text-white">{v1A.name}</strong> 与{' '}
                    <strong className="text-white">{v1B.name}</strong>：潜在关联对从{' '}
                    <strong className="font-mono text-white">{v1A.stats.potentialPairCount}</strong> 变为{' '}
                    <strong className="font-mono text-indigo-300">{v1B.stats.potentialPairCount}</strong>，防火墙规则{' '}
                    <strong className="font-mono text-teal-300">
                      {v1A.firewallRules.length} → {v1B.firewallRules.length}
                    </strong>{' '}
                    条。
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-[11px]">
                    <span className="text-slate-400">切换对比快照：</span>
                    <select
                      value={v1A.id}
                      onChange={(e) => setV1LeftId(e.target.value)}
                      className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-slate-100"
                    >
                      {props.view1Snapshots.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.name} ({s.createdAt})
                        </option>
                      ))}
                    </select>
                    <ArrowRight className="h-3.5 w-3.5 text-slate-400" />
                    <select
                      value={v1B.id}
                      onChange={(e) => setV1RightId(e.target.value)}
                      className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-slate-100"
                    >
                      {props.view1Snapshots.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.name} ({s.createdAt})
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
              ) : (
                <div className="rounded-xl border border-slate-700/60 bg-slate-900/55 px-4 py-3 text-[11.5px] text-slate-300">
                  当前只有 1 个初始沙盘记录。在左侧添加防火墙模拟规则并保存新快照后，即可在这里对比阻断前后的变化。
                </div>
              )}

              <div className="space-y-2">
                {props.view1Snapshots.map((s, idx) => (
                  <div
                    key={s.id}
                    className="flex items-center justify-between gap-3 rounded-xl border border-slate-700/60 bg-slate-900/55 px-4 py-3"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-300">
                          第 {props.view1Snapshots.length - idx} 版
                        </span>
                        <span className="font-semibold text-white">{s.name}</span>
                      </div>
                      <div className="mt-1 text-[10.5px] text-slate-400">
                        保存于 {s.createdAt} · 关键漏洞主机 {s.stats.critAssetCount} 台 · 潜在关联对{' '}
                        {s.stats.potentialPairCount} 对 · 防火墙规则 {s.firewallRules.length} 条
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        props.onRestoreView1Snapshot(s);
                        props.onClose();
                      }}
                      className="flex shrink-0 items-center gap-1 rounded-lg bg-indigo-500/25 px-3 py-1.5 text-[11px] text-indigo-200 hover:bg-indigo-500/40 cursor-pointer"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      切换到此状态
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* ================= VIEW 2: ULTRA-CLEAR PLAIN CHINESE SNAPSHOTS ================= */}
          {props.activeView === 'view2' && (
            <div className="space-y-4">
              {/* 1. One-Sentence Plain-Chinese Conclusion + 3-Step Visual Story */}
              <div className="rounded-2xl border border-slate-700/65 bg-gradient-to-br from-slate-900/95 via-slate-900/80 to-indigo-950/40 p-4 space-y-3.5">
                <div className="flex items-start gap-2.5">
                  <span className="mt-0.5 shrink-0 rounded-md bg-indigo-500/25 px-2 py-0.5 text-[10.5px] font-semibold text-indigo-200">
                    一句话看懂
                  </span>
                  <div className="text-[12.5px] leading-relaxed text-slate-100">
                    {v2Summary.totalChanged > 0 ? (
                      <>
                        {scopeTitle}最初扫描共有{' '}
                        <strong className="font-mono text-white">{v2Summary.baselineCount} 条</strong>
                        访问关系；目前已
                        <strong className="mx-0.5 text-rose-300">拦掉 {v2Summary.blockedCount} 条</strong>
                        {v2Summary.allowedNewlyCount > 0 && (
                          <>
                            、
                            <strong className="mx-0.5 text-emerald-300">
                              放行 {v2Summary.allowedNewlyCount} 条
                            </strong>
                          </>
                        )}
                        ，现在图上还剩{' '}
                        <strong className="font-mono text-indigo-200">
                          {v2Summary.currentVisibleCount} 条
                        </strong>
                        {v2Summary.netReduced > 0 && (
                          <span className="ml-1 text-emerald-300">
                            （比最初减少了 {v2Summary.reductionPct}%）
                          </span>
                        )}
                        。
                      </>
                    ) : (
                      <>
                        {scopeTitle}最初扫描共有{' '}
                        <strong className="font-mono text-white">{v2Summary.baselineCount} 条</strong>
                        访问关系，目前还没有拦截或放行任何记录，与第 1 版原始记录完全一致。你在图上点击「拒绝」或「允许」后，每次变化都会自动记在这里。
                      </>
                    )}
                  </div>
                </div>

                {/* 3-Step Left-to-Right Flow */}
                <div className="grid grid-cols-1 items-center gap-2 sm:grid-cols-[1fr_auto_1fr_auto_1fr]">
                  <div className="rounded-xl border border-slate-700/60 bg-slate-950/65 px-3.5 py-2.5">
                    <div className="text-[10.5px] text-slate-400">第 1 版 · 最初扫描</div>
                    <div className="mt-1 flex items-baseline gap-1">
                      <span className="font-mono text-2xl font-bold text-white">
                        {v2Summary.baselineCount}
                      </span>
                      <span className="text-[11px] text-slate-400">条访问</span>
                    </div>
                  </div>

                  <ArrowRight className="mx-auto hidden h-4 w-4 text-slate-500 sm:block" />

                  <div className="rounded-xl border border-slate-700/60 bg-slate-950/65 px-3.5 py-2.5">
                    <div className="text-[10.5px] text-slate-400">期间累计操作</div>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11.5px] font-semibold">
                      <span className="rounded bg-rose-500/20 px-2 py-0.5 text-rose-300">
                        拦掉 {v2Summary.blockedCount} 条
                      </span>
                      <span className="rounded bg-emerald-500/20 px-2 py-0.5 text-emerald-300">
                        放行 {v2Summary.allowedNewlyCount} 条
                      </span>
                    </div>
                  </div>

                  <ArrowRight className="mx-auto hidden h-4 w-4 text-slate-500 sm:block" />

                  <div className="rounded-xl border border-indigo-500/40 bg-indigo-950/30 px-3.5 py-2.5">
                    <div className="text-[10.5px] text-indigo-200/80">现在图上可见</div>
                    <div className="mt-1 flex items-baseline gap-1.5">
                      <span className="font-mono text-2xl font-bold text-white">
                        {v2Summary.currentVisibleCount}
                      </span>
                      <span className="text-[11px] text-slate-300">条</span>
                      <span className="ml-auto text-[10px] text-slate-400">
                        待确认 {v2Summary.currentPendingCount}
                      </span>
                    </div>
                  </div>
                </div>
              </div>

              {/* 2. Two Clear Tabs */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex gap-1 rounded-xl border border-slate-700/60 bg-slate-950/65 p-1">
                  <button
                    type="button"
                    onClick={() => setV2Tab('changes')}
                    className={`rounded-lg px-3.5 py-1.5 text-[11.5px] font-medium transition cursor-pointer ${
                      v2Tab === 'changes'
                        ? 'bg-indigo-500/30 text-white shadow-sm'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    变化清单（最初 → 现在）
                    {v2Summary.totalChanged > 0 && (
                      <span className="ml-1.5 rounded-full bg-indigo-400/25 px-1.5 py-0.2 font-mono text-[10px] text-indigo-200">
                        {v2Summary.totalChanged}
                      </span>
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() => setV2Tab('steps')}
                    className={`rounded-lg px-3.5 py-1.5 text-[11.5px] font-medium transition cursor-pointer ${
                      v2Tab === 'steps'
                        ? 'bg-indigo-500/30 text-white shadow-sm'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    每次操作记录（{props.view2Snapshots.length} 版）
                  </button>
                </div>

                {v2Tab === 'steps' && (
                  <button
                    type="button"
                    onClick={() => setShowCustomCompare((v) => !v)}
                    className={`rounded-xl border px-3 py-1.5 text-[11px] font-medium transition cursor-pointer ${
                      showCustomCompare
                        ? 'border-indigo-400/50 bg-indigo-500/20 text-indigo-200'
                        : 'border-slate-700/70 bg-slate-950/60 text-slate-300 hover:border-slate-500'
                    }`}
                  >
                    {showCustomCompare ? '收起两版对比' : '任选两版对比'}
                  </button>
                )}
              </div>

              {/* TAB 1: PLAIN CHANGE LIST (Baseline -> Now) */}
              {v2Tab === 'changes' && (
                <div className="space-y-3">
                  {v2Summary.totalChanged === 0 ? (
                    <div className="rounded-xl border border-slate-700/55 bg-slate-900/45 px-4 py-6 text-center space-y-2">
                      <div className="text-[12.5px] font-medium text-slate-200">
                        还没有任何拦截或放行变化
                      </div>
                      <div className="text-[11px] text-slate-400">
                        当前这 {v2Summary.baselineCount} 条访问关系都还是最初扫描时的原始状态。你可以先点下面按钮查看第 1 版原始清单，或在页面中处理访问关系后再回来对比。
                      </div>
                    </div>
                  ) : (
                    <div className="space-y-2.5">
                      {baselineToNowDiff.converged.length > 0 && (
                        <div className="space-y-1.5">
                          <div className="flex items-center gap-2 text-[11.5px] font-semibold text-rose-300">
                            <span className="h-2 w-2 rounded-full bg-rose-400" />
                            <span>
                              已拦掉 / 隐藏的访问（{baselineToNowDiff.converged.length} 条）
                            </span>
                          </div>
                          <div className="space-y-1.5">
                            {baselineToNowDiff.converged.map(({ rel, reason }) => (
                              <div
                                key={`chg-blk-${rel.id}`}
                                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-rose-500/30 bg-rose-950/20 px-3.5 py-2"
                              >
                                <div className="min-w-0">
                                  <div className="font-mono text-[11.5px] font-semibold text-slate-100">
                                    {rel.srcIp} → {rel.dstIp}:{rel.dstPort}
                                  </div>
                                  <div className="text-[10.5px] text-slate-400">
                                    {rel.service} · 曾访问 {rel.accessCount} 次
                                  </div>
                                </div>
                                <span className="rounded-md bg-rose-500/20 px-2 py-0.5 text-[10.5px] font-medium text-rose-200">
                                  原来可见 → {formatHideReasonLabel(reason)}
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      {baselineToNowDiff.statusChanged.length > 0 && (
                        <div className="space-y-1.5">
                          <div className="flex items-center gap-2 text-[11.5px] font-semibold text-emerald-300">
                            <span className="h-2 w-2 rounded-full bg-emerald-400" />
                            <span>
                              已确认放行 / 状态调整（{baselineToNowDiff.statusChanged.length} 条）
                            </span>
                          </div>
                          <div className="space-y-1.5">
                            {baselineToNowDiff.statusChanged.map(({ rel, from, to }) => (
                              <div
                                key={`chg-st-${rel.id}`}
                                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-emerald-500/30 bg-emerald-950/20 px-3.5 py-2"
                              >
                                <div className="min-w-0">
                                  <div className="font-mono text-[11.5px] font-semibold text-slate-100">
                                    {rel.srcIp} → {rel.dstIp}:{rel.dstPort}
                                  </div>
                                  <div className="text-[10.5px] text-slate-400">
                                    {rel.service} · 曾访问 {rel.accessCount} 次
                                  </div>
                                </div>
                                <span className="rounded-md bg-emerald-500/20 px-2 py-0.5 text-[10.5px] font-medium text-emerald-200">
                                  原来{formatDecisionLabel(from)} → 现已{formatDecisionLabel(to)}
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      {baselineToNowDiff.restored.length > 0 && (
                        <div className="space-y-1.5">
                          <div className="flex items-center gap-2 text-[11.5px] font-semibold text-cyan-300">
                            <span className="h-2 w-2 rounded-full bg-cyan-400" />
                            <span>恢复显示的访问（{baselineToNowDiff.restored.length} 条）</span>
                          </div>
                          <div className="space-y-1.5">
                            {baselineToNowDiff.restored.map(({ rel, toDecision }) => (
                              <div
                                key={`chg-res-${rel.id}`}
                                className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-cyan-500/30 bg-cyan-950/20 px-3.5 py-2"
                              >
                                <div className="font-mono text-[11.5px] text-slate-100">
                                  {rel.srcIp} → {rel.dstIp}:{rel.dstPort}
                                </div>
                                <span className="rounded-md bg-cyan-500/20 px-2 py-0.5 text-[10.5px] text-cyan-200">
                                  已恢复显示（{formatDecisionLabel(toDecision)}）
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  )}

                  {/* Collapsible Unchanged / Original Baseline List */}
                  <div className="rounded-xl border border-slate-700/55 bg-slate-900/40 overflow-hidden">
                    <button
                      type="button"
                      onClick={() => setShowBaselineList((v) => !v)}
                      className="flex w-full items-center justify-between px-3.5 py-2.5 text-[11.5px] text-slate-300 hover:bg-slate-800/50 cursor-pointer"
                    >
                      <span>
                        {v2Summary.totalChanged === 0
                          ? `查看第 1 版全部 ${baselineToNowDiff.unchanged.length} 条原始访问关系`
                          : `查看未发生变化的 ${baselineToNowDiff.unchanged.length} 条原始访问`}
                      </span>
                      {showBaselineList ? (
                        <ChevronDown className="h-4 w-4 text-slate-400" />
                      ) : (
                        <ChevronRight className="h-4 w-4 text-slate-400" />
                      )}
                    </button>
                    {showBaselineList && (
                      <div className="max-h-56 space-y-1 overflow-y-auto border-t border-slate-800/80 bg-slate-950/45 p-3 aegis-scroll">
                        {baselineToNowDiff.unchanged.length === 0 ? (
                          <div className="py-4 text-center text-[11px] text-slate-500">
                            原始记录均已处理完毕
                          </div>
                        ) : (
                          baselineToNowDiff.unchanged.slice(0, 100).map(({ rel, decision }) => (
                            <div
                              key={`same-${rel.id}`}
                              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-900/55 px-3 py-1.5 text-[11px]"
                            >
                              <div className="min-w-0">
                                <span className="font-mono text-slate-200">
                                  {rel.srcIp} → {rel.dstIp}:{rel.dstPort}
                                </span>
                                <span className="ml-2 text-[10px] text-slate-500">
                                  {rel.service} · {rel.accessCount}次
                                </span>
                              </div>
                              <span className="rounded bg-slate-800 px-2 py-0.5 text-[10px] text-slate-400">
                                保持{formatDecisionLabel(decision)}
                              </span>
                            </div>
                          ))
                        )}
                      </div>
                    )}
                  </div>
                </div>
              )}

              {/* TAB 2: STEP-BY-STEP OPERATION HISTORY */}
              {v2Tab === 'steps' && (
                <div className="space-y-3">
                  {/* Optional Custom 2-Version Compare Drawer */}
                  {showCustomCompare && v2A && v2B && v2CustomDiff && (
                    <div className="rounded-xl border border-indigo-500/35 bg-indigo-950/20 p-3.5 space-y-2.5">
                      <div className="flex flex-wrap items-center gap-2 text-[11px]">
                        <span className="font-semibold text-indigo-200">选择两版：</span>
                        <select
                          value={v2A.id}
                          onChange={(e) => setV2CompareA(e.target.value)}
                          className="max-w-[230px] rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-slate-100"
                        >
                          {allCompareChoices.map((s) => (
                            <option key={`ca-${s.id}`} value={s.id}>
                              {s.id === baselineSnap.id ? '第 1 版（最初扫描）' : `${s.summary} (${s.createdAt})`}
                            </option>
                          ))}
                        </select>
                        <ArrowRight className="h-3.5 w-3.5 text-indigo-300" />
                        <select
                          value={v2B.id}
                          onChange={(e) => setV2CompareB(e.target.value)}
                          className="max-w-[230px] rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-slate-100"
                        >
                          {allCompareChoices.map((s) => (
                            <option key={`cb-${s.id}`} value={s.id}>
                              {s.id === baselineSnap.id ? '第 1 版（最初扫描）' : `${s.summary} (${s.createdAt})`}
                            </option>
                          ))}
                        </select>
                      </div>
                      <div className="text-[11px] text-slate-200">
                        可见访问从 <strong className="font-mono">{v2CustomDiff.countA} 条</strong> 变为{' '}
                        <strong className="font-mono">{v2CustomDiff.countB} 条</strong>：拦掉{' '}
                        <strong className="text-rose-300">{v2CustomDiff.converged.length} 条</strong>，放行/改状态{' '}
                        <strong className="text-emerald-300">{v2CustomDiff.statusChanged.length} 条</strong>，保持不变{' '}
                        <strong className="text-slate-300">{v2CustomDiff.unchanged.length} 条</strong>。
                      </div>
                    </div>
                  )}

                  {/* Save Current State as Snapshot */}
                  <div className="flex flex-wrap items-center gap-2 rounded-xl border border-slate-700/55 bg-slate-900/45 px-3 py-2">
                    <span className="text-[11px] text-slate-400">手动留底：</span>
                    <input
                      type="text"
                      value={v2SnapNote}
                      onChange={(e) => setV2SnapNote(e.target.value)}
                      placeholder="写一句备注，把当前状态存成一版快照..."
                      className="min-w-[180px] flex-1 rounded-lg border border-slate-700/65 bg-slate-950/65 px-2.5 py-1 text-[11px] text-slate-100 placeholder-slate-500 outline-none focus:border-indigo-400/60"
                    />
                    <button
                      type="button"
                      onClick={() => {
                        props.onSaveView2Snapshot(
                          v2SnapNote.trim() ||
                            (scopeOnlyCurrent && scopeLabel
                              ? `留存 ${scopeLabel} 当前状态`
                              : '手动留存当前状态')
                        );
                        setV2SnapNote('');
                      }}
                      className="flex shrink-0 items-center gap-1 rounded-lg bg-indigo-500/25 px-3 py-1 text-[11px] font-medium text-indigo-200 ring-1 ring-indigo-400/40 hover:bg-indigo-500/40 cursor-pointer"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      存一版快照
                    </button>
                  </div>

                  {/* Version Timeline Cards */}
                  <div className="space-y-2">
                    {v2TimelineEntries.map(
                      ({ snap, versionIndex, isBaseline, visCount, stepDiff, changedCount }) => {
                        const isExpanded = Boolean(expandedSnapIds[snap.id]);
                        const hasDetails = !isBaseline && stepDiff && changedCount > 0;
                        return (
                          <div
                            key={snap.id}
                            className={`overflow-hidden rounded-xl border transition ${
                              isExpanded
                                ? 'border-indigo-500/45 bg-slate-900/85'
                                : 'border-slate-700/60 bg-slate-900/55'
                            }`}
                          >
                            <div
                              role="button"
                              tabIndex={0}
                              onClick={() => hasDetails && toggleSnapExpand(snap.id)}
                              onKeyDown={(e) => {
                                if (hasDetails && (e.key === 'Enter' || e.key === ' ')) {
                                  e.preventDefault();
                                  toggleSnapExpand(snap.id);
                                }
                              }}
                              className={`flex flex-wrap items-center justify-between gap-2 px-3.5 py-3 ${
                                hasDetails ? 'cursor-pointer hover:bg-slate-800/40' : ''
                              }`}
                            >
                              <div className="flex min-w-0 flex-1 items-start gap-2.5">
                                <span
                                  className={`mt-0.5 shrink-0 rounded-md px-2 py-0.5 text-[10.5px] font-semibold ${
                                    isBaseline
                                      ? 'bg-slate-800 text-slate-200'
                                      : 'bg-indigo-500/25 text-indigo-200'
                                  }`}
                                >
                                  {isBaseline ? '第 1 版' : `第 ${versionIndex} 版`}
                                </span>
                                <div className="min-w-0 flex-1">
                                  <div className="text-[12px] font-semibold text-white">
                                    {isBaseline ? '最初扫描基线（起点）' : snap.summary}
                                  </div>
                                  <div className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[10.5px] text-slate-400">
                                    <span>{snap.createdAt}</span>
                                    {isBaseline ? (
                                      <span className="text-slate-300">
                                        共记录 <strong className="font-mono text-white">{visCount} 条</strong>原始访问
                                      </span>
                                    ) : stepDiff ? (
                                      <>
                                        <span className="rounded bg-slate-950/80 px-1.5 py-0.5 font-mono text-slate-200">
                                          操作前 {stepDiff.countA} 条 → 操作后 {stepDiff.countB} 条
                                        </span>
                                        {stepDiff.converged.length > 0 && (
                                          <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-rose-300">
                                            拦掉 {stepDiff.converged.length} 条
                                          </span>
                                        )}
                                        {stepDiff.statusChanged.length > 0 && (
                                          <span className="rounded bg-emerald-500/20 px-1.5 py-0.5 text-emerald-300">
                                            放行/调整 {stepDiff.statusChanged.length} 条
                                          </span>
                                        )}
                                        {changedCount === 0 && (
                                          <span className="text-slate-500">本步未影响当前对象的访问数量</span>
                                        )}
                                      </>
                                    ) : null}
                                  </div>
                                </div>
                              </div>

                              {hasDetails && (
                                <span className="flex shrink-0 items-center gap-1 rounded-lg bg-slate-800/80 px-2.5 py-1 text-[10.5px] text-slate-300">
                                  {isExpanded ? '收起详情' : `看这步改了哪 ${changedCount} 条`}
                                  {isExpanded ? (
                                    <ChevronDown className="h-3.5 w-3.5 text-indigo-300" />
                                  ) : (
                                    <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
                                  )}
                                </span>
                              )}
                            </div>

                            {isExpanded && stepDiff && changedCount > 0 && (
                              <div className="border-t border-slate-800/90 bg-slate-950/55 px-4 py-2.5 space-y-1.5">
                                {stepDiff.converged.map(({ rel, reason }) => (
                                  <div
                                    key={`s-blk-${rel.id}`}
                                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-500/25 bg-rose-950/20 px-2.5 py-1.5 text-[11px]"
                                  >
                                    <span className="font-mono text-slate-100">
                                      {rel.srcIp} → {rel.dstIp}:{rel.dstPort}{' '}
                                      <span className="font-sans text-[10px] text-slate-400">
                                        ({rel.service})
                                      </span>
                                    </span>
                                    <span className="text-[10px] text-rose-200">
                                      {formatHideReasonLabel(reason)}
                                    </span>
                                  </div>
                                ))}
                                {stepDiff.statusChanged.map(({ rel, from, to }) => (
                                  <div
                                    key={`s-chg-${rel.id}`}
                                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-500/25 bg-emerald-950/20 px-2.5 py-1.5 text-[11px]"
                                  >
                                    <span className="font-mono text-slate-100">
                                      {rel.srcIp} → {rel.dstIp}:{rel.dstPort}{' '}
                                      <span className="font-sans text-[10px] text-slate-400">
                                        ({rel.service})
                                      </span>
                                    </span>
                                    <span className="text-[10px] text-emerald-200">
                                      {formatDecisionLabel(from)} → {formatDecisionLabel(to)}
                                    </span>
                                  </div>
                                ))}
                                {stepDiff.restored.map(({ rel, toDecision }) => (
                                  <div
                                    key={`s-res-${rel.id}`}
                                    className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-cyan-500/25 bg-cyan-950/20 px-2.5 py-1.5 text-[11px]"
                                  >
                                    <span className="font-mono text-slate-100">
                                      {rel.srcIp} → {rel.dstIp}:{rel.dstPort}
                                    </span>
                                    <span className="text-[10px] text-cyan-200">
                                      恢复显示（{formatDecisionLabel(toDecision)}）
                                    </span>
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        );
                      }
                    )}
                  </div>

                  {/* Recent Operation Logs (compact) */}
                  {props.view2Logs.length > 0 && (
                    <div className="space-y-1.5 pt-1">
                      <div className="text-[11px] font-semibold text-slate-400">
                        最近操作流水（{props.view2Logs.length}）
                      </div>
                      <div className="max-h-40 space-y-1 overflow-y-auto pr-0.5 aegis-scroll">
                        {props.view2Logs.slice(0, 20).map((log) => {
                          const badge = formatActionTypeBadge(log.actionType);
                          return (
                            <div
                              key={log.id}
                              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800/80 bg-slate-900/45 px-3 py-1.5 text-[10.5px]"
                            >
                              <div className="flex items-center gap-2 min-w-0">
                                <span
                                  className={`shrink-0 rounded border px-1.5 py-0.2 text-[9.5px] font-medium ${badge.cls}`}
                                >
                                  {badge.label}
                                </span>
                                <span className="truncate text-slate-200">{log.summary}</span>
                              </div>
                              <span className="shrink-0 font-mono text-[10px] text-slate-500">
                                {log.timestamp}
                              </span>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          {/* ================= VIEW 3: POLICY VERSION HISTORY ================= */}
          {props.activeView === 'view3' && (
            <div className="space-y-4">
              {v3Baseline && v3Latest && v3OverviewDiff && (
                <div className="rounded-2xl border border-slate-700/65 bg-gradient-to-br from-slate-900/95 via-slate-900/80 to-indigo-950/40 p-4 space-y-3">
                  <div className="flex items-start gap-2.5">
                    <span className="mt-0.5 shrink-0 rounded-md bg-indigo-500/25 px-2 py-0.5 text-[10.5px] font-semibold text-indigo-200">
                      一句话看懂
                    </span>
                    <div className="text-[12.5px] leading-relaxed text-slate-100">
                      {scopeTitle}最初共有{' '}
                      <strong className="font-mono text-white">{v3OverviewDiff.countA} 条</strong>
                      生效策略，现在有{' '}
                      <strong className="font-mono text-indigo-200">{v3OverviewDiff.countB} 条</strong>
                      {v3OverviewDiff.added.length > 0 || v3OverviewDiff.removed.length > 0 ? (
                        <>
                          （累计新增{' '}
                          <strong className="text-emerald-300">{v3OverviewDiff.added.length} 条</strong>、移除{' '}
                          <strong className="text-rose-300">{v3OverviewDiff.removed.length} 条</strong>）
                        </>
                      ) : (
                        '（与最初版本完全一致）'
                      )}
                      ；端口防护罩从{' '}
                      <strong className="font-mono text-violet-200">
                        {v3Baseline.stats.shieldedPortCount} → {v3Latest.stats.shieldedPortCount}
                      </strong>{' '}
                      个。
                    </div>
                  </div>
                </div>
              )}

              {props.view3Snapshots.length >= 2 && v3A && v3B && v3Diff && (
                <div className="rounded-xl border border-indigo-500/30 bg-indigo-950/20 p-3.5 space-y-2.5">
                  <div className="flex flex-wrap items-center gap-2 text-[11px]">
                    <span className="font-semibold text-indigo-200">对比两版策略：</span>
                    <select
                      value={v3A.id}
                      onChange={(e) => setV3CompareA(e.target.value)}
                      className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-slate-100"
                    >
                      {props.view3Snapshots.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.summary} ({s.createdAt})
                        </option>
                      ))}
                    </select>
                    <ArrowRight className="h-3.5 w-3.5 text-slate-400" />
                    <select
                      value={v3B.id}
                      onChange={(e) => setV3CompareB(e.target.value)}
                      className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-slate-100"
                    >
                      {props.view3Snapshots.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.summary} ({s.createdAt})
                        </option>
                      ))}
                    </select>
                    <span className="ml-auto text-[10.5px] text-slate-300">
                      {v3Diff.countA} → {v3Diff.countB} 条（
                      <span className="font-mono text-emerald-300">+{v3Diff.added.length}</span> /{' '}
                      <span className="font-mono text-rose-300">-{v3Diff.removed.length}</span>）
                    </span>
                  </div>

                  {(v3Diff.added.length > 0 || v3Diff.removed.length > 0) && (
                    <div className="max-h-36 space-y-1 overflow-y-auto pr-0.5 aegis-scroll text-[10.5px]">
                      {v3Diff.added.map((p) => (
                        <div
                          key={`v3add-${p.id}`}
                          className="flex items-center justify-between rounded-lg border border-emerald-500/25 bg-emerald-950/20 px-2.5 py-1"
                        >
                          <span className="font-mono text-slate-100">
                            + {p.srcLabel} → {p.dstLabel}
                          </span>
                          <span className="text-[10px] text-emerald-300">新增策略</span>
                        </div>
                      ))}
                      {v3Diff.removed.map((p) => (
                        <div
                          key={`v3rem-${p.id}`}
                          className="flex items-center justify-between rounded-lg border border-rose-500/25 bg-rose-950/20 px-2.5 py-1"
                        >
                          <span className="font-mono text-slate-100">
                            − {p.srcLabel} → {p.dstLabel}
                          </span>
                          <span className="text-[10px] text-rose-300">移除策略</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              <div className="space-y-2">
                {props.view3Snapshots.map((snap, idx) => {
                  const total = props.view3Snapshots.length;
                  const versionNum = total - idx;
                  const isBase = idx === total - 1;
                  const prevSnap = idx < total - 1 ? props.view3Snapshots[idx + 1] : null;
                  const stepDiff = prevSnap ? computeV3PairDiff(prevSnap, snap) : null;
                  const isExpanded = Boolean(expandedV3Ids[snap.id]);
                  const hasDetail =
                    (snap.changeDetails && snap.changeDetails.length > 0) ||
                    (stepDiff && (stepDiff.added.length > 0 || stepDiff.removed.length > 0));

                  return (
                    <div
                      key={snap.id}
                      className="overflow-hidden rounded-xl border border-slate-700/60 bg-slate-900/55"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-3">
                        <div
                          role="button"
                          tabIndex={0}
                          onClick={() => hasDetail && toggleV3Expand(snap.id)}
                          onKeyDown={(e) => {
                            if (hasDetail && (e.key === 'Enter' || e.key === ' ')) {
                              e.preventDefault();
                              toggleV3Expand(snap.id);
                            }
                          }}
                          className={`flex min-w-0 flex-1 items-start gap-2.5 ${
                            hasDetail ? 'cursor-pointer' : ''
                          }`}
                        >
                          <span
                            className={`mt-0.5 shrink-0 rounded-md px-2 py-0.5 text-[10px] font-semibold ${
                              isBase
                                ? 'bg-slate-800 text-slate-200'
                                : 'bg-indigo-500/25 text-indigo-200'
                            }`}
                          >
                            {isBase ? '第 1 版' : `第 ${versionNum} 版`}
                          </span>
                          <div className="min-w-0">
                            <div className="font-semibold text-white">
                              {isBase ? '初始生效策略基线' : snap.summary}
                            </div>
                            <div className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[10.5px] text-slate-400">
                              <span>{snap.createdAt}</span>
                              <span>
                                共 <strong className="font-mono text-slate-200">{snap.stats.totalEnforced}</strong>{' '}
                                条策略（白名单 {snap.stats.whitelistCount} / 单黑 {snap.stats.singleBlacklistCount} /
                                ALL 兜底 {snap.stats.allBlacklistCount}）
                              </span>
                              {stepDiff && (stepDiff.added.length > 0 || stepDiff.removed.length > 0) && (
                                <span className="rounded bg-slate-950/75 px-1.5 py-0.5 font-mono text-[10px]">
                                  {stepDiff.countA} → {stepDiff.countB} 条
                                  {stepDiff.added.length > 0 && (
                                    <span className="ml-1 text-emerald-300">+{stepDiff.added.length}</span>
                                  )}
                                  {stepDiff.removed.length > 0 && (
                                    <span className="ml-1 text-rose-300">-{stepDiff.removed.length}</span>
                                  )}
                                </span>
                              )}
                            </div>
                          </div>
                        </div>

                        <div className="flex shrink-0 gap-1.5">
                          <button
                            type="button"
                            onClick={() => {
                              props.onPreviewView3Snapshot(snap);
                              props.onClose();
                            }}
                            className="flex items-center gap-1 rounded-lg border border-slate-600 px-2.5 py-1 text-[10.5px] text-slate-200 hover:bg-slate-800 cursor-pointer"
                          >
                            <Eye className="h-3 w-3" />
                            回看画面
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              props.onRestoreView3Snapshot(snap);
                              props.onClose();
                            }}
                            className="flex items-center gap-1 rounded-lg bg-indigo-500/25 px-2.5 py-1 text-[10.5px] text-indigo-200 hover:bg-indigo-500/40 cursor-pointer"
                          >
                            <RotateCcw className="h-3 w-3" />
                            恢复此版本
                          </button>
                        </div>
                      </div>

                      {isExpanded && hasDetail && (
                        <div className="border-t border-slate-800/90 bg-slate-950/55 px-4 py-2.5 space-y-1 text-[10.5px]">
                          {snap.changeDetails.map((line, i) => (
                            <div key={`cd-${i}`} className="text-slate-300">
                              • {line}
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
