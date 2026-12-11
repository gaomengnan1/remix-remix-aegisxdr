import React, { useEffect, useState } from 'react';
import {
  AlertCircle,
  Check,
  ChevronDown,
  ChevronRight,
  Cpu,
  Edit3,
  History,
  Plus,
  Search,
  Shield,
  ShieldOff,
  Trash2,
  X,
} from 'lucide-react';
import {
  AgentStatus,
  AssetPort,
  NetworkAsset,
  NetworkSubnet,
  NetworkZone,
} from '../types/topology';
import {
  EnrichedRealRelation,
  HiddenRelationItem,
  IndirectAccessPath,
  IndirectDirectionFilter,
  IpTrafficDirectionFilter,
  PolicyReachableEdge,
  PortShieldVisualState,
  RelationDecision,
  ThreeViewSelectedEntity,
  UnifiedPolicyRule,
  View1UndirectedPair,
  ViewKey,
} from '../types/threeView';
import { getCriticalVulns } from '../engine/threeViewEngine';

interface ThreeViewRightDrawerProps {
  activeView: ViewKey;
  selectedEntity: ThreeViewSelectedEntity;
  onClose: () => void;
  zones: NetworkZone[];
  subnets: NetworkSubnet[];
  assets: NetworkAsset[];
  visibleAssets?: NetworkAsset[];
  view1FocusPairs: View1UndirectedPair[];
  view2Relations: EnrichedRealRelation[];
  view2HiddenRelations: HiddenRelationItem[];
  relationDecisions: Record<string, RelationDecision>;
  onDecideRelation: (rel: EnrichedRealRelation, decision: RelationDecision) => void;
  onSearchBySrcIp?: (ip: string) => void;
  ipTrafficFilter?: IpTrafficDirectionFilter;
  onChangeIpTrafficFilter?: (f: IpTrafficDirectionFilter) => void;
  indirectDirectionFilter?: IndirectDirectionFilter;
  onChangeIndirectDirectionFilter?: (f: IndirectDirectionFilter) => void;
  indirectPaths?: IndirectAccessPath[];
  selectedIndirectPathId?: string | null;
  onSelectIndirectPath?: (pathId: string | null) => void;
  onOpenHistory: () => void;
  view3Edges: PolicyReachableEdge[];
  policies: UnifiedPolicyRule[];
  shieldMap: Map<string, PortShieldVisualState>;
  activeZoneId: string | null;
  activeSubnetId: string | null;
  activeIpId: string | null;
  isReadOnlySnapshot: boolean;
  onDrillZone: (id: string) => void;
  onDrillSubnet: (id: string) => void;
  onDrillIp: (id: string) => void;
  onDrillPort: (assetId: string, portId: string) => void;
  onChangeAgentStatus: (assetId: string, status: AgentStatus) => void;
  onQuickAddPortPolicy: (asset: NetworkAsset, port: AssetPort, kind: 'whitelist' | 'all_blacklist') => void;
  onOpenEditPolicy: (policy: UnifiedPolicyRule) => void;
  onRequestDeletePolicy: (policy: UnifiedPolicyRule) => void;
}

const AGENT_STATUS_OPTIONS: Array<{ value: AgentStatus; label: string; cls: string }> = [
  { value: 'online_capable', label: '在线可用', cls: 'text-emerald-300 border-emerald-500/40 bg-emerald-500/15' },
  { value: 'offline', label: '离线', cls: 'text-amber-300 border-amber-500/40 bg-amber-500/15' },
  { value: 'abnormal', label: '异常', cls: 'text-rose-300 border-rose-500/40 bg-rose-500/15' },
  { value: 'not_installed', label: '未安装', cls: 'text-slate-300 border-slate-600 bg-slate-800/70' },
];

export const ThreeViewRightDrawer: React.FC<ThreeViewRightDrawerProps> = (props) => {
  const { selectedEntity, onClose, zones, subnets, assets, activeView } = props;
  const [expandedPortIds, setExpandedPortIds] = useState<Record<string, boolean>>({});
  const currentIpKey = selectedEntity?.type === 'ip' ? selectedEntity.id : '';

  useEffect(() => {
    setExpandedPortIds({});
  }, [currentIpKey]);

  if (!selectedEntity) return null;

  let title = '对象详情';
  let subtitle = '';
  let body: React.ReactNode = null;

  if (selectedEntity.type === 'zone') {
    const z = zones.find((x) => x.id === selectedEntity.id);
    if (!z) return null;
    const zSubs = subnets.filter((s) => s.zoneId === z.id);
    const zAssets = assets.filter((a) => a.zoneId === z.id);
    const zVisAssets = (props.visibleAssets ?? assets).filter((a) => a.zoneId === z.id);
    const critCount = zAssets.filter((a) => getCriticalVulns(a).length > 0).length;
    title = z.name;
    subtitle = `安全区域 · ${z.code}`;
    body = (
      <div className="space-y-3 text-[11.5px]">
        <div className="flex items-center gap-1.5 rounded-lg border border-indigo-400/30 bg-indigo-950/35 px-2.5 py-1.5 text-[10.5px] text-indigo-200">
          <span
            className="h-2 w-2 shrink-0 rounded-full"
            style={{ background: z.color }}
          />
          <span>
            层级位置：全网区域 › <strong className="text-white">{z.name}</strong>（下辖{' '}
            {zSubs.length} 个网段）
          </span>
        </div>
        <p className="text-slate-300 leading-relaxed">{z.description}</p>
        <div className="grid grid-cols-3 gap-2 text-center">
          <div className="rounded-xl bg-slate-900/60 p-2">
            <div className="text-[10px] text-slate-400">下辖网段</div>
            <div className="font-mono text-base font-bold text-teal-300">{zSubs.length}</div>
          </div>
          <div className="rounded-xl bg-slate-900/60 p-2">
            <div className="text-[10px] text-slate-400">
              {activeView === 'view2' && zVisAssets.length !== zAssets.length
                ? '有访问/总 IP'
                : 'IP 资产'}
            </div>
            <div className="font-mono text-base font-bold text-indigo-300">
              {activeView === 'view2' && zVisAssets.length !== zAssets.length
                ? `${zVisAssets.length}/${zAssets.length}`
                : zAssets.length}
            </div>
          </div>
          <div className="rounded-xl bg-slate-900/60 p-2">
            <div className="text-[10px] text-slate-400">关键漏洞 IP</div>
            <div className="font-mono text-base font-bold text-amber-300">{critCount}</div>
          </div>
        </div>

        {/* Child Subnets list so L1 Zone -> L2 Subnet hierarchy is unmistakably clear */}
        <div>
          <div className="mb-1.5 flex items-center justify-between text-[11px]">
            <span className="font-semibold text-slate-200">
              本区域下辖网段（{zSubs.length}）
            </span>
            <span className="text-[9.5px] text-slate-500">点击网段展开 IP</span>
          </div>
          <div className="max-h-64 space-y-1.5 overflow-y-auto pr-0.5 aegis-scroll">
            {zSubs.map((sub) => {
              const subAll = zAssets.filter((a) => a.subnetId === sub.id);
              const subVis = zVisAssets.filter((a) => a.subnetId === sub.id);
              const subCrit = subAll.filter((a) => getCriticalVulns(a).length > 0).length;
              const isSplit = activeView === 'view2' && subVis.length !== subAll.length;
              return (
                <button
                  key={sub.id}
                  type="button"
                  onClick={() => props.onDrillSubnet(sub.id)}
                  className="flex w-full items-center justify-between gap-2 rounded-xl border border-slate-700/55 bg-slate-900/60 px-2.5 py-2 text-left transition hover:border-teal-400/60 hover:bg-slate-800/70 cursor-pointer"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5">
                      <span className="rounded bg-teal-500/20 px-1 py-0.2 text-[9px] font-semibold text-teal-300">
                        网段
                      </span>
                      <span className="truncate font-mono text-[11px] font-semibold text-slate-100">
                        {sub.cidr}
                      </span>
                    </div>
                    <div className="mt-0.5 truncate text-[10px] text-slate-400">
                      {sub.name} ·{' '}
                      {isSplit ? (
                        <>
                          <span className="text-emerald-300">{subVis.length}</span>/{subAll.length} IP
                        </>
                      ) : (
                        `${subAll.length} IP`
                      )}
                      {subCrit > 0 && (
                        <span className="ml-1 text-amber-300">· {subCrit} 关键漏洞</span>
                      )}
                    </div>
                  </div>
                  <ChevronRight className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                </button>
              );
            })}
          </div>
        </div>

        {props.activeZoneId !== z.id && (
          <button
            type="button"
            onClick={() => props.onDrillZone(z.id)}
            className="aegis-btn-primary flex w-full items-center justify-center gap-1 rounded-xl py-2 text-[11.5px] font-medium cursor-pointer"
          >
            {zSubs.length === 1 ? '进入并展开 IP（单网段）' : '在拓扑中进入该区域'}
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
        )}
      </div>
    );
  } else if (selectedEntity.type === 'subnet') {
    const s = subnets.find((x) => x.id === selectedEntity.id);
    if (!s) return null;
    const parentZone = zones.find((z) => z.id === s.zoneId);
    const sAssets = assets.filter((a) => a.subnetId === s.id);
    const sVisibleAssets = (props.visibleAssets ?? assets).filter((a) => a.subnetId === s.id);
    const showActiveSplit = activeView === 'view2' && sVisibleAssets.length !== sAssets.length;
    title = s.cidr;
    subtitle = `网段 · ${s.name}`;
    body = (
      <div className="space-y-3 text-[11.5px]">
        {parentZone && (
          <button
            type="button"
            onClick={() => props.onDrillZone(parentZone.id)}
            className="flex w-full items-center justify-between rounded-xl border border-slate-700/60 bg-slate-900/60 px-2.5 py-1.5 text-left text-[10.5px] hover:border-indigo-400/50 cursor-pointer"
          >
            <span className="flex items-center gap-1.5 text-slate-300">
              <span
                className="h-2 w-2 rounded-full"
                style={{ background: parentZone.color }}
              />
              所属区域：<strong className="text-white">{parentZone.name}</strong>
            </span>
            <span className="text-[9.5px] text-indigo-300">查看区域 →</span>
          </button>
        )}
        <div className="grid grid-cols-2 gap-2 text-center">
          <div className="rounded-xl bg-slate-900/60 p-2">
            <div className="text-[10px] text-slate-400">
              {showActiveSplit ? '有访问 / 总 IP' : 'IP 数量'}
            </div>
            <div className="font-mono text-base font-bold text-slate-100">
              {showActiveSplit ? (
                <>
                  <span className="text-emerald-300">{sVisibleAssets.length}</span>
                  <span className="text-xs font-normal text-slate-500"> / {sAssets.length}</span>
                </>
              ) : (
                sAssets.length
              )}
            </div>
          </div>
          <div className="rounded-xl bg-slate-900/60 p-2">
            <div className="text-[10px] text-slate-400">关键漏洞 IP</div>
            <div className="font-mono text-base font-bold text-amber-300">
              {sVisibleAssets.filter((a) => getCriticalVulns(a).length > 0).length}
            </div>
          </div>
        </div>
        {props.activeSubnetId !== s.id && (
          <button
            type="button"
            onClick={() => props.onDrillSubnet(s.id)}
            className="aegis-btn-primary flex w-full items-center justify-center gap-1 rounded-xl py-2 text-[11.5px] font-medium cursor-pointer"
          >
            展开该网段全部 IP
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
        )}
      </div>
    );
  }  else if (selectedEntity.type === 'ip') {
    const a = assets.find((x) => x.id === selectedEntity.id);
    if (!a) return null;
    const parentZone = zones.find((z) => z.id === a.zoneId);
    const parentSubnet = subnets.find((s) => s.id === a.subnetId);
    const critCount = a.vulnerabilities.filter((v) => v.severity === 'critical').length;
    const highCount = a.vulnerabilities.filter((v) => v.severity === 'high').length;
    const medCount = a.vulnerabilities.filter((v) => v.severity === 'medium').length;
    const portIdSet = new Set(a.ports.map((p) => p.id));
    const hostOnlyVulns = a.vulnerabilities.filter((v) => !v.portId || !portIdSet.has(v.portId));
    const hostOnlyWeakPwds = a.weakPasswords.filter((w) => !w.portId || !portIdSet.has(w.portId));
    const trafficFilter: IpTrafficDirectionFilter = props.ipTrafficFilter ?? 'inbound';
    const indirectDirFilter: IndirectDirectionFilter = props.indirectDirectionFilter ?? 'all';
    const allIndirectPaths = props.indirectPaths ?? [];
    const inboundIndirectPaths = allIndirectPaths.filter((p) => p.direction === 'inbound_indirect');
    const outboundIndirectPaths = allIndirectPaths.filter((p) => p.direction === 'outbound_indirect');

    const renderSeverityBadge = (sev: 'critical' | 'high' | 'medium') =>
      sev === 'critical' ? (
        <span className="shrink-0 rounded bg-rose-500/25 px-1.5 py-0.2 text-[9px] font-semibold text-rose-200">
          严重
        </span>
      ) : sev === 'high' ? (
        <span className="shrink-0 rounded bg-amber-500/25 px-1.5 py-0.2 text-[9px] font-semibold text-amber-200">
          高危
        </span>
      ) : (
        <span className="shrink-0 rounded bg-sky-500/20 px-1.5 py-0.2 text-[9px] font-semibold text-sky-200">
          中危
        </span>
      );

    const showInboundIndirectBlock =
      indirectDirFilter === 'all' || indirectDirFilter === 'inbound_indirect';
    const showOutboundIndirectBlock =
      indirectDirFilter === 'all' || indirectDirFilter === 'outbound_indirect';

    const renderIndirectSection = () => (
      <div className="space-y-2">
        <div className="grid grid-cols-3 gap-1 rounded-lg border border-slate-800/80 bg-slate-950/60 p-0.5 text-[9.5px]">
          {(
            [
              {
                key: 'all',
                label: '全部间接',
                count: allIndirectPaths.length,
                cls: 'bg-slate-700/80 text-white',
              },
              {
                key: 'inbound_indirect',
                label: '间接入站',
                count: inboundIndirectPaths.length,
                cls: 'bg-amber-500/25 text-amber-200',
              },
              {
                key: 'outbound_indirect',
                label: '间接出站',
                count: outboundIndirectPaths.length,
                cls: 'bg-violet-500/25 text-violet-200',
              },
            ] as const
          ).map((sub) => (
            <button
              key={sub.key}
              type="button"
              onClick={() => props.onChangeIndirectDirectionFilter?.(sub.key)}
              className={`rounded-md py-1 font-medium transition cursor-pointer ${
                indirectDirFilter === sub.key
                  ? sub.cls
                  : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200'
              }`}
            >
              {sub.label} <span className="font-mono text-[9px] opacity-85">{sub.count}</span>
            </button>
          ))}
        </div>

        <div className="rounded-lg border border-slate-800/70 bg-slate-950/45 px-2 py-1.5 text-[9.5px] leading-relaxed text-slate-400">
          <span className="text-slate-300">线型规则：</span>第 1 跳直连保持实线（出站蓝 / 入站绿灰），第 2~3 跳经跳板延伸为虚线（间接入站琥珀 / 间接出站紫）。
        </div>

        {allIndirectPaths.length === 0 ? (
          <div className="rounded-lg border border-slate-800/80 bg-slate-950/45 px-2.5 py-2 text-[10px] text-slate-500">
            当前暂无经由 1~2 个跳板节点形成的间接入站或间接出站路径。
          </div>
        ) : (
          <>
            <div className="flex items-center justify-between text-[9.5px] text-slate-400">
              <span>点击任意路径在三维拓扑单独高亮该多跳链路</span>
              {props.selectedIndirectPathId && (
                <button
                  type="button"
                  onClick={() => props.onSelectIndirectPath?.(null)}
                  className="text-indigo-300 hover:text-indigo-200 cursor-pointer"
                >
                  显示全部
                </button>
              )}
            </div>

            {showInboundIndirectBlock && (
              <div>
                <div className="mb-1 flex items-center justify-between text-[10px] font-semibold text-amber-300">
                  <span>间接入站（上游经跳板 → 本 IP，{inboundIndirectPaths.length}）</span>
                  <span className="text-[9px] font-normal text-amber-300/75">琥珀虚线 → 实线入站</span>
                </div>
                {inboundIndirectPaths.length === 0 ? (
                  <div className="rounded-lg border border-slate-800/70 bg-slate-950/40 px-2.5 py-1.5 text-[9.5px] text-slate-500">
                    本 IP 当前无上游经跳板打入的间接入站链路（0 条）。
                  </div>
                ) : (
                  <div className="max-h-40 space-y-1 overflow-y-auto pr-0.5 aegis-scroll">
                    {inboundIndirectPaths.map((p) => {
                      const isSel = props.selectedIndirectPathId === p.id;
                      return (
                        <button
                          key={p.id}
                          type="button"
                          onClick={() => props.onSelectIndirectPath?.(isSel ? null : p.id)}
                          className={`w-full rounded-lg border px-2 py-1.5 text-left text-[10px] transition cursor-pointer ${
                            isSel
                              ? 'border-amber-400/75 bg-amber-950/40'
                              : 'border-slate-700/50 bg-slate-950/60 hover:border-amber-400/45'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-1">
                            <span className="rounded bg-amber-500/20 px-1 py-0.2 text-[9px] font-semibold text-amber-200">
                              {p.hops} 跳间接入站
                            </span>
                            <span className="truncate font-mono text-[9.5px] text-slate-400">
                              跳板：{p.nodeIps.slice(1, -1).join(' → ')}
                            </span>
                          </div>
                          <div className="mt-1 flex flex-wrap items-center gap-1 font-mono text-[9.5px] text-slate-100">
                            {p.edges.map((ed, eIdx) => (
                              <React.Fragment key={`${p.id}-${eIdx}`}>
                                {eIdx === 0 && <span className="text-amber-200">{ed.srcIp}</span>}
                                <span className="text-slate-500">→</span>
                                {ed.dstPort && (
                                  <span className="text-teal-300">:{ed.dstPort}</span>
                                )}
                                <span
                                  className={
                                    eIdx === p.edges.length - 1
                                      ? 'font-semibold text-white'
                                      : 'text-emerald-300'
                                  }
                                >
                                  {eIdx === p.edges.length - 1 ? '本机' : ed.dstIp}
                                </span>
                              </React.Fragment>
                            ))}
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            {showOutboundIndirectBlock && (
              <div>
                <div className="mb-1 flex items-center justify-between text-[10px] font-semibold text-violet-300">
                  <span>间接出站（本 IP 经跳板 → 下游，{outboundIndirectPaths.length}）</span>
                  <span className="text-[9px] font-normal text-violet-300/75">蓝实线 → 紫色虚线</span>
                </div>
                {outboundIndirectPaths.length === 0 ? (
                  <div className="rounded-lg border border-slate-800/70 bg-slate-950/40 px-2.5 py-1.5 text-[9.5px] text-slate-500">
                    本 IP 当前无经跳板继续向外访问的间接出站链路（0 条）。
                  </div>
                ) : (
                  <div className="max-h-40 space-y-1 overflow-y-auto pr-0.5 aegis-scroll">
                    {outboundIndirectPaths.map((p) => {
                      const isSel = props.selectedIndirectPathId === p.id;
                      return (
                        <button
                          key={p.id}
                          type="button"
                          onClick={() => props.onSelectIndirectPath?.(isSel ? null : p.id)}
                          className={`w-full rounded-lg border px-2 py-1.5 text-left text-[10px] transition cursor-pointer ${
                            isSel
                              ? 'border-violet-400/75 bg-violet-950/40'
                              : 'border-slate-700/50 bg-slate-950/60 hover:border-violet-400/45'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-1">
                            <span className="rounded bg-violet-500/20 px-1 py-0.2 text-[9px] font-semibold text-violet-200">
                              {p.hops} 跳间接出站
                            </span>
                            <span className="truncate font-mono text-[9.5px] text-slate-400">
                              跳板：{p.nodeIps.slice(1, -1).join(' → ')}
                            </span>
                          </div>
                          <div className="mt-1 flex flex-wrap items-center gap-1 font-mono text-[9.5px] text-slate-100">
                            {p.edges.map((ed, eIdx) => (
                              <React.Fragment key={`${p.id}-${eIdx}`}>
                                {eIdx === 0 && <span className="font-semibold text-white">本机</span>}
                                <span className="text-slate-500">→</span>
                                {ed.dstPort && (
                                  <span className="text-teal-300">:{ed.dstPort}</span>
                                )}
                                <span
                                  className={
                                    eIdx === p.edges.length - 1
                                      ? 'text-violet-300'
                                      : 'text-sky-300'
                                  }
                                >
                                  {ed.dstIp}
                                </span>
                              </React.Fragment>
                            ))}
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            )}
          </>
        )}
      </div>
    );

    title = a.ip;
    subtitle = `${a.hostname} · ${a.role}`;
    body = (
      <div className="space-y-3 text-[11px]">
        {props.activeIpId !== a.id && (
          <button
            type="button"
            onClick={() => props.onDrillIp(a.id)}
            className="aegis-btn-primary flex w-full items-center justify-center gap-1 rounded-xl py-1.5 text-[11px] font-medium cursor-pointer"
          >
            聚焦该 IP 并展开 {a.ports.length} 个端口
            <ChevronRight className="h-3.5 w-3.5" />
          </button>
        )}

        {/* Complete IP Profile Card */}
        <div className="rounded-xl border border-slate-700/55 bg-slate-900/60 p-2.5 space-y-2">
          <div className="flex flex-wrap items-center gap-1 text-[10px]">
            {parentZone && (
              <button
                type="button"
                onClick={() => props.onDrillZone(parentZone.id)}
                className="flex items-center gap-1 rounded-md bg-slate-800/90 px-1.5 py-0.5 text-slate-200 hover:bg-indigo-500/25 cursor-pointer"
              >
                <span
                  className="h-1.5 w-1.5 rounded-full"
                  style={{ background: parentZone.color }}
                />
                {parentZone.name}
              </button>
            )}
            {parentSubnet && (
              <>
                <span className="text-slate-600">›</span>
                <button
                  type="button"
                  onClick={() => props.onDrillSubnet(parentSubnet.id)}
                  className="rounded-md bg-slate-800/90 px-1.5 py-0.5 font-mono text-teal-200 hover:bg-teal-500/25 cursor-pointer"
                >
                  {parentSubnet.cidr}
                </button>
              </>
            )}
          </div>
          <div className="grid grid-cols-2 gap-1.5 text-[10px]">
            <div className="rounded-lg bg-slate-950/60 px-2 py-1">
              <div className="text-[9.5px] text-slate-500">主机名 / 角色</div>
              <div className="truncate font-mono text-slate-200">{a.hostname}</div>
              <div className="truncate text-[9.5px] text-slate-400">{a.role}</div>
            </div>
            <div className="rounded-lg bg-slate-950/60 px-2 py-1">
              <div className="text-[9.5px] text-slate-500">综合风险分 / 漏洞</div>
              <div className="font-mono text-sm font-bold text-amber-300">
                {a.rawRiskScore !== null ? Math.min(1000, a.rawRiskScore) : '未检'}
              </div>
              <div className="text-[9.5px] text-slate-400">
                共 {a.vulnerabilities.length} 漏洞 · {a.weakPasswords.length} 弱口令
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-1 text-[9.5px]">
            <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-rose-200">
              严重 {critCount}
            </span>
            <span className="rounded bg-amber-500/20 px-1.5 py-0.5 text-amber-200">
              高危 {highCount}
            </span>
            <span className="rounded bg-sky-500/20 px-1.5 py-0.5 text-sky-200">
              中危 {medCount}
            </span>
            {a.weakPasswords.length > 0 && (
              <span className="rounded bg-orange-500/20 px-1.5 py-0.5 text-orange-200">
                弱口令 {a.weakPasswords.length}
              </span>
            )}
            {a.exposureTags.map((tag) => (
              <span
                key={tag}
                className="rounded bg-indigo-500/20 px-1.5 py-0.5 text-indigo-200"
              >
                {tag}
              </span>
            ))}
          </div>
        </div>

        {/* View 2: 4-Way Interactive Access Switcher (入站 / 出站 / 全部 / 间接) */}
        {activeView === 'view2' && (() => {
          const inboundRels = props.view2Relations.filter((r) => r.dstIp === a.ip);
          const outboundRels = props.view2Relations.filter((r) => r.srcIp === a.ip);
          const ipHiddenCount = props.view2HiddenRelations.filter(
            (h) => h.relation.dstIp === a.ip || h.relation.srcIp === a.ip
          ).length;

          const renderV2Row = (r: EnrichedRealRelation, dir: 'in' | 'out') => {
            const dec = props.relationDecisions[r.id] ?? r.initialDecision;
            const peerIp = dir === 'in' ? r.srcIp : r.dstIp;
            const peerAsset = assets.find((x) => x.ip === peerIp);
            return (
              <div
                key={`${dir}-${r.id}`}
                className="flex items-center justify-between gap-1 rounded-lg border border-slate-700/50 bg-slate-950/60 px-2 py-1.5 text-[10px]"
              >
                <div className="min-w-0">
                  <button
                    type="button"
                    onClick={() => peerAsset && props.onDrillIp(peerAsset.id)}
                    className="truncate font-mono text-slate-100 hover:text-indigo-300 cursor-pointer text-left"
                    title={peerAsset ? `点击聚焦查看 ${peerIp}` : undefined}
                  >
                    {dir === 'in' ? (
                      <>
                        {r.srcIp} <span className="text-slate-500">→</span>{' '}
                        <span className="text-teal-300">:{r.dstPort}</span>
                      </>
                    ) : (
                      <>
                        <span className="text-sky-300">出站 →</span> {r.dstIp}
                        <span className="text-teal-300">:{r.dstPort}</span>
                      </>
                    )}
                  </button>
                  <div className="truncate text-[9.5px] text-slate-400">
                    {dir === 'in'
                      ? `${r.srcAppName} · ${r.service} · ${r.accessCount}次`
                      : `${r.dstHostname} · ${r.service} · ${r.accessCount}次`}
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-1">
                  {dec !== 'allowed' && (
                    <button
                      type="button"
                      onClick={() => props.onDecideRelation(r, 'allowed')}
                      className="rounded bg-emerald-500/20 px-1.5 py-0.5 text-emerald-300 hover:bg-emerald-500/35 cursor-pointer"
                    >
                      允许
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => props.onDecideRelation(r, 'denied')}
                    className="rounded bg-amber-500/20 px-1.5 py-0.5 text-amber-200 hover:bg-amber-500/35 cursor-pointer"
                  >
                    拒绝
                  </button>
                </div>
              </div>
            );
          };

          const tabOpts: Array<{ key: IpTrafficDirectionFilter; label: string; count: number }> = [
            { key: 'inbound', label: '入站', count: inboundRels.length },
            { key: 'outbound', label: '出站', count: outboundRels.length },
            { key: 'both', label: '全部', count: inboundRels.length + outboundRels.length },
            { key: 'indirect', label: '间接', count: allIndirectPaths.length },
          ];

          return (
            <div className="rounded-xl border border-slate-700/55 bg-slate-900/55 p-2.5 space-y-2">
              <div className="flex items-center justify-between gap-1">
                <span className="font-semibold text-indigo-200">真实访问关系</span>
                <button
                  type="button"
                  onClick={props.onOpenHistory}
                  className="flex items-center gap-0.5 rounded-md bg-indigo-500/15 px-1.5 py-0.5 text-[9.5px] text-indigo-200 hover:bg-indigo-500/30 cursor-pointer"
                >
                  <History className="h-2.5 w-2.5" />
                  历史{ipHiddenCount > 0 ? `(-${ipHiddenCount})` : ''}
                </button>
              </div>

              <div className="grid grid-cols-4 gap-1 rounded-lg bg-slate-950/75 p-0.5 text-[10px]">
                {tabOpts.map((t) => {
                  const active = trafficFilter === t.key;
                  return (
                    <button
                      key={t.key}
                      type="button"
                      onClick={() => props.onChangeIpTrafficFilter?.(t.key)}
                      className={`rounded-md py-1 font-medium transition cursor-pointer ${
                        active
                          ? t.key === 'outbound'
                            ? 'bg-sky-500/25 text-sky-200 ring-1 ring-sky-400/50'
                            : t.key === 'indirect'
                            ? 'bg-violet-500/25 text-violet-200 ring-1 ring-violet-400/50'
                            : 'bg-indigo-500/30 text-white ring-1 ring-indigo-400/50'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {t.label}({t.count})
                    </button>
                  );
                })}
              </div>

              {(trafficFilter === 'inbound' || trafficFilter === 'both') && (
                <div>
                  <div className="mb-1 text-[10px] font-semibold text-emerald-300">
                    入站 · 谁访问了本 IP（{inboundRels.length}）
                  </div>
                  {inboundRels.length === 0 ? (
                    <div className="rounded-lg border border-slate-800/80 bg-slate-950/45 p-2 text-[10px] text-slate-400 space-y-1.5">
                      <div>暂无其他源 IP 直接访问本机。</div>
                      {trafficFilter === 'inbound' && outboundRels.length > 0 && (
                        <button
                          type="button"
                          onClick={() => props.onChangeIpTrafficFilter?.('outbound')}
                          className="w-full rounded-md border border-sky-400/40 bg-sky-500/15 py-1 text-[10px] font-medium text-sky-200 hover:bg-sky-500/25 cursor-pointer"
                        >
                          查看本机出站访问（{outboundRels.length} 条）→
                        </button>
                      )}
                    </div>
                  ) : (
                    <div className="max-h-36 space-y-1 overflow-y-auto pr-0.5 aegis-scroll">
                      {inboundRels.map((r) => renderV2Row(r, 'in'))}
                    </div>
                  )}
                </div>
              )}

              {(trafficFilter === 'outbound' || trafficFilter === 'both') && (
                <div>
                  <div className="mb-1 text-[10px] font-semibold text-sky-300">
                    出站 · 本 IP 访问了谁（{outboundRels.length}）
                  </div>
                  {outboundRels.length === 0 ? (
                    <div className="rounded-lg border border-slate-800/80 bg-slate-950/45 px-2 py-1.5 text-[10px] text-slate-500">
                      本机暂无主动出站访问关系。
                    </div>
                  ) : (
                    <div className="max-h-36 space-y-1 overflow-y-auto pr-0.5 aegis-scroll">
                      {outboundRels.map((r) => renderV2Row(r, 'out'))}
                    </div>
                  )}
                </div>
              )}

              {trafficFilter === 'indirect' && renderIndirectSection()}

              {props.onSearchBySrcIp && (
                <button
                  type="button"
                  onClick={() => props.onSearchBySrcIp?.(a.ip)}
                  className="flex w-full items-center justify-center gap-1 rounded-lg border border-slate-700/60 bg-slate-950/60 px-2 py-1 text-[10px] text-slate-300 hover:border-indigo-400/50 hover:text-indigo-200 cursor-pointer"
                >
                  <Search className="h-3 w-3 text-indigo-300" />
                  在左侧按源 IP 检索本机外访明细
                </button>
              )}
            </div>
          );
        })()}

        {/* View 3: 4-Way Reachability Switcher + Policies */}
        {activeView === 'view3' && (() => {
          const ipPolicies = props.policies.filter(
            (p) => p.dstIp === a.ip || p.srcScopeId === a.ip
          );
          const inboundEdges = props.view3Edges.filter((e) => e.dstIp === a.ip);
          const outboundEdges = props.view3Edges.filter((e) => e.srcIp === a.ip);
          const tabOpts: Array<{ key: IpTrafficDirectionFilter; label: string; count: number }> = [
            { key: 'inbound', label: '入站', count: inboundEdges.length },
            { key: 'outbound', label: '出站', count: outboundEdges.length },
            { key: 'both', label: '全部', count: inboundEdges.length + outboundEdges.length },
            { key: 'indirect', label: '间接', count: allIndirectPaths.length },
          ];
          return (
            <div className="space-y-3">
              <div className="rounded-xl border border-slate-700/55 bg-slate-900/55 p-2.5 space-y-2">
                <div className="font-semibold text-emerald-300">策略允许可达关系</div>
                <div className="grid grid-cols-4 gap-1 rounded-lg bg-slate-950/75 p-0.5 text-[10px]">
                  {tabOpts.map((t) => {
                    const active = trafficFilter === t.key;
                    return (
                      <button
                        key={t.key}
                        type="button"
                        onClick={() => props.onChangeIpTrafficFilter?.(t.key)}
                        className={`rounded-md py-1 font-medium transition cursor-pointer ${
                          active
                            ? t.key === 'outbound'
                              ? 'bg-sky-500/25 text-sky-200 ring-1 ring-sky-400/50'
                              : t.key === 'indirect'
                              ? 'bg-violet-500/25 text-violet-200 ring-1 ring-violet-400/50'
                              : 'bg-emerald-500/25 text-white ring-1 ring-emerald-400/50'
                            : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {t.label}({t.count})
                      </button>
                    );
                  })}
                </div>

                {(trafficFilter === 'inbound' || trafficFilter === 'both') && (
                  <div>
                    <div className="mb-1 text-[10px] font-semibold text-emerald-300">
                      入站放行源（{inboundEdges.length}）
                    </div>
                    {inboundEdges.length === 0 ? (
                      <div className="rounded-lg border border-slate-800 bg-slate-950/50 px-2.5 py-1.5 text-[10px] text-slate-500">
                        当前无入向放行可达源
                      </div>
                    ) : (
                      <div className="max-h-32 space-y-1 overflow-y-auto pr-0.5 aegis-scroll">
                        {inboundEdges.map((e) => (
                          <div
                            key={e.id}
                            className="flex items-center justify-between rounded-lg border border-slate-700/50 bg-slate-950/60 px-2 py-1 font-mono text-[10px] text-slate-200"
                          >
                            <span>
                              {e.srcIp} → <span className="text-teal-300">:{e.dstPort ?? '*'}</span>
                            </span>
                            <span
                              className={`font-sans text-[9.5px] ${
                                e.reason === 'whitelist' ? 'text-emerald-300' : 'text-cyan-300'
                              }`}
                            >
                              {e.reason === 'whitelist' ? '白名单' : '默认允许'}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {(trafficFilter === 'outbound' || trafficFilter === 'both') && (
                  <div>
                    <div className="mb-1 text-[10px] font-semibold text-sky-300">
                      出站放行目标（{outboundEdges.length}）
                    </div>
                    {outboundEdges.length === 0 ? (
                      <div className="rounded-lg border border-slate-800 bg-slate-950/50 px-2.5 py-1.5 text-[10px] text-slate-500">
                        当前无出向放行目标
                      </div>
                    ) : (
                      <div className="max-h-32 space-y-1 overflow-y-auto pr-0.5 aegis-scroll">
                        {outboundEdges.map((e) => (
                          <div
                            key={e.id}
                            className="flex items-center justify-between rounded-lg border border-slate-700/50 bg-slate-950/60 px-2 py-1 font-mono text-[10px] text-slate-200"
                          >
                            <span>
                              <span className="text-sky-300">出站 →</span> {e.dstIp}
                              <span className="text-teal-300">:{e.dstPort ?? '*'}</span>
                            </span>
                            <span
                              className={`font-sans text-[9.5px] ${
                                e.reason === 'whitelist' ? 'text-emerald-300' : 'text-cyan-300'
                              }`}
                            >
                              {e.reason === 'whitelist' ? '白名单' : '默认允许'}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {trafficFilter === 'indirect' && renderIndirectSection()}
              </div>

              <div>
                <div className="mb-1 flex items-center justify-between">
                  <span className="font-semibold text-teal-300">
                    本 IP 关联策略（{ipPolicies.length}）
                  </span>
                  <span className="text-[9.5px] text-slate-500">含入向 / 出向</span>
                </div>
                {ipPolicies.length === 0 ? (
                  <div className="rounded-lg border border-slate-800 bg-slate-950/50 px-2.5 py-2 text-[10px] text-slate-500">
                    该 IP 暂无显式微隔离或防火墙策略，当前按默认访问规则生效。
                  </div>
                ) : (
                  <div className="max-h-44 space-y-1.5 overflow-y-auto pr-0.5 aegis-scroll">
                    {ipPolicies.map((pol) => {
                      const isInbound = pol.dstIp === a.ip;
                      const kindMeta =
                        pol.kind === 'whitelist'
                          ? { label: '白名单', cls: 'bg-emerald-500/20 text-emerald-300' }
                          : pol.kind === 'all_blacklist'
                          ? { label: 'ALL 兜底', cls: 'bg-teal-500/20 text-teal-200' }
                          : { label: '单条黑名单', cls: 'bg-slate-700/80 text-slate-200' };
                      const statusTag =
                        pol.status === 'enforced'
                          ? null
                          : pol.status === 'draft_delete'
                          ? '待删'
                          : pol.status === 'failed'
                          ? '失败'
                          : '草稿';
                      return (
                        <div
                          key={pol.id}
                          className="rounded-lg border border-slate-700/55 bg-slate-950/65 p-2 text-[10px]"
                        >
                          <div className="flex items-center justify-between gap-1">
                            <div className="flex items-center gap-1">
                              <span className={`rounded px-1.5 py-0.5 text-[9px] font-medium ${kindMeta.cls}`}>
                                {kindMeta.label}
                              </span>
                              <span className="rounded bg-slate-800 px-1 py-0.5 text-[9px] text-slate-300">
                                {isInbound ? '入向' : '出向'}
                              </span>
                              <span className="text-[9px] text-slate-500">
                                {pol.engine === 'microseg' ? '微隔离' : '防火墙'}
                              </span>
                            </div>
                            {statusTag && (
                              <span className="text-[9px] font-semibold text-cyan-300">
                                {statusTag}
                              </span>
                            )}
                          </div>
                          <div className="mt-1 truncate font-mono text-[10px] text-slate-100">
                            {isInbound
                              ? `${pol.srcLabel} → :${pol.dstPort ?? '*'}`
                              : `本机 → ${pol.dstLabel}`}
                          </div>
                          {!props.isReadOnlySnapshot && pol.status !== 'draft_delete' && (
                            <div className="mt-1 flex justify-end gap-2 text-[9.5px]">
                              <button
                                type="button"
                                onClick={() => props.onOpenEditPolicy(pol)}
                                className="flex items-center gap-0.5 text-slate-400 hover:text-white cursor-pointer"
                              >
                                <Edit3 className="h-2.5 w-2.5" />
                                编辑
                              </button>
                              <button
                                type="button"
                                onClick={() => props.onRequestDeletePolicy(pol)}
                                className="flex items-center gap-0.5 text-slate-400 hover:text-rose-300 cursor-pointer"
                              >
                                <Trash2 className="h-2.5 w-2.5" />
                                删除
                              </button>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
          );
        })()}

        {/* Open Ports + Collapsible Per-Port Vulnerabilities & Weak Passwords (in-place expand, no jump-away) */}
        <div>
          <div className="mb-1.5 flex items-center justify-between gap-2">
            <span className="font-semibold text-slate-200">
              开放端口与漏洞（{a.ports.length} 端口 · {a.vulnerabilities.length} 漏洞）
            </span>
            {a.ports.some(
              (pt) =>
                a.vulnerabilities.some((v) => v.portId === pt.id) ||
                a.weakPasswords.some((w) => w.portId === pt.id)
            ) && (
              <button
                type="button"
                onClick={() => {
                  const anyOpen = a.ports.some((pt) => expandedPortIds[pt.id]);
                  if (anyOpen) {
                    setExpandedPortIds({});
                  } else {
                    const next: Record<string, boolean> = {};
                    a.ports.forEach((pt) => {
                      if (
                        a.vulnerabilities.some((v) => v.portId === pt.id) ||
                        a.weakPasswords.some((w) => w.portId === pt.id)
                      ) {
                        next[pt.id] = true;
                      }
                    });
                    setExpandedPortIds(next);
                  }
                }}
                className="shrink-0 text-[10px] text-indigo-300 hover:text-indigo-200 cursor-pointer"
              >
                {a.ports.some((pt) => expandedPortIds[pt.id]) ? '全部收起' : '全部展开'}
              </button>
            )}
          </div>
          <div className="space-y-1.5">
            {a.ports.map((pt) => {
              const sh = props.shieldMap.get(pt.id);
              const ptVulns = a.vulnerabilities.filter((v) => v.portId === pt.id);
              const ptWeakPwds = a.weakPasswords.filter((w) => w.portId === pt.id);
              const hasIssues = ptVulns.length > 0 || ptWeakPwds.length > 0;
              const isExpanded = Boolean(expandedPortIds[pt.id]);
              return (
                <div
                  key={pt.id}
                  className={`rounded-xl border overflow-hidden transition ${
                    isExpanded
                      ? 'border-indigo-400/45 bg-slate-900/70'
                      : 'border-slate-700/55 bg-slate-900/55'
                  }`}
                >
                  <button
                    type="button"
                    onClick={() =>
                      setExpandedPortIds((prev) => ({
                        ...prev,
                        [pt.id]: !prev[pt.id],
                      }))
                    }
                    className="flex w-full items-center justify-between gap-2 px-2.5 py-2 text-left hover:bg-slate-800/60 cursor-pointer"
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5">
                        <span className="font-mono font-semibold text-slate-100">
                          {pt.protocol}/{pt.port}
                        </span>
                        <span className="text-slate-300">{pt.service}</span>
                        <span className="truncate text-[9.5px] text-slate-500">{pt.version}</span>
                      </div>
                      {pt.highRiskReason && (
                        <div className="mt-0.5 truncate text-[9.5px] text-amber-300/85">
                          {pt.highRiskReason}
                        </div>
                      )}
                    </div>
                    <div className="flex shrink-0 items-center gap-1">
                      {ptVulns.length > 0 && (
                        <span className="rounded bg-rose-500/20 px-1.5 py-0.5 text-[9.5px] font-semibold text-rose-200">
                          {ptVulns.length} 漏洞
                        </span>
                      )}
                      {ptWeakPwds.length > 0 && (
                        <span className="rounded bg-orange-500/20 px-1.5 py-0.5 text-[9.5px] font-semibold text-orange-200">
                          {ptWeakPwds.length} 弱口令
                        </span>
                      )}
                      {!hasIssues && (
                        <span className="text-[9.5px] text-slate-500">无漏洞</span>
                      )}
                      {pt.isHighRisk && (
                        <span className="rounded bg-amber-500/20 px-1 py-0.5 text-[9.5px] text-amber-300">
                          高危
                        </span>
                      )}
                      {sh && activeView === 'view3' && (
                        <span className="rounded bg-teal-500/20 px-1 py-0.5 text-[9.5px] text-teal-300">
                          {sh.mode === 'enforced' ? '🛡已护' : sh.mode === 'simulated' ? '◌模拟' : '待删'}
                        </span>
                      )}
                      {isExpanded ? (
                        <ChevronDown className="h-3.5 w-3.5 text-indigo-300" />
                      ) : (
                        <ChevronRight className="h-3.5 w-3.5 text-slate-500" />
                      )}
                    </div>
                  </button>

                  {isExpanded && (
                    <div className="border-t border-slate-800/80 bg-slate-950/55 px-2.5 py-2 space-y-1.5">
                      {!hasIssues ? (
                        <div className="text-[10px] text-slate-500">
                          该端口当前未检出漏洞或弱口令风险。
                        </div>
                      ) : (
                        <>
                          {ptVulns.map((v) => (
                            <div
                              key={v.id}
                              className="rounded-lg border border-slate-800/90 bg-slate-900/60 px-2 py-1.5 space-y-0.5"
                            >
                              <div className="flex items-center justify-between gap-1">
                                <div className="flex items-center gap-1.5 min-w-0">
                                  {renderSeverityBadge(v.severity)}
                                  <span className="truncate font-mono text-[10px] font-semibold text-amber-200">
                                    {v.cve}
                                  </span>
                                </div>
                                <span className="shrink-0 text-[9px] text-slate-500">
                                  {v.detectedAt}
                                </span>
                              </div>
                              <div className="text-[10.5px] font-medium text-slate-200">{v.name}</div>
                              <div className="text-[9.5px] leading-relaxed text-slate-400">
                                {v.summary}
                              </div>
                            </div>
                          ))}
                          {ptWeakPwds.map((wp) => (
                            <div
                              key={wp.id}
                              className="flex items-center justify-between rounded-lg border border-orange-500/30 bg-orange-950/20 px-2 py-1 text-[10px]"
                            >
                              <span className="text-orange-200">
                                弱口令账号：<span className="font-mono font-semibold">{wp.account}</span>
                              </span>
                              <span className="text-[9.5px] text-slate-400">{wp.service}</span>
                            </div>
                          ))}
                        </>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>

        {/* Host-level / unbound vulnerabilities & weak passwords (guarantee 100% vuln coverage) */}
        {(hostOnlyVulns.length > 0 || hostOnlyWeakPwds.length > 0) && (
          <div>
            <div className="mb-1 font-semibold text-amber-300">
              主机级 / 未绑定端口漏洞（{hostOnlyVulns.length + hostOnlyWeakPwds.length}）
            </div>
            <div className="space-y-1.5">
              {hostOnlyVulns.map((v) => (
                <div
                  key={v.id}
                  className="rounded-lg border border-amber-500/30 bg-amber-950/20 px-2.5 py-1.5 space-y-0.5"
                >
                  <div className="flex items-center justify-between gap-1">
                    <div className="flex items-center gap-1.5">
                      {renderSeverityBadge(v.severity)}
                      <span className="font-mono text-[10px] font-semibold text-amber-200">
                        {v.cve}
                      </span>
                    </div>
                    <span className="text-[9px] text-slate-500">{v.detectedAt}</span>
                  </div>
                  <div className="text-[10.5px] font-medium text-slate-200">{v.name}</div>
                  <div className="text-[9.5px] leading-relaxed text-slate-400">{v.summary}</div>
                </div>
              ))}
              {hostOnlyWeakPwds.map((wp) => (
                <div
                  key={wp.id}
                  className="flex items-center justify-between rounded-lg border border-orange-500/30 bg-orange-950/20 px-2.5 py-1.5 text-[10px]"
                >
                  <span className="text-orange-200">
                    弱口令账号：<span className="font-mono font-semibold">{wp.account}</span>
                  </span>
                  <span className="text-[9.5px] text-slate-400">{wp.service}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Agent Status + Live Test Switcher (PRD 7.6 honest execution check) */}
        <div className="rounded-xl border border-slate-700/50 bg-slate-900/55 p-2.5 space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1 font-semibold text-slate-200">
              <Cpu className="h-3.5 w-3.5 text-teal-300" />
              Agent 状态（可切换联调）
            </span>
            <span className="text-[10px] text-slate-400">{a.agent.version ?? '—'}</span>
          </div>
          <div className="grid grid-cols-2 gap-1">
            {AGENT_STATUS_OPTIONS.map((opt) => (
              <button
                key={opt.value}
                type="button"
                onClick={() => props.onChangeAgentStatus(a.id, opt.value)}
                className={`rounded-lg border px-2 py-1 text-[10px] font-medium cursor-pointer ${
                  a.agent.status === opt.value
                    ? opt.cls
                    : 'border-slate-800 bg-slate-950/50 text-slate-500 hover:text-slate-300'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>
      </div>
    );
  } else if (selectedEntity.type === 'port') {
    const a = assets.find((x) => x.id === selectedEntity.assetId);
    const pt = a?.ports.find((p) => p.id === selectedEntity.id);
    if (!a || !pt) return null;
    const sh = props.shieldMap.get(pt.id);
    const allPol = props.policies.find(
      (p) =>
        p.kind === 'all_blacklist' &&
        p.dstPortId === pt.id &&
        p.status !== 'draft_delete' &&
        p.status !== 'failed'
    );
    const portPolicies = props.policies.filter(
      (p) => p.dstPortId === pt.id || (p.dstIp === a.ip && p.dstPort === pt.port)
    );
    const portV2Rels = props.view2Relations.filter((r) => r.dstPortId === pt.id);
    const portV2HiddenCount = props.view2HiddenRelations.filter(
      (h) => h.relation.dstPortId === pt.id
    ).length;
    const portV3Edges = props.view3Edges.filter(
      (e) => e.dstPortId === pt.id || (e.dstIp === a.ip && e.dstPort === pt.port)
    );
    const ptVulns = a.vulnerabilities.filter((v) => v.portId === pt.id);
    title = `${a.ip}:${pt.port}`;
    subtitle = `${pt.protocol} · ${pt.service} ${pt.version}`;
    body = (
      <div className="space-y-3 text-[11px]">
        {/* Port Shield status card: STRICTLY ONLY in View 3! */}
        {activeView === 'view3' && (
          <div className="rounded-xl border border-slate-700/50 bg-slate-900/55 p-2.5 flex items-center justify-between">
            <span className="text-slate-300">端口防护罩（ALL 兜底）</span>
            {sh ? (
              <span className="flex items-center gap-1 rounded-full bg-teal-500/20 px-2 py-0.5 text-[10px] font-semibold text-teal-200">
                <Shield className="h-3 w-3" />
                {sh.mode === 'enforced'
                  ? '已生效防护'
                  : sh.mode === 'simulated'
                  ? '模拟预览中'
                  : '待删除护罩'}
              </span>
            ) : (
              <span className="flex items-center gap-1 text-[10px] text-slate-400">
                <ShieldOff className="h-3 w-3" />
                未配置 ALL 兜底
              </span>
            )}
          </div>
        )}

        {/* View 2: Real inbound access relations targeting this port */}
        {activeView === 'view2' && (
          <div>
            <div className="mb-1 flex items-center justify-between gap-1">
              <span className="font-semibold text-indigo-300">
                真实访问本端口的源 IP（{portV2Rels.length}）
              </span>
              <button
                type="button"
                onClick={props.onOpenHistory}
                className="flex items-center gap-0.5 rounded-md bg-indigo-500/15 px-1.5 py-0.5 text-[9.5px] text-indigo-200 hover:bg-indigo-500/30 cursor-pointer"
              >
                <History className="h-2.5 w-2.5" />
                历史快照{portV2HiddenCount > 0 ? ` · 隐${portV2HiddenCount}` : ''}
              </button>
            </div>
            {portV2Rels.length === 0 ? (
              <div className="rounded-lg border border-slate-800 bg-slate-950/50 px-2.5 py-2 text-[10px] text-slate-500">
                当前无可见真实访问关系（可能尚未发生访问或已被拒绝隐藏）
              </div>
            ) : (
              <div className="max-h-52 space-y-1.5 overflow-y-auto pr-0.5 aegis-scroll">
                {portV2Rels.map((r) => {
                  const dec = props.relationDecisions[r.id] ?? r.initialDecision;
                  return (
                    <div
                      key={r.id}
                      className="flex items-center justify-between gap-1 rounded-lg border border-slate-700/50 bg-slate-950/60 px-2 py-1.5 text-[10px]"
                    >
                      <div className="min-w-0">
                        <div className="truncate font-mono text-slate-100">{r.srcIp}</div>
                        <div className="truncate text-[9.5px] text-slate-400">
                          {r.srcAppName} · {r.accessCount}次 ·{' '}
                          {dec === 'allowed' ? (
                            <span className="text-emerald-300">已允许</span>
                          ) : (
                            <span className="text-slate-300">待确认</span>
                          )}
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1">
                        {dec !== 'allowed' && (
                          <button
                            type="button"
                            onClick={() => props.onDecideRelation(r, 'allowed')}
                            className="rounded bg-emerald-500/20 px-1.5 py-0.5 text-emerald-300 hover:bg-emerald-500/35 cursor-pointer"
                          >
                            允许
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => props.onDecideRelation(r, 'denied')}
                          className="rounded bg-amber-500/20 px-1.5 py-0.5 text-amber-200 hover:bg-amber-500/35 cursor-pointer"
                        >
                          拒绝
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* View 3: Quick actions + Full Port Policy List + Reachable Sources */}
        {activeView === 'view3' && (
          <>
            {!props.isReadOnlySnapshot && (
              <div className="grid grid-cols-2 gap-1.5">
                <button
                  type="button"
                  onClick={() => props.onQuickAddPortPolicy(a, pt, 'whitelist')}
                  className="flex items-center justify-center gap-1 rounded-xl border border-emerald-500/40 bg-emerald-500/15 py-1.5 text-[10.5px] text-emerald-200 hover:bg-emerald-500/25 cursor-pointer"
                >
                  <Plus className="h-3 w-3" />
                  新增白名单
                </button>
                {allPol ? (
                  <button
                    type="button"
                    onClick={() => props.onRequestDeletePolicy(allPol)}
                    className="flex items-center justify-center gap-1 rounded-xl border border-rose-500/40 bg-rose-500/15 py-1.5 text-[10.5px] text-rose-200 hover:bg-rose-500/25 cursor-pointer"
                  >
                    <Trash2 className="h-3 w-3" />
                    删除 ALL 兜底
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => props.onQuickAddPortPolicy(a, pt, 'all_blacklist')}
                    className="flex items-center justify-center gap-1 rounded-xl border border-teal-500/40 bg-teal-500/15 py-1.5 text-[10.5px] text-teal-200 hover:bg-teal-500/25 cursor-pointer"
                  >
                    <Shield className="h-3 w-3" />
                    + ALL 兜底
                  </button>
                )}
              </div>
            )}

            <div>
              <div className="mb-1 font-semibold text-teal-300">
                本端口实际策略（{portPolicies.length}）
              </div>
              {portPolicies.length === 0 ? (
                <div className="rounded-lg border border-slate-800 bg-slate-950/50 px-2.5 py-2 text-[10px] text-slate-500">
                  该端口暂无显式策略，当前按默认访问规则生效。
                </div>
              ) : (
                <div className="max-h-52 space-y-1.5 overflow-y-auto pr-0.5 aegis-scroll">
                  {portPolicies.map((pol) => {
                    const kindMeta =
                      pol.kind === 'whitelist'
                        ? { label: '白名单', cls: 'bg-emerald-500/20 text-emerald-300' }
                        : pol.kind === 'all_blacklist'
                        ? { label: 'ALL 兜底', cls: 'bg-teal-500/20 text-teal-200' }
                        : { label: '单条黑名单', cls: 'bg-slate-700/80 text-slate-200' };
                    const statusLabel =
                      pol.status === 'enforced'
                        ? { text: '已生效', cls: 'text-emerald-400/80' }
                        : pol.status === 'draft_delete'
                        ? { text: '草稿·待删', cls: 'text-rose-300' }
                        : pol.status === 'failed'
                        ? { text: '下发失败', cls: 'text-rose-400' }
                        : { text: '草稿', cls: 'text-cyan-300' };
                    return (
                      <div
                        key={pol.id}
                        className="rounded-lg border border-slate-700/55 bg-slate-950/65 p-2 text-[10px]"
                      >
                        <div className="flex items-center justify-between gap-1">
                          <div className="flex items-center gap-1">
                            <span className={`rounded px-1.5 py-0.5 text-[9px] font-medium ${kindMeta.cls}`}>
                              {kindMeta.label}
                            </span>
                            <span className="text-[9px] text-slate-500">
                              {pol.engine === 'microseg' ? '微隔离' : '防火墙'}
                            </span>
                          </div>
                          <span className={`text-[9px] font-medium ${statusLabel.cls}`}>
                            {statusLabel.text}
                          </span>
                        </div>
                        <div className="mt-1 truncate font-mono text-[10px] text-slate-100">
                          源：{pol.srcLabel}
                        </div>
                        {pol.note && (
                          <div className="mt-0.5 truncate text-[9.5px] text-slate-400">
                            {pol.note}
                          </div>
                        )}
                        {!props.isReadOnlySnapshot && pol.status !== 'draft_delete' && (
                          <div className="mt-1 flex justify-end gap-2 border-t border-slate-800/70 pt-1 text-[9.5px]">
                            <button
                              type="button"
                              onClick={() => props.onOpenEditPolicy(pol)}
                              className="flex items-center gap-0.5 text-slate-300 hover:text-white cursor-pointer"
                            >
                              <Edit3 className="h-2.5 w-2.5" />
                              编辑
                            </button>
                            <button
                              type="button"
                              onClick={() => props.onRequestDeletePolicy(pol)}
                              className="flex items-center gap-0.5 text-slate-400 hover:text-rose-300 cursor-pointer"
                            >
                              <Trash2 className="h-2.5 w-2.5" />
                              {pol.kind === 'all_blacklist' ? '删除 ALL' : '删除'}
                            </button>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            <div>
              <div className="mb-1 font-semibold text-emerald-300">
                当前策略可达源 IP（{portV3Edges.length}）
              </div>
              {portV3Edges.length === 0 ? (
                <div className="rounded-lg border border-slate-800 bg-slate-950/50 px-2.5 py-1.5 text-[10px] text-slate-500">
                  无允许可达源
                </div>
              ) : (
                <div className="max-h-32 space-y-1 overflow-y-auto pr-0.5 aegis-scroll">
                  {portV3Edges.map((e) => (
                    <div
                      key={e.id}
                      className="flex items-center justify-between rounded-lg border border-slate-700/50 bg-slate-950/60 px-2 py-1 text-[10px]"
                    >
                      <span className="font-mono text-slate-100">{e.srcIp}</span>
                      <span className={e.reason === 'whitelist' ? 'text-emerald-300' : 'text-cyan-300'}>
                        {e.reason === 'whitelist' ? '白名单' : '默认允许'}
                        {e.hasRealTraffic ? '' : '·纯策略'}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </>
        )}

        {(() => {
          const ptWeakPwds = a.weakPasswords.filter((w) => w.portId === pt.id);
          return (
            <div className="space-y-2">
              <div className="rounded-xl border border-slate-700/50 bg-slate-900/55 p-2.5 space-y-1 text-[10px]">
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">所属主机</span>
                  <button
                    type="button"
                    onClick={() => props.onDrillIp(a.id)}
                    className="font-mono text-indigo-300 hover:text-indigo-200 cursor-pointer"
                  >
                    {a.ip} ({a.hostname}) →
                  </button>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-slate-400">服务 / 版本</span>
                  <span className="font-mono text-slate-200">
                    {pt.service} · {pt.version}
                  </span>
                </div>
                {pt.highRiskReason && (
                  <div className="pt-0.5 text-amber-300/90">高危原因：{pt.highRiskReason}</div>
                )}
              </div>

              <div>
                <div className="mb-1 font-semibold text-amber-300">
                  本端口全部漏洞（{ptVulns.length}）
                </div>
                {ptVulns.length === 0 ? (
                  <div className="rounded-lg border border-slate-800 bg-slate-950/50 px-2.5 py-1.5 text-[10px] text-slate-500">
                    该端口暂未检出已知漏洞
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    {ptVulns.map((v) => (
                      <div
                        key={v.id}
                        className="rounded-lg border border-amber-500/30 bg-amber-950/20 px-2.5 py-1.5 space-y-0.5"
                      >
                        <div className="flex items-center justify-between gap-1">
                          <div className="flex items-center gap-1.5">
                            <span
                              className={`rounded px-1.5 py-0.2 text-[9px] font-semibold ${
                                v.severity === 'critical'
                                  ? 'bg-rose-500/25 text-rose-200'
                                  : v.severity === 'high'
                                  ? 'bg-amber-500/25 text-amber-200'
                                  : 'bg-sky-500/20 text-sky-200'
                              }`}
                            >
                              {v.severity === 'critical'
                                ? '严重'
                                : v.severity === 'high'
                                ? '高危'
                                : '中危'}
                            </span>
                            <span className="font-mono text-[10px] font-semibold text-amber-200">
                              {v.cve}
                            </span>
                          </div>
                          <span className="text-[9px] text-slate-500">{v.detectedAt}</span>
                        </div>
                        <div className="text-[10.5px] font-medium text-slate-200">{v.name}</div>
                        <div className="text-[9.5px] leading-relaxed text-slate-400">
                          {v.summary}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {ptWeakPwds.length > 0 && (
                <div>
                  <div className="mb-1 font-semibold text-orange-300">
                    本端口弱口令（{ptWeakPwds.length}）
                  </div>
                  <div className="space-y-1">
                    {ptWeakPwds.map((wp) => (
                      <div
                        key={wp.id}
                        className="flex items-center justify-between rounded-lg border border-orange-500/30 bg-orange-950/20 px-2.5 py-1.5 text-[10px]"
                      >
                        <span className="text-orange-200">
                          账号：<span className="font-mono font-semibold">{wp.account}</span>
                        </span>
                        <span className="text-slate-400">{wp.detectedAt}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          );
        })()}
      </div>
    );
  } else if (selectedEntity.type === 'v1_pair') {
    const pair = props.view1FocusPairs.find((p) => p.pairKey === selectedEntity.id);
    if (!pair) return null;
    title = `${pair.assetA.ip} — ${pair.assetB.ip}`;
    subtitle = '无向理论潜在关联';
    body = (
      <div className="space-y-3 text-[11px]">
        <div className="flex items-start gap-1.5 rounded-xl border border-indigo-400/35 bg-indigo-950/35 p-2.5 text-[10.5px] text-indigo-100">
          <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-indigo-300" />
          <span>该关系表示理论潜在可达，不代表真实访问或漏洞利用成功。</span>
        </div>
        {pair.oneWayRestricted && (
          <div className="rounded-lg bg-amber-500/15 px-2.5 py-1.5 text-[10.5px] text-amber-200">
            仅单方向被防火墙规则限制，另一方向仍可达，故保留无向关联。
          </div>
        )}
        <div className="space-y-2">
          {[
            { a: pair.assetA, vulns: pair.critVulnsA, ports: pair.portSummaryA },
            { a: pair.assetB, vulns: pair.critVulnsB, ports: pair.portSummaryB },
          ].map(({ a, vulns, ports }) => (
            <div key={a.id} className="rounded-xl border border-slate-700/50 bg-slate-900/55 p-2.5">
              <div className="font-mono font-semibold text-amber-300">{a.ip}</div>
              <div className="text-[10px] text-slate-400">{a.hostname} · 端口：{ports}</div>
              <div className="mt-1 space-y-0.5">
                {vulns.map((v) => (
                  <div key={v.id} className="text-[10px] text-slate-200">
                    • {v.cve} ({v.name})
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>
    );
  } else if (selectedEntity.type === 'v2_relation') {
    const rel = props.view2Relations.find((r) => r.id === selectedEntity.id);
    if (!rel) return null;
    const dec = props.relationDecisions[rel.id] ?? rel.initialDecision;
    title = `${rel.srcIp} → ${rel.dstIp}:${rel.dstPort}`;
    subtitle = `真实访问关系 · ${rel.protocol} ${rel.service}`;
    body = (
      <div className="space-y-3 text-[11px]">
        <div className="grid grid-cols-2 gap-2 rounded-xl border border-slate-700/50 bg-slate-900/55 p-2.5 text-[10.5px]">
          <div>
            <div className="text-slate-400">采集来源（去重保留）</div>
            <div className="mt-0.5 font-medium text-slate-100">
              {rel.sources.map((s) => (s === 'bypass' ? '旁路流量' : '主机 Agent')).join(' + ')}
            </div>
          </div>
          <div>
            <div className="text-slate-400">合并原始条数</div>
            <div className="mt-0.5 font-mono text-slate-100">{rel.rawRecordCount} 条</div>
          </div>
          <div>
            <div className="text-slate-400">源业务应用</div>
            <div className="mt-0.5 text-slate-100">{rel.srcAppName}</div>
          </div>
          <div>
            <div className="text-slate-400">累计访问次数</div>
            <div className="mt-0.5 font-mono text-slate-100">{rel.accessCount}</div>
          </div>
          <div className="col-span-2 text-[10px] text-slate-400">
            首次：{rel.firstSeen} ｜ 最近：{rel.lastSeen}
          </div>
        </div>

        <div className="grid grid-cols-2 gap-1.5">
          <button
            type="button"
            onClick={() => props.onDecideRelation(rel, 'allowed')}
            className={`flex items-center justify-center gap-1 rounded-xl border py-2 text-[11px] font-medium cursor-pointer ${
              dec === 'allowed'
                ? 'border-emerald-400 bg-emerald-500/30 text-white'
                : 'border-emerald-500/40 bg-emerald-500/15 text-emerald-200 hover:bg-emerald-500/25'
            }`}
          >
            <Check className="h-3.5 w-3.5" />
            确认允许
          </button>
          <button
            type="button"
            onClick={() => props.onDecideRelation(rel, 'denied')}
            className="flex items-center justify-center gap-1 rounded-xl border border-amber-500/45 bg-amber-500/15 py-2 text-[11px] font-medium text-amber-200 hover:bg-amber-500/25 cursor-pointer"
          >
            <X className="h-3.5 w-3.5" />
            拒绝并直接下发
          </button>
        </div>
        <div className="text-[10px] text-slate-400">
          提示：点击后将自动检测目标 IP 是否安装 Agent。已安装则直接在当前页弹出二次确认下发；未安装则保存治理意图待后续复用。
        </div>
      </div>
    );
  } else if (selectedEntity.type === 'v3_edge') {
    const edge = props.view3Edges.find((e) => e.id === selectedEntity.id);
    if (!edge) return null;
    title = `${edge.srcIp} → ${edge.dstIp}${edge.dstPort ? `:${edge.dstPort}` : ''}`;
    subtitle = edge.reason === 'whitelist' ? '白名单策略允许可达' : '默认允许规则可达';
    body = (
      <div className="space-y-2.5 text-[11px]">
        <div className="rounded-xl border border-slate-700/50 bg-slate-900/55 p-2.5 space-y-1.5">
          <div className="flex justify-between">
            <span className="text-slate-400">放行依据</span>
            <span className="font-medium text-emerald-300">
              {edge.reason === 'whitelist' ? '显式白名单策略' : '默认访问规则（允许）'}
            </span>
          </div>
          <div className="flex justify-between">
            <span className="text-slate-400">真实流量关联</span>
            <span className="text-slate-200">
              {edge.hasRealTraffic ? '存在历史真实访问' : '纯策略可达（无真实流量）'}
            </span>
          </div>
          {edge.deltaTag && edge.deltaTag !== 'unchanged' && (
            <div className="flex justify-between">
              <span className="text-slate-400">草稿模拟变化</span>
              <span className={edge.deltaTag === 'added' ? 'text-cyan-300' : 'text-amber-300'}>
                {edge.deltaTag === 'added' ? '新增可达' : '将被收敛移除'}
              </span>
            </div>
          )}
        </div>
      </div>
    );
  }

  return (
    <aside className="aegis-panel fixed right-3 top-[92px] z-20 flex max-h-[calc(100vh-116px)] w-[312px] flex-col overflow-hidden rounded-2xl">
      <div className="flex items-start justify-between gap-2 border-b border-slate-700/50 px-3.5 py-2.5">
        <div className="min-w-0">
          <div className="truncate font-mono text-[12.5px] font-semibold text-white">{title}</div>
          <div className="truncate text-[10.5px] text-slate-400">{subtitle}</div>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
        >
          <X className="h-4 w-4" />
        </button>
      </div>
      <div className="aegis-scroll overflow-y-auto p-3.5">{body}</div>
    </aside>
  );
};
