import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Cpu,
  Database,
  GitBranch,
  Globe,
  Lock,
  Network,
  Radar,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { useReducedMotion } from 'motion/react';
import { AssetListRecord, getAssetRiskMeta } from '../../data/assetListData';
import { BaselineAccessRelation, isRfc1918Ip } from '../../data/baselineLearning';
import { AegisButton, AegisDrawer } from '../ui';
import { ZombieStatusBadge } from './ZombieStatusBadge';

interface AssetAttackPathDrawerProps {
  asset: AssetListRecord | null;
  allAssets: AssetListRecord[];
  baselineRelations: BaselineAccessRelation[];
  onClose: () => void;
  onOpenDetail: (asset: AssetListRecord) => void;
  onOpenDeployAgent: () => void;
}

interface AttackHop {
  id: string;
  role: string;
  title: string;
  subtitle: string;
  meta: string;
  tone: 'danger' | 'warning' | 'neutral' | 'safe';
  edgeLabel?: string;
}

interface AttackChain {
  id: string;
  label: string;
  badge: string;
  reachable: boolean;
  severity: 'high' | 'medium' | 'low';
  summary: string;
  mitigation: string;
  hops: AttackHop[];
}

export function AssetAttackPathDrawer({
  asset,
  allAssets,
  baselineRelations,
  onClose,
  onOpenDetail,
  onOpenDeployAgent,
}: AssetAttackPathDrawerProps) {
  const prefersReducedMotion = Boolean(useReducedMotion());
  const [selectedChainId, setSelectedChainId] = useState<string>('external');

  useEffect(() => {
    setSelectedChainId('external');
  }, [asset?.id]);

  const pathAnalysis = useMemo(() => {
    if (!asset) return null;

    const isInternal = isRfc1918Ip(asset.ip);
    const publicPorts = asset.ports.filter((p) => p.exposure === '公网暴露');
    const internalPorts = asset.ports.filter((p) => p.exposure === '内网可达');
    const primaryPublicPort = publicPorts[0] ?? null;
    const primaryInternalPort = internalPorts[0] ?? asset.ports[0] ?? null;
    const agentProtected = asset.agentStatus === '在线';

    // Real baseline relations connected to this asset
    const inboundRelations = baselineRelations.filter((r) => r.dstIp === asset.ip);
    const outboundRelations = baselineRelations.filter((r) => r.srcIp === asset.ip);

    // Peer assets for realistic lateral hop derivation
    const sameSubnetPeers = allAssets.filter(
      (a) => a.id !== asset.id && a.subnet === asset.subnet
    );
    const jumpOrGatewayPeer =
      allAssets.find(
        (a) =>
          a.id !== asset.id &&
          (a.category === '网关' || a.name.toLowerCase().includes('jumpbox'))
      ) ?? null;
    const coreDownstreamPeer =
      allAssets.find(
        (a) =>
          a.id !== asset.id &&
          (a.category === '数据库' || a.criticality === '核心') &&
          a.ports.some((p) => p.exposure !== '仅本地')
      ) ?? null;

    const chains: AttackChain[] = [];

    // 1. 外部公网渗透路径
    if (!isInternal || publicPorts.length > 0) {
      const entryPortText = primaryPublicPort
        ? `TCP/${primaryPublicPort.port} (${primaryPublicPort.service})`
        : primaryInternalPort
        ? `${primaryInternalPort.protocol}/${primaryInternalPort.port} (${primaryInternalPort.service})`
        : '全端口边界映射';

      chains.push({
        id: 'external',
        label: '公网直连路径',
        badge: publicPorts.length > 0 ? `${publicPorts.length} 个公网暴露端口` : '公网边界直达',
        reachable: true,
        severity: publicPorts.length > 0 || !agentProtected ? 'high' : 'medium',
        summary: `外部攻击源可通过公网边界直接探测并触达 ${asset.ip} 的 ${entryPortText}${
          coreDownstreamPeer ? `，进而威胁下游核心资产 ${coreDownstreamPeer.ip}` : ''
        }。`,
        mitigation: agentProtected
          ? '建议对公网暴露端口收敛白名单源 IP，仅保留网关业务调用方放行。'
          : '该资产未在线运行 Agent 微隔离探针，建议立即安装 Agent 或在边界网关收敛公网端口暴露。',
        hops: [
          {
            id: 'internet',
            role: '外部威胁源',
            title: '互联网扫描 / 攻击源',
            subtitle: '0.0.0.0/0 · 公网入向探测',
            meta: '自动化漏洞利用与爆破',
            tone: 'danger',
            edgeLabel: entryPortText,
          },
          {
            id: 'edge-fw',
            role: '边界网关',
            title: isInternal ? 'NAT 端口映射 / DMZ 路由' : '公网边界直连网关',
            subtitle: isInternal ? `${asset.subnet} 映射放通` : `直连 ${asset.ip}`,
            meta: publicPorts.length > 0 ? '端口策略放通' : '边界可达',
            tone: 'warning',
            edgeLabel: primaryPublicPort ? `放通 :${primaryPublicPort.port}` : '直达宿主',
          },
          {
            id: 'target',
            role: '当前目标资产',
            title: asset.name,
            subtitle: `${asset.ip} · ${asset.os}`,
            meta: agentProtected ? 'Agent 在线监控中' : `Agent ${asset.agentStatus}（无东西向防护）`,
            tone: agentProtected ? 'warning' : 'danger',
            edgeLabel: outboundRelations[0]
              ? `${outboundRelations[0].appProtocol ?? outboundRelations[0].protocol}/${outboundRelations[0].dstPort}`
              : coreDownstreamPeer
              ? '内网跳板扩散'
              : undefined,
          },
          ...(outboundRelations[0]
            ? [
                {
                  id: 'downstream-rel',
                  role: '基线可达下游',
                  title:
                    allAssets.find((a) => a.ip === outboundRelations[0].dstIp)?.name ??
                    outboundRelations[0].dstIp,
                  subtitle: `${outboundRelations[0].dstIp}:${outboundRelations[0].dstPort}`,
                  meta: `命中 ${outboundRelations[0].hitCount} 次 · ${
                    outboundRelations[0].confirmStatus === 'confirmed' ? '已确认基线' : '待确认异常'
                  }`,
                  tone: 'warning' as const,
                },
              ]
            : coreDownstreamPeer
            ? [
                {
                  id: 'downstream-core',
                  role: '潜在高价值目标',
                  title: coreDownstreamPeer.name,
                  subtitle: `${coreDownstreamPeer.ip} · ${coreDownstreamPeer.category}`,
                  meta: `${coreDownstreamPeer.criticality}资产 · 同域可横移`,
                  tone: 'warning' as const,
                },
              ]
            : []),
        ],
      });
    } else {
      chains.push({
        id: 'external',
        label: '公网直连路径',
        badge: '边界已拦截',
        reachable: false,
        severity: 'low',
        summary: `${asset.ip} 位于内网业务域 ${asset.subnet} 且未发现公网映射暴露端口，外部公网无法直接直连该资产。`,
        mitigation: '持续保持无公网端口映射策略，重点关注来自内网跳板机或同网段资产的东西向访问收敛。',
        hops: [
          {
            id: 'internet',
            role: '外部威胁源',
            title: '互联网扫描 / 攻击源',
            subtitle: '0.0.0.0/0 · 公网入向探测',
            meta: '外网入口探测',
            tone: 'neutral',
            edgeLabel: '无公网映射',
          },
          {
            id: 'edge-fw',
            role: '边界防火墙',
            title: '默认拒绝外网入站',
            subtitle: `${asset.subnet} · 仅内网可达`,
            meta: '公网直连已阻断',
            tone: 'safe',
            edgeLabel: '已拦截',
          },
          {
            id: 'target',
            role: '当前目标资产',
            title: asset.name,
            subtitle: `${asset.ip} · ${asset.os}`,
            meta: agentProtected ? 'Agent 在线防护中' : `Agent ${asset.agentStatus}`,
            tone: agentProtected ? 'safe' : 'neutral',
          },
        ],
      });
    }

    // 2. 内网跳板 / 横向渗透路径
    const inboundFirst = inboundRelations[0];
    const pivotIp = inboundFirst?.srcIp ?? jumpOrGatewayPeer?.ip ?? sameSubnetPeers[0]?.ip ?? '10.24.18.14';
    const pivotAsset = allAssets.find((a) => a.ip === pivotIp);
    const pivotName = pivotAsset?.name ?? '跳板 / 边界代理节点';
    const lateralPort = inboundFirst
      ? `${inboundFirst.appProtocol ?? inboundFirst.protocol}/${inboundFirst.dstPort}`
      : primaryInternalPort
      ? `${primaryInternalPort.service.toUpperCase()}/${primaryInternalPort.port}`
      : 'TCP/22 (SSH)';

    chains.push({
      id: 'lateral',
      label: '内网横向渗透路径',
      badge: inboundRelations.length > 0 ? `${inboundRelations.length} 条入向基线` : '同域跳板可达',
      reachable: asset.ports.some((p) => p.exposure !== '仅本地') || inboundRelations.length > 0,
      severity: !agentProtected || internalPorts.length >= 3 ? 'high' : 'medium',
      summary: `若上游节点 ${pivotIp}（${pivotName}）失陷，攻击者可沿 ${lateralPort} 横向访问 ${asset.ip}${
        sameSubnetPeers.length > 0 ? `，并进一步枚举同子网 ${sameSubnetPeers.length} 台邻接主机` : ''
      }。`,
      mitigation: agentProtected
        ? '建议依据基线访问关系收紧东西向微隔离白名单，禁止非授权同网段资产横向探测。'
        : '当前资产未安装在线 Agent，东西向微隔离规则未生效，建议部署 Agent 以启用主机级微隔离。',
      hops: [
        {
          id: 'pivot',
          role: inboundFirst ? '真实基线来源' : '潜在失陷跳板',
          title: pivotName,
          subtitle: `${pivotIp}${pivotAsset ? ` · ${pivotAsset.category}` : ''}`,
          meta: inboundFirst
            ? `已记录命中 ${inboundFirst.hitCount} 次`
            : pivotAsset
            ? `风险分 ${pivotAsset.riskScore}`
            : '跨区跳板入口',
          tone: 'warning',
          edgeLabel: lateralPort,
        },
        {
          id: 'microseg',
          role: '东西向控制面',
          title: agentProtected ? 'Agent 微隔离策略校验' : '东西向无微隔离阻断',
          subtitle: agentProtected ? '主机探针在线 · 支持源 IP 白名单' : `当前状态：${asset.agentStatus}`,
          meta: agentProtected ? '基线放通可收敛' : '同域端口直接可达',
          tone: agentProtected ? 'neutral' : 'danger',
          edgeLabel: `${internalPorts.length || asset.ports.length} 个可达端口`,
        },
        {
          id: 'target',
          role: '当前目标资产',
          title: asset.name,
          subtitle: `${asset.ip} · ${asset.subnet}`,
          meta: `${asset.criticality}资产 · 风险值 ${asset.riskScore}`,
          tone: asset.riskScore >= 70 ? 'danger' : 'warning',
          edgeLabel:
            outboundRelations[0]
              ? `→ ${outboundRelations[0].dstIp}:${outboundRelations[0].dstPort}`
              : sameSubnetPeers[0]
              ? `同域 ${sameSubnetPeers[0].ip}`
              : undefined,
        },
        ...(outboundRelations[0] || sameSubnetPeers[0]
          ? [
              {
                id: 'lateral-next',
                role: outboundRelations[0] ? '下游关联节点' : '同子网邻接资产',
                title: outboundRelations[0]
                  ? allAssets.find((a) => a.ip === outboundRelations[0].dstIp)?.name ??
                    outboundRelations[0].dstIp
                  : sameSubnetPeers[0].name,
                subtitle: outboundRelations[0]
                  ? `${outboundRelations[0].dstIp}:${outboundRelations[0].dstPort}`
                  : `${sameSubnetPeers[0].ip} · ${sameSubnetPeers[0].category}`,
                meta: outboundRelations[0]
                  ? outboundRelations[0].confirmStatus === 'confirmed'
                    ? '已确认访问关系'
                    : '未确认基线异常'
                  : `同网段横向风险面`,
                tone: 'warning' as const,
              },
            ]
          : []),
      ],
    });

    const activeChain = chains.find((c) => c.id === selectedChainId) ?? chains[0];

    return {
      isInternal,
      publicPorts,
      internalPorts,
      inboundRelations,
      outboundRelations,
      chains,
      activeChain,
    };
  }, [asset, allAssets, baselineRelations, selectedChainId]);

  const hopToneClass = (tone: AttackHop['tone']) => {
    switch (tone) {
      case 'danger':
        return 'border-rose-300/90 dark:border-rose-500/40 bg-rose-50/75 dark:bg-rose-500/[0.08]';
      case 'warning':
        return 'border-amber-300/85 dark:border-amber-500/35 bg-amber-50/70 dark:bg-amber-500/[0.08]';
      case 'safe':
        return 'border-emerald-300/85 dark:border-emerald-500/35 bg-emerald-50/70 dark:bg-emerald-500/[0.08]';
      default:
        return 'border-slate-200/85 dark:border-white/[0.1] bg-slate-50/80 dark:bg-white/[0.03]';
    }
  };

  const hopBadgeClass = (tone: AttackHop['tone']) => {
    switch (tone) {
      case 'danger':
        return 'text-rose-600 dark:text-rose-400';
      case 'warning':
        return 'text-amber-600 dark:text-amber-400';
      case 'safe':
        return 'text-emerald-600 dark:text-emerald-400';
      default:
        return 'text-slate-500 dark:text-slate-400';
    }
  };

  return (
    <AegisDrawer
      open={Boolean(asset)}
      onClose={onClose}
      size="lg"
      panelClassName="max-w-[740px]"
      title={asset ? `${asset.name} · 攻击路径推演` : '攻击路径'}
      subtitle={
        asset
          ? `${asset.ip} · ${asset.subnet} · 风险值 ${asset.riskScore} · Agent ${asset.agentStatus}`
          : undefined
      }
      headerExtra={
        asset && asset.isZombie === 1 ? (
          <ZombieStatusBadge asset={asset} variant="detail" showOutOfSurfaceNote />
        ) : undefined
      }
      footerLeft={
        asset && asset.agentStatus !== '在线' ? (
          <AegisButton
            variant="default"
            size="table"
            leftIcon={<Cpu className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300" />}
            onClick={() => {
              onClose();
              onOpenDeployAgent();
            }}
          >
            {asset.agentStatus === '未部署' ? '部署 Agent 防护' : '排查离线 Agent'}
          </AegisButton>
        ) : undefined
      }
      footer={
        <>
          <AegisButton variant="default" onClick={onClose}>
            关闭
          </AegisButton>
          {asset && (
            <AegisButton
              variant="primary"
              leftIcon={<Database className="w-3.5 h-3.5" />}
              onClick={() => {
                onClose();
                onOpenDetail(asset);
              }}
            >
              查看资产详情
            </AegisButton>
          )}
        </>
      }
    >
      {asset && pathAnalysis && (
        <div className="space-y-5">
          {asset.isZombie === 1 && (
            <div
              className={`rounded-xl border px-3.5 py-2.5 text-xs leading-relaxed ${
                asset.inactivePortZombie === 1
                  ? 'border-amber-300/80 dark:border-amber-500/30 bg-amber-50/75 dark:bg-amber-500/[0.08] text-amber-800 dark:text-amber-200'
                  : 'border-slate-200/85 dark:border-white/[0.1] bg-slate-50/90 dark:bg-white/[0.03] text-slate-600 dark:text-slate-300'
              }`}
            >
              {asset.inactivePortZombie === 1
                ? '该僵尸资产当前存在「无活跃端口」原因，系统已将其风险分清零并移出有效攻击面；以下链路仅作历史拓扑推演参考。'
                : '该僵尸资产因「无访问流量」打标，但端口仍处于活跃状态，风险评分与有效攻击面均保持正常计入。'}
            </div>
          )}
          {/* 顶部路径切换与风险判定 */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="inline-flex items-center p-0.5 rounded-xl bg-slate-100/90 dark:bg-slate-900/75 border border-slate-200/75 dark:border-white/[0.07]">
              {pathAnalysis.chains.map((chain) => {
                const active = chain.id === pathAnalysis.activeChain.id;
                return (
                  <button
                    key={chain.id}
                    type="button"
                    onClick={() => setSelectedChainId(chain.id)}
                    className={`inline-flex items-center gap-1.5 h-7 px-3 rounded-[9px] text-xs transition-colors whitespace-nowrap ${
                      active
                        ? 'bg-white dark:bg-[#1E293B] text-violet-700 dark:text-violet-300 font-semibold shadow-[0_1px_2px_rgba(15,23,42,0.06)] ring-1 ring-violet-500/25 dark:ring-violet-400/35'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                    }`}
                  >
                    <GitBranch className="w-3.5 h-3.5" />
                    <span>{chain.label}</span>
                  </button>
                );
              })}
            </div>

            <div className="flex items-center gap-2 text-xs">
              <span
                className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 font-medium ${
                  pathAnalysis.activeChain.reachable
                    ? pathAnalysis.activeChain.severity === 'high'
                      ? 'bg-rose-500/10 text-rose-700 dark:text-rose-300'
                      : 'bg-amber-500/10 text-amber-700 dark:text-amber-300'
                    : 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300'
                }`}
              >
                {pathAnalysis.activeChain.reachable ? (
                  <ShieldAlert className="w-3.5 h-3.5" />
                ) : (
                  <ShieldCheck className="w-3.5 h-3.5" />
                )}
                <span>{pathAnalysis.activeChain.badge}</span>
              </span>
            </div>
          </div>

          {/* 攻击链路拓扑可视化面板 */}
          <section className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-gradient-to-b from-slate-50/90 to-white dark:from-[#121A2B] dark:to-[#0F1625] p-4 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-800 dark:text-slate-100">
                <Radar className="w-3.5 h-3.5 text-violet-500" />
                <span>端到端穿透链路拓扑</span>
              </div>
              <span className="text-[11px] font-mono text-slate-400 dark:text-slate-500 tabular-nums">
                共 {pathAnalysis.activeChain.hops.length} 跳节点
              </span>
            </div>

            <div className="overflow-x-auto pb-1 workspace-scroll">
              <div className="flex items-stretch gap-2 min-w-[560px]">
                {pathAnalysis.activeChain.hops.map((hop, idx) => {
                  const hasNext = idx < pathAnalysis.activeChain.hops.length - 1;
                  return (
                    <React.Fragment key={hop.id}>
                      <div
                        className={`flex-1 min-w-[140px] rounded-xl border p-3 flex flex-col justify-between transition-colors ${hopToneClass(
                          hop.tone
                        )}`}
                      >
                        <div>
                          <div className="flex items-center justify-between gap-1.5">
                            <span className={`text-[10.5px] font-semibold ${hopBadgeClass(hop.tone)}`}>
                              {hop.role}
                            </span>
                            {hop.id === 'internet' ? (
                              <Globe className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                            ) : hop.id === 'edge-fw' || hop.id === 'microseg' ? (
                              <Lock className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                            ) : (
                              <Server className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                            )}
                          </div>
                          <div
                            title={hop.title}
                            className="mt-1.5 text-xs font-semibold text-slate-900 dark:text-white truncate"
                          >
                            {hop.title}
                          </div>
                          <div
                            title={hop.subtitle}
                            className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400 truncate tabular-nums"
                          >
                            {hop.subtitle}
                          </div>
                        </div>
                        <div className="mt-2.5 pt-2 border-t border-slate-200/60 dark:border-white/[0.06] text-[10.5px] text-slate-500 dark:text-slate-400 truncate">
                          {hop.meta}
                        </div>
                      </div>

                      {hasNext && (
                        <div className="flex flex-col items-center justify-center shrink-0 px-0.5 min-w-[74px]">
                          {hop.edgeLabel && (
                            <span className="mb-1 px-1.5 py-0.5 rounded bg-white/90 dark:bg-slate-800/90 border border-slate-200/80 dark:border-white/[0.08] font-mono text-[10px] text-slate-600 dark:text-slate-300 whitespace-nowrap tabular-nums">
                              {hop.edgeLabel}
                            </span>
                          )}
                          <div className="relative flex items-center w-full justify-center">
                            <div
                              className={`h-[1.5px] w-full ${
                                pathAnalysis.activeChain.reachable
                                  ? pathAnalysis.activeChain.severity === 'high'
                                    ? 'bg-rose-400/75 dark:bg-rose-500/60'
                                    : 'bg-amber-400/75 dark:bg-amber-500/60'
                                  : 'bg-emerald-400/65 dark:bg-emerald-500/50'
                              } ${!prefersReducedMotion && pathAnalysis.activeChain.reachable ? 'animate-pulse' : ''}`}
                            />
                            <ArrowRight
                              className={`w-3.5 h-3.5 shrink-0 -ml-1 ${
                                pathAnalysis.activeChain.reachable
                                  ? pathAnalysis.activeChain.severity === 'high'
                                    ? 'text-rose-500'
                                    : 'text-amber-500'
                                  : 'text-emerald-500'
                              }`}
                            />
                          </div>
                        </div>
                      )}
                    </React.Fragment>
                  );
                })}
              </div>
            </div>

            <div className="rounded-xl border border-slate-200/70 dark:border-white/[0.06] bg-white/80 dark:bg-white/[0.03] px-3.5 py-2.5 text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
              <span className="font-semibold text-slate-800 dark:text-slate-100">路径结论：</span>
              {pathAnalysis.activeChain.summary}
            </div>
          </section>

          {/* 暴露端口与关联访问基线 */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white/75 dark:bg-white/[0.02] p-4 space-y-2.5">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-800 dark:text-slate-100 inline-flex items-center gap-1.5">
                  <Network className="w-3.5 h-3.5 text-violet-500" />
                  <span>可利用暴露端口</span>
                </span>
                <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                  {asset.ports.length} 个
                </span>
              </div>
              <div className="divide-y divide-slate-200/65 dark:divide-white/[0.06] max-h-40 overflow-y-auto workspace-scroll">
                {asset.ports.slice(0, 6).map((p) => (
                  <div
                    key={`${p.port}-${p.protocol}`}
                    className="py-1.5 flex items-center justify-between gap-2 text-xs"
                  >
                    <span className="font-mono text-slate-800 dark:text-slate-100 tabular-nums">
                      {p.port}/{p.protocol}
                      <span className="ml-1.5 font-sans text-[11px] text-slate-500 dark:text-slate-400">
                        {p.service}
                      </span>
                    </span>
                    <span
                      className={`text-[11px] whitespace-nowrap ${
                        p.exposure === '公网暴露'
                          ? 'text-rose-600 dark:text-rose-400 font-medium'
                          : p.exposure === '内网可达'
                          ? 'text-amber-600 dark:text-amber-400'
                          : 'text-slate-400 dark:text-slate-500'
                      }`}
                    >
                      {p.exposure}
                    </span>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-2xl border border-slate-200/85 dark:border-white/[0.08] bg-white/75 dark:bg-white/[0.02] p-4 space-y-2.5">
              <div className="flex items-center justify-between text-xs">
                <span className="font-semibold text-slate-800 dark:text-slate-100 inline-flex items-center gap-1.5">
                  <GitBranch className="w-3.5 h-3.5 text-violet-500" />
                  <span>关联流量基线</span>
                </span>
                <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                  {pathAnalysis.inboundRelations.length + pathAnalysis.outboundRelations.length} 条
                </span>
              </div>
              {pathAnalysis.inboundRelations.length + pathAnalysis.outboundRelations.length === 0 ? (
                <p className="text-xs text-slate-400 dark:text-slate-500 py-4 leading-relaxed">
                  当前学习范围内暂无直连该 IP 的历史基线记录，可结合同网段暴露端口评估横向渗透面。
                </p>
              ) : (
                <div className="divide-y divide-slate-200/65 dark:divide-white/[0.06] max-h-40 overflow-y-auto workspace-scroll">
                  {[...pathAnalysis.inboundRelations, ...pathAnalysis.outboundRelations].map((rel) => (
                    <div key={rel.id} className="py-1.5 flex items-center justify-between gap-2 text-xs">
                      <span className="font-mono text-[11px] text-slate-700 dark:text-slate-200 truncate tabular-nums">
                        {rel.srcIp} → {rel.dstIp}:{rel.dstPort}
                      </span>
                      <span
                        className={`text-[10.5px] shrink-0 ${
                          rel.confirmStatus === 'confirmed'
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : 'text-amber-600 dark:text-amber-400'
                        }`}
                      >
                        {rel.confirmStatus === 'confirmed' ? '已确认' : '异常待确认'}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* 路径收敛与加固建议 */}
          <div className="rounded-2xl border border-violet-200/80 dark:border-violet-500/25 bg-violet-50/60 dark:bg-violet-500/[0.06] px-4 py-3 flex items-start gap-3">
            <AlertTriangle className="w-4 h-4 text-violet-600 dark:text-violet-300 shrink-0 mt-0.5" />
            <div className="text-xs space-y-1">
              <div className="font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                <span>路径收敛建议</span>
                <span
                  className={`text-[11px] font-mono ${getAssetRiskMeta(asset.riskScore).textClass}`}
                >
                  当前风险分 {asset.riskScore}
                </span>
              </div>
              <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                {pathAnalysis.activeChain.mitigation}
              </p>
            </div>
          </div>
        </div>
      )}
    </AegisDrawer>
  );
}
