import React, { useCallback, useEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import {
  AlertTriangle,
  Cpu,
  Database,
  GitBranch,
  RefreshCw,
  ShieldAlert,
  X,
} from 'lucide-react';
import { ASSET_LIST_RECORDS, AssetListRecord, getAssetRiskMeta } from '../../data/assetListData';
import type { BaselineAccessRelation } from '../../data/baselineLearning';
import {
  buildAttackPathByIp,
  sanitizeAttackPathData,
  type AttackPathApiData,
  type SanitizedAttackGraph,
} from '../../utils/attackPathBuilder';
import { AegisButton } from '../ui';
import {
  AttackPath3DCanvas,
  type SelectedAttackElement,
} from './attack-path/AttackPath3DCanvas';
import { ZombieStatusBadge } from './ZombieStatusBadge';

interface AssetAttackPathDrawerProps {
  asset: AssetListRecord | null;
  allAssets: AssetListRecord[];
  baselineRelations: BaselineAccessRelation[];
  onClose: () => void;
  onOpenDetail: (asset: AssetListRecord) => void;
  onOpenDeployAgent: () => void;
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
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [graph, setGraph] = useState<SanitizedAttackGraph | null>(null);
  const [selectedElement, setSelectedElement] = useState<SelectedAttackElement>(null);
  const [reloadNonce, setReloadNonce] = useState(0);

  // 弹窗互斥与 ESC 关闭事件
  useEffect(() => {
    if (!asset) return;
    if (typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('aegis:modal-opening'));
    }
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    const handleDrawerOpening = () => {
      onClose();
    };
    document.addEventListener('keydown', handleEsc);
    window.addEventListener('aegis:drawer-opening', handleDrawerOpening);
    return () => {
      document.removeEventListener('keydown', handleEsc);
      window.removeEventListener('aegis:drawer-opening', handleDrawerOpening);
    };
  }, [asset, onClose]);

  // 每次打开 / 切换目的 IP 时请求后端接口 `/api/attackGovern/queryAttackPathByIp?dstip=...`
  // 关闭时清理图状态，确保底层 3D 实例同步销毁无残留
  useEffect(() => {
    if (!asset) {
      setGraph(null);
      setSelectedElement(null);
      setErrorMsg(null);
      setLoading(false);
      return;
    }

    const controller = new AbortController();
    setLoading(true);
    setErrorMsg(null);
    setSelectedElement(null);

    const requestGraph = async () => {
      try {
        const res = await fetch(
          `/api/attackGovern/queryAttackPathByIp?dstip=${encodeURIComponent(asset.ip)}`,
          { signal: controller.signal }
        );
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        const payload = (await res.json()) as {
          data?: AttackPathApiData;
          nodes?: AttackPathApiData['nodes'];
          links?: AttackPathApiData['links'];
        };
        if (controller.signal.aborted) return;

        // 若资产在前端实时改过阈值/僵尸状态或为会话内新增资产，则以实时上下文同步构建；否则直接使用后端返回图数据
        const seedMatch = ASSET_LIST_RECORDS.find((s) => s.ip === asset.ip);
        const stateDiverged =
          !seedMatch ||
          seedMatch.inactivePortZombie !== asset.inactivePortZombie ||
          seedMatch.agentStatus !== asset.agentStatus ||
          seedMatch.ports.length !== asset.ports.length;

        const rawData: AttackPathApiData = stateDiverged
          ? buildAttackPathByIp(asset.ip, {
              asset,
              allAssets,
              baselineRelations,
            })
          : payload.data ?? {
              nodes: payload.nodes ?? [],
              links: payload.links ?? [],
            };

        const cleaned = sanitizeAttackPathData(rawData, asset.ip);
        setGraph(cleaned);
        setLoading(false);
      } catch (err) {
        if (controller.signal.aborted) return;
        const msg = err instanceof Error ? err.message : '未知网络异常';
        setErrorMsg(`获取攻击路径拓扑失败：${msg}`);
        setGraph(null);
        setLoading(false);
      }
    };

    void requestGraph();

    return () => {
      controller.abort();
    };
  }, [asset, allAssets, baselineRelations, reloadNonce]);

  const handleRetry = useCallback(() => {
    setReloadNonce((n) => n + 1);
  }, []);

  const riskMeta = asset ? getAssetRiskMeta(asset.riskScore) : null;

  const dialogNode = (
    <AnimatePresence>
      {asset && (
        <div
          className="fixed inset-0 z-[1000] flex items-center justify-center p-3 sm:p-5"
          role="dialog"
          aria-modal="true"
          aria-label="攻击路径"
        >
          {/* 对话框外遮罩 */}
          <motion.div
            initial={prefersReducedMotion ? false : { opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={prefersReducedMotion ? undefined : { opacity: 0 }}
            transition={{ duration: 0.16 }}
            onClick={onClose}
            aria-hidden="true"
            className="fixed inset-0 bg-slate-950/50 dark:bg-[#050811]/80 backdrop-blur-[2px]"
          />

          {/* 主对话窗口 */}
          <motion.div
            initial={prefersReducedMotion ? false : { opacity: 0, scale: 0.97, y: 8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={prefersReducedMotion ? undefined : { opacity: 0, scale: 0.97, y: 6 }}
            transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
            className="relative z-10 w-full max-w-[1160px] h-[84vh] min-h-[540px] max-h-[860px] flex flex-col rounded-2xl overflow-hidden bg-white dark:bg-[#0f172a] border border-slate-200/90 dark:border-white/12 shadow-[0_28px_72px_-16px_rgba(15,23,42,0.35)] dark:shadow-[0_32px_80px_-14px_rgba(0,0,0,0.9)]"
          >
            {/* 头部：标题 + 目的资产摘要 + 僵尸徽标 + 关闭 */}
            <div className="shrink-0 px-5 py-3.5 border-b border-slate-200/80 dark:border-white/10 bg-slate-50/90 dark:bg-[#111a2e] flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3 min-w-0">
                <div className="w-9 h-9 rounded-xl bg-violet-500/10 dark:bg-violet-500/18 border border-violet-500/20 flex items-center justify-center text-violet-600 dark:text-violet-300 shrink-0">
                  <GitBranch className="w-4 h-4" />
                </div>
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
                      攻击路径
                    </h2>
                    <span className="inline-flex items-center rounded-md bg-violet-500/10 dark:bg-violet-500/18 px-2 py-0.5 font-mono text-xs font-semibold text-violet-700 dark:text-violet-300 tabular-nums">
                      {asset.ip}
                    </span>
                    <span className="text-xs font-medium text-slate-700 dark:text-slate-200 truncate max-w-[240px]">
                      {asset.name}
                    </span>
                    {asset.isZombie === 1 && (
                      <ZombieStatusBadge asset={asset} size="header" showOutOfSurfaceNote />
                    )}
                  </div>
                  <div className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11.5px] text-slate-500 dark:text-slate-400 tabular-nums">
                    <span className="font-mono">
                      {asset.securityZone} ({asset.subnet})
                    </span>
                    <span className="text-slate-300 dark:text-slate-600">·</span>
                    <span>
                      风险评分{' '}
                      <strong className={`font-mono font-semibold ${riskMeta?.textClass}`}>
                        {asset.riskScore}
                      </strong>
                      <span className="ml-1 text-[11px]">({riskMeta?.level})</span>
                    </span>
                    <span className="text-slate-300 dark:text-slate-600">·</span>
                    <span>Agent {asset.agentStatus}</span>
                    <span className="text-slate-300 dark:text-slate-600">·</span>
                    <span className="font-mono">开放端口 {asset.ports.length} 个</span>
                  </div>
                </div>
              </div>

              <button
                type="button"
                onClick={onClose}
                aria-label="关闭攻击路径对话框"
                className="p-1.5 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-200/60 dark:hover:bg-white/10 transition-colors shrink-0"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {/* 僵尸移出攻击面提示条（仅当无活跃端口僵尸时） */}
            {asset.isZombie === 1 && asset.inactivePortZombie === 1 && (
              <div className="shrink-0 px-5 py-2 border-b border-amber-200/80 dark:border-amber-500/25 bg-amber-50/85 dark:bg-amber-500/[0.08] text-xs text-amber-800 dark:text-amber-200 flex items-center gap-2">
                <AlertTriangle className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
                <span>
                  该资产因「无活跃端口」已清零风险分并移出有效攻击面，以下路径为历史连通与策略阻断对照视图。
                </span>
              </div>
            )}

            {/* 主 3D 画布区域 */}
            <div className="relative flex-1 min-h-0">
              {loading && (
                <div className="w-full h-full flex flex-col items-center justify-center gap-3 bg-slate-100 dark:bg-[#0b1120] text-slate-600 dark:text-slate-300">
                  <RefreshCw className="w-5 h-5 text-violet-500 animate-spin" />
                  <p className="text-xs font-medium">
                    正在加载 {asset.ip} 的三维攻击路径拓扑…
                  </p>
                </div>
              )}

              {!loading && errorMsg && (
                <div className="w-full h-full flex flex-col items-center justify-center gap-3 p-6 bg-slate-100 dark:bg-[#0b1120] text-center">
                  <div className="w-10 h-10 rounded-xl bg-rose-500/10 border border-rose-500/20 flex items-center justify-center text-rose-500">
                    <ShieldAlert className="w-5 h-5" />
                  </div>
                  <div className="space-y-1 max-w-md">
                    <p className="text-sm font-semibold text-slate-900 dark:text-white">
                      攻击路径图加载失败
                    </p>
                    <p className="text-xs text-slate-500 dark:text-slate-400">{errorMsg}</p>
                  </div>
                  <AegisButton
                    variant="primary"
                    size="table"
                    leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
                    onClick={handleRetry}
                  >
                    重新请求
                  </AegisButton>
                </div>
              )}

              {!loading && !errorMsg && graph && graph.nodes.length === 0 && (
                <div className="w-full h-full flex flex-col items-center justify-center gap-2.5 p-6 bg-slate-100 dark:bg-[#0b1120] text-center">
                  <div className="w-10 h-10 rounded-xl bg-slate-200/80 dark:bg-white/[0.06] flex items-center justify-center text-slate-500 dark:text-slate-400">
                    <GitBranch className="w-5 h-5" />
                  </div>
                  <p className="text-sm font-semibold text-slate-900 dark:text-white">
                    暂无指向 {asset.ip} 的可达攻击路径
                  </p>
                  <p className="text-xs text-slate-500 dark:text-slate-400 max-w-sm">
                    当前未检索到有效的攻击入口、开放端口或横向穿透关系节点。
                  </p>
                </div>
              )}

              {!loading && !errorMsg && graph && graph.nodes.length > 0 && (
                <AttackPath3DCanvas
                  key={asset.ip}
                  graph={graph}
                  dstIp={asset.ip}
                  selectedElement={selectedElement}
                  onSelectElement={setSelectedElement}
                />
              )}
            </div>

            {/* 底部操作栏 */}
            <div className="shrink-0 px-5 py-3 border-t border-slate-200/80 dark:border-white/10 bg-slate-50/85 dark:bg-[#111a2e] flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                {asset.agentStatus !== '在线' && (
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
                )}
              </div>
              <div className="flex items-center gap-2 ml-auto shrink-0">
                <AegisButton variant="default" size="table" onClick={onClose}>
                  关闭
                </AegisButton>
                <AegisButton
                  variant="primary"
                  size="table"
                  leftIcon={<Database className="w-3.5 h-3.5" />}
                  onClick={() => {
                    onClose();
                    onOpenDetail(asset);
                  }}
                >
                  查看资产详情
                </AegisButton>
              </div>
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );

  if (typeof document !== 'undefined') {
    return createPortal(dialogNode, document.body);
  }
  return dialogNode;
}
