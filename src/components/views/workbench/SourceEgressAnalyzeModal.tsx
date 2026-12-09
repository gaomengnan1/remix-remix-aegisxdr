import React, { useMemo } from 'react';
import {
  buildSourceEgressGraph,
  type AccessPeer,
} from '../../../data/assetAccessGraph';
import { AegisButton, AegisModal } from '../../ui';
import {
  DispositionAdviceContext,
  DispositionAdvicePanel,
} from '../threat/DispositionAdvicePanel';
import { AccessRelation3D } from './AccessRelation3D';

export interface SourceEgressBlockContext {
  action: string;
  reason: string;
  sensor: string;
  time: string;
  whitelisted: boolean;
  onWhitelist?: () => void;
}

interface SourceEgressAnalyzeModalProps {
  open: boolean;
  srcIp: string | null;
  seed?: { dstIp: string; dstPort: number; host?: string } | null;
  policyName?: string;
  /** 仅在「阻断日志」场景下传入，用于开启后端预置处置规则 + AI 分析处置建议 */
  blockContext?: SourceEgressBlockContext | null;
  onClose: () => void;
}

function DestinationRows({ peers }: { peers: AccessPeer[] }) {
  if (peers.length === 0) {
    return <p className="text-[11px] text-slate-400 italic py-1">暂无观测到的访问目的</p>;
  }

  return (
    <div className="rounded-lg border border-slate-200/80 dark:border-slate-700/60 overflow-hidden">
      <div className="grid grid-cols-[1fr_auto] gap-2 text-[10px] uppercase tracking-wide text-slate-400 bg-slate-100/80 dark:bg-slate-800/60 px-2.5 py-1.5">
        <span>访问目的</span>
        <span className="text-right">端口</span>
      </div>
      {peers.map((peer) => (
        <div
          key={`${peer.ip}-${peer.port ?? 0}-${peer.host ?? ''}`}
          className="grid grid-cols-[1fr_auto] gap-2 items-start px-2.5 py-2 border-t border-slate-100 dark:border-slate-800/80"
        >
          <div className="min-w-0">
            <p className="text-[12px] font-mono text-slate-800 dark:text-slate-100 truncate">
              {peer.host || peer.ip}
            </p>
            {peer.host ? (
              <p className="text-[10px] font-mono text-slate-400 truncate">{peer.ip}</p>
            ) : null}
          </div>
          <span className="text-[11px] font-mono tabular-nums text-slate-500 pt-0.5">
            {peer.port ?? '—'}
          </span>
        </div>
      ))}
    </div>
  );
}

export function SourceEgressAnalyzeModal({
  open,
  srcIp,
  seed,
  policyName,
  blockContext,
  onClose,
}: SourceEgressAnalyzeModalProps) {
  const graph = useMemo(() => {
    if (!srcIp) return null;
    return buildSourceEgressGraph(srcIp, seed ?? undefined);
  }, [srcIp, seed]);

  const destinations = useMemo(() => graph?.destinations ?? [], [graph]);

  const adviceContext = useMemo<DispositionAdviceContext | null>(() => {
    if (!srcIp || !blockContext) return null;
    return {
      scenario: 'block_log',
      srcIp,
      dstIp: seed?.dstIp,
      dstPort: seed?.dstPort,
      policyName,
      blockAction: blockContext.action,
      blockReason: blockContext.reason,
      sensor: blockContext.sensor,
      destinationsCount: destinations.length,
      destinationsPreview: destinations.map((d) => `${d.ip}${d.port ? `:${d.port}` : ''}`),
      whitelisted: blockContext.whitelisted,
    };
  }, [srcIp, blockContext, seed, policyName, destinations]);

  if (!srcIp || !graph) return null;

  const panelHeightClass = blockContext
    ? 'h-[min(44vh,380px)] min-h-[320px]'
    : 'h-[min(62vh,580px)] min-h-[520px]';

  return (
    <AegisModal
      open={open}
      onClose={onClose}
      size="ultra"
      title={`${srcIp} · 源侧访问关系`}
      subtitle={`${policyName ? `${policyName} · ` : ''}查看该源访问过的目的 IP（对偶于端口收敛的被访问关系）`}
      footer={
        <AegisButton variant="default" onClick={onClose}>
          关闭
        </AegisButton>
      }
    >
      <div className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-[#f5c542]" />
              当前源 IP
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-[#6ee7b7]" />
              访问目的
            </span>
            <span className="text-slate-400">拖拽旋转 · 滚轮缩放</span>
          </div>
          {blockContext && (
            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-500 dark:text-slate-400">
              <span>{blockContext.sensor}</span>
              <span>·</span>
              <span>{blockContext.action}</span>
              <span>·</span>
              <span>{blockContext.time}</span>
            </div>
          )}
        </div>

        <div className="grid grid-cols-1 xl:grid-cols-12 gap-3 items-stretch">
          <div
            className={`xl:col-span-4 ${panelHeightClass} overflow-y-auto workspace-scroll rounded-xl border border-slate-200/80 dark:border-slate-700/70 bg-slate-50/80 dark:bg-slate-950/30 p-3 space-y-3`}
          >
            <div className="flex items-center justify-between px-0.5">
              <p className="text-[12px] font-semibold text-slate-800 dark:text-slate-100">出站访问目的</p>
              <span className="text-[11px] font-mono text-slate-400">{destinations.length} 个</span>
            </div>
            <p className="text-[11px] text-slate-400 px-0.5">
              基于近期流量与策略命中，汇总该源主动连出的目的 IP / 端口
            </p>
            <DestinationRows peers={destinations} />
          </div>

          <div className={`xl:col-span-8 ${panelHeightClass}`}>
            <AccessRelation3D graph={graph} showDestinations />
          </div>
        </div>

        {adviceContext && blockContext && (
          <DispositionAdvicePanel
            context={adviceContext}
            activeActionId={blockContext.whitelisted ? 'review_whitelist' : undefined}
            adoptableActionIds={
              !blockContext.whitelisted && blockContext.onWhitelist
                ? ['review_whitelist']
                : []
            }
            onAdoptAction={(actionId) => {
              if (actionId === 'review_whitelist') {
                blockContext.onWhitelist?.();
              }
            }}
          />
        )}
      </div>
    </AegisModal>
  );
}
