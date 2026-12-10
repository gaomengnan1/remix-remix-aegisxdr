import React from 'react';
import type { AccessAnalyzeGraph, AccessPeer } from '../../../data/assetAccessGraph';
import { AegisButton, AegisModal } from '../../ui';
import { AccessRelation3D } from './AccessRelation3D';

interface AccessAnalyzeModalProps {
  open: boolean;
  graph: AccessAnalyzeGraph | null;
  onClose: () => void;
}

function PeerRows({
  peers,
  emptyText,
  mode,
}: {
  peers: AccessPeer[];
  emptyText: string;
  mode: 'visitor' | 'destination';
}) {
  if (peers.length === 0) {
    return <p className="text-[11px] text-slate-400 italic py-1">{emptyText}</p>;
  }

  return (
    <div className="rounded-lg border border-slate-200/80 dark:border-slate-700/60 overflow-hidden">
      <div className="text-[10px] uppercase tracking-wide text-slate-400 bg-slate-100/80 dark:bg-slate-800/60 px-2.5 py-1.5">
        {mode === 'visitor' ? '访问源' : '访问目的'}
      </div>
      {peers.map((peer) => (
        <div
          key={`${mode}-${peer.ip}-${peer.port ?? 0}-${peer.host ?? ''}`}
          className="px-2.5 py-1.5 border-t border-slate-100 dark:border-slate-800/80"
        >
          <p className="text-[12px] font-mono text-slate-800 dark:text-slate-100 truncate">
            {peer.host || peer.ip}
            {peer.port ? `:${peer.port}` : ''}
          </p>
          {peer.host ? (
            <p className="text-[10px] font-mono text-slate-400 truncate">{peer.ip}</p>
          ) : null}
        </div>
      ))}
    </div>
  );
}

export function AccessAnalyzeModal({ open, graph, onClose }: AccessAnalyzeModalProps) {
  if (!graph) return null;

  const destinations = graph.destinations ?? [];
  const kindLabel = graph.kind === 'asset' ? '资产端口与访问关系' : '服务端口访问关系';

  return (
    <AegisModal
      open={open}
      onClose={onClose}
      size="ultra"
      title={`${graph.title} · 三维分析`}
      subtitle={`${kindLabel} · ${graph.ip}${graph.hostname ? ` · ${graph.hostname}` : ''}`}
      footer={
        <AegisButton variant="default" onClick={onClose}>
          关闭
        </AegisButton>
      }
    >
      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-[11px] text-slate-500 dark:text-slate-400">
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#f5c542]" />
            {graph.kind === 'asset' ? '当前资产' : '当前服务主机'}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full border border-[#f5c542] bg-[#f5c542]/40" />
            开放端口
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#7dd3fc]" />
            访问源
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#6ee7b7]" />
            访问目的
          </span>
          <span className="text-slate-400">拖拽旋转 · 滚轮缩放</span>
        </div>

        <div className="grid grid-cols-1 xl:grid-cols-12 gap-3 items-stretch">
          <div className="xl:col-span-8 h-[min(62vh,580px)] min-h-[520px] rounded-xl border border-slate-200/80 dark:border-slate-700/70 overflow-hidden">
            <AccessRelation3D graph={graph} className="rounded-xl" />
          </div>

          <div className="xl:col-span-4 h-[min(62vh,580px)] min-h-[520px] overflow-y-auto workspace-scroll rounded-xl border border-slate-200/80 dark:border-slate-700/70 bg-slate-50/80 dark:bg-slate-950/30 p-3 space-y-3">
            <div className="rounded-xl border border-emerald-200/70 dark:border-emerald-800/50 bg-white/90 dark:bg-slate-900/70 p-3 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <p className="text-[13px] font-medium text-slate-800 dark:text-slate-100">访问目的</p>
                <span className="text-[11px] font-mono text-slate-400">{destinations.length} 个</span>
              </div>
              <p className="text-[11px] text-slate-400">本主机主动连出的目标</p>
              <PeerRows peers={destinations} emptyText="无访问目的" mode="destination" />
            </div>

            <div className="flex items-center justify-between px-0.5 pt-1">
              <p className="text-[12px] font-semibold text-slate-800 dark:text-slate-100">端口与访问源</p>
              <span className="text-[11px] font-mono text-slate-400">{graph.ports.length} 个端口</span>
            </div>

            {graph.ports.map((port) => (
              <div
                key={`${port.port}-${port.protocol}`}
                className="rounded-xl border border-slate-200/80 dark:border-slate-700/60 bg-white/90 dark:bg-slate-900/70 p-3 space-y-2.5"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <p className="text-[13px] font-medium text-slate-800 dark:text-slate-100">
                      {port.port}/{port.protocol} · {port.service}
                    </p>
                    <p className="mt-0.5 text-[11px] text-slate-400">访问源 {port.visitors.length}</p>
                  </div>
                  {port.highRisk ? (
                    <span className="shrink-0 text-[10px] px-1.5 py-0.5 rounded-full bg-rose-600 text-white">
                      高危
                    </span>
                  ) : null}
                </div>

                <PeerRows peers={port.visitors} emptyText="无访问源" mode="visitor" />
              </div>
            ))}
          </div>
        </div>
      </div>
    </AegisModal>
  );
}
