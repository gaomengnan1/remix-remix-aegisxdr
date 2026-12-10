import React, { useEffect, useMemo, useState } from 'react';
import {
  getPortConvergeTarget,
  isAgentInstalled,
  toConvergeAccessGraph,
  type PortConvergeTarget,
} from '../../../data/assetAccessGraph';
import { AegisButton, AegisModal } from '../../ui';
import { AccessRelation3D } from './AccessRelation3D';

interface PortConvergeModalProps {
  open: boolean;
  targetId: string | null;
  onClose: () => void;
  onDeployed?: (message: string) => void;
  onBlocked?: (message: string, description?: string) => void;
}

interface BlacklistEntry {
  ip: string;
  taggedAt: string;
}

type RuleOrigin = 'existing' | 'generated';

interface DisplayRule {
  id: string;
  origin: RuleOrigin;
  action: 'ALLOW' | 'DENY';
  src: string;
  srcHost?: string;
  text: string;
  timeLabel: string;
  timeValue: string;
  note?: string;
}

function nowStamp() {
  const d = new Date();
  return (
    [d.getFullYear(), String(d.getMonth() + 1).padStart(2, '0'), String(d.getDate()).padStart(2, '0')].join('-')
    + ' '
    + [d.getHours(), d.getMinutes(), d.getSeconds()].map((n) => String(n).padStart(2, '0')).join(':')
  );
}

function AgentBadge({ target }: { target: PortConvergeTarget }) {
  const installed = isAgentInstalled(target.agentStatus);
  const tone =
    target.agentStatus === '在线'
      ? 'bg-emerald-600 text-white'
      : target.agentStatus === '离线'
        ? 'bg-amber-500 text-white'
        : 'bg-slate-400 text-white';

  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-xl border border-slate-200/80 dark:border-slate-700/60 bg-slate-50/90 dark:bg-slate-900/50 px-3 py-2.5 text-[12px]">
      <span className="font-medium text-slate-800 dark:text-slate-100">
        {target.hostname}
        <span className="ml-2 font-mono text-slate-500">{target.ip}</span>
      </span>
      <span className="text-slate-500">
        高危端口{' '}
        <span className="font-mono text-slate-800 dark:text-slate-100">
          {target.port}/{target.protocol} · {target.service}
        </span>
      </span>
      <span className="text-slate-500">{target.exposure}</span>
      <span className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] ${tone}`}>
        AGENT {target.agentStatus}
      </span>
      {target.agentVersion ? (
        <span className="font-mono text-[11px] text-slate-400">{target.agentVersion}</span>
      ) : (
        <span className="text-[11px] text-rose-500">未安装 AGENT，无法下发主机规则</span>
      )}
      {!installed ? null : target.agentStatus === '离线' ? (
        <span className="text-[11px] text-amber-600">已安装但离线，规则将在上线后生效</span>
      ) : null}
    </div>
  );
}

function OriginTag({ origin }: { origin: RuleOrigin }) {
  if (origin === 'existing') {
    return (
      <span className="shrink-0 text-[10px] px-1.5 py-0.5 rounded-full bg-slate-600 text-white">已存在</span>
    );
  }
  return (
    <span className="shrink-0 text-[10px] px-1.5 py-0.5 rounded-full bg-sky-600 text-white">
      根据当前关系生成
    </span>
  );
}

export function PortConvergeModal({
  open,
  targetId,
  onClose,
  onDeployed,
  onBlocked,
}: PortConvergeModalProps) {
  const target = targetId ? getPortConvergeTarget(targetId) : null;
  const [blacklist, setBlacklist] = useState<Record<string, BlacklistEntry>>({});

  useEffect(() => {
    setBlacklist({});
  }, [targetId]);

  const graph = useMemo(() => (target ? toConvergeAccessGraph(target) : null), [target]);
  const highlightIps = useMemo(() => Object.keys(blacklist), [blacklist]);
  const canDeploy = Boolean(target && isAgentInstalled(target.agentStatus));

  const generatedRules = useMemo<DisplayRule[]>(() => {
    if (!target) return [];
    return target.visitors
      .filter((v) => !blacklist[v.ip])
      .map((v) => ({
        id: `gen-${v.ip}-${target.port}`,
        origin: 'generated' as const,
        action: 'ALLOW' as const,
        src: v.ip,
        srcHost: v.host,
        text: `AGENT allow ${v.ip} -> ${target.ip}:${target.port}/${target.protocol}`,
        timeLabel: '最近访问',
        timeValue: v.lastSeen,
      }));
  }, [blacklist, target]);

  const existingRules = useMemo<DisplayRule[]>(() => {
    if (!target) return [];
    return target.existingRules.map((r) => ({
      id: r.id,
      origin: 'existing' as const,
      action: r.action,
      src: r.src,
      srcHost: r.srcHost,
      text: `AGENT ${r.action.toLowerCase()} ${r.src} -> ${target.ip}:${target.port}/${target.protocol}`,
      timeLabel: '创建时间',
      timeValue: r.createdAt,
      note: r.note,
    }));
  }, [target]);

  const allRules = useMemo(
    () => [...generatedRules, ...existingRules],
    [generatedRules, existingRules],
  );

  if (!target || !graph) return null;

  const toggleBlacklist = (ip: string) => {
    setBlacklist((prev) => {
      if (prev[ip]) {
        const next = { ...prev };
        delete next[ip];
        return next;
      }
      return { ...prev, [ip]: { ip, taggedAt: nowStamp() } };
    });
  };

  const handleDeploy = () => {
    if (!canDeploy) {
      onBlocked?.('无法下发规则', '目标主机未安装 AGENT');
      return;
    }
    if (generatedRules.length === 0) {
      onBlocked?.('无可下发规则', '当前访问关系均已标记黑名单，或暂无访问源');
      return;
    }
    onDeployed?.(`已向 ${target.hostname} 下发 ${generatedRules.length} 条 AGENT 规则`);
    onClose();
  };

  return (
    <AegisModal
      open={open}
      onClose={onClose}
      size="ultra"
      title={`${target.hostname} · 高危端口收敛`}
      subtitle={`${target.ip}:${target.port}/${target.protocol} · ${target.service} · ${target.owner}`}
      footer={
        <div className="flex items-center justify-between gap-3 w-full">
          <p className="text-[11px] text-slate-400">
            {canDeploy
              ? `将下发 ${generatedRules.length} 条「根据当前关系生成」的规则（已排除黑名单）`
              : '未安装 AGENT，仅可查看关系与规则，不可下发'}
          </p>
          <div className="flex items-center gap-2">
            <AegisButton variant="default" onClick={onClose}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              disabled={!canDeploy || generatedRules.length === 0}
              onClick={handleDeploy}
              title={!canDeploy ? '未安装 AGENT，无法下发' : undefined}
            >
              下发规则
            </AegisButton>
          </div>
        </div>
      }
    >
      <div className="space-y-3">
        <AgentBadge target={target} />

        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-[11px] text-slate-500 dark:text-slate-400">
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#f5c542]" />
            当前主机
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2 h-2 rounded-full border border-[#f5c542] bg-[#f5c542]/40" />
            高危端口
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-[#7dd3fc]" />
            访问源
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-rose-500" />
            黑名单（不参与生成）
          </span>
          <span className="text-slate-400">无访问目的 · 拖拽旋转 · 滚轮缩放</span>
        </div>

        <div className="grid grid-cols-1 xl:grid-cols-12 gap-3 items-stretch">
          <div className="xl:col-span-4 h-[min(62vh,580px)] min-h-[520px] overflow-y-auto workspace-scroll rounded-xl border border-slate-200/80 dark:border-slate-700/70 bg-slate-50/80 dark:bg-slate-950/30 p-3 space-y-3">
            <div className="flex items-center justify-between px-0.5">
              <p className="text-[12px] font-semibold text-slate-800 dark:text-slate-100">被访问关系</p>
              <span className="text-[11px] font-mono text-slate-400">{target.visitors.length} 个源</span>
            </div>
            <p className="text-[11px] text-slate-400 px-0.5">
              默认按访问关系生成 ALLOW 规则；打上黑名单后该关系不再进入生成范围
            </p>

            <div className="rounded-lg border border-slate-200/80 dark:border-slate-700/60 overflow-hidden">
              <div className="grid grid-cols-[28px_1fr_auto] gap-2 text-[10px] uppercase tracking-wide text-slate-400 bg-slate-100/80 dark:bg-slate-800/60 px-2.5 py-1.5">
                <span />
                <span>访问源</span>
                <span className="text-right">最近访问</span>
              </div>
              {target.visitors.map((v) => {
                const tagged = blacklist[v.ip];
                return (
                  <label
                    key={v.ip}
                    className={`grid grid-cols-[28px_1fr_auto] gap-2 items-start px-2.5 py-2 border-t border-slate-100 dark:border-slate-800/80 cursor-pointer ${
                      tagged ? 'bg-rose-50/80 dark:bg-rose-950/20' : ''
                    }`}
                  >
                    <input
                      type="checkbox"
                      className="mt-1 accent-rose-600"
                      checked={Boolean(tagged)}
                      onChange={() => toggleBlacklist(v.ip)}
                    />
                    <div className="min-w-0">
                      <p className="text-[12px] font-mono text-slate-800 dark:text-slate-100 truncate">
                        {v.host || v.ip}
                      </p>
                      {v.host ? (
                        <p className="text-[10px] font-mono text-slate-400 truncate">{v.ip}</p>
                      ) : null}
                      {tagged ? (
                        <p className="mt-1 inline-flex flex-wrap items-center gap-1 text-[10px] text-rose-600">
                          <span className="px-1.5 py-0.5 rounded-full bg-rose-600 text-white">黑名单</span>
                          <span className="font-mono">标记 {tagged.taggedAt}</span>
                          <span className="text-slate-400">· 已排除生成</span>
                        </p>
                      ) : (
                        <p className="mt-1 text-[10px] text-sky-600 dark:text-sky-400">将生成 ALLOW 规则</p>
                      )}
                    </div>
                    <span className="text-[10px] font-mono text-slate-400 whitespace-nowrap pt-0.5">
                      {v.lastSeen}
                    </span>
                  </label>
                );
              })}
            </div>

            <div className="rounded-xl border border-slate-200/80 dark:border-slate-700/60 bg-white/90 dark:bg-slate-900/70 p-3 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <p className="text-[12px] font-semibold text-slate-800 dark:text-slate-100">AGENT 规则</p>
                <span className="text-[11px] font-mono text-slate-400">
                  生成 {generatedRules.length} · 已存在 {existingRules.length}
                </span>
              </div>

              {allRules.length === 0 ? (
                <p className="text-[11px] text-slate-400 italic py-2">暂无规则</p>
              ) : (
                <div className="space-y-2">
                  {allRules.map((rule) => (
                    <div
                      key={rule.id}
                      className={`rounded-lg border px-2.5 py-2 ${
                        rule.origin === 'generated'
                          ? 'border-sky-200/80 dark:border-sky-800/50 bg-sky-50/60 dark:bg-sky-950/20'
                          : 'border-slate-200/70 dark:border-slate-700/50 bg-slate-50/80 dark:bg-slate-950/40'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <p className="text-[11px] font-mono text-slate-800 dark:text-slate-100 break-all">
                          {rule.text}
                        </p>
                        <OriginTag origin={rule.origin} />
                      </div>
                      <p className="mt-1 text-[10px] text-slate-400">
                        动作 {rule.action}
                        {rule.srcHost ? ` · ${rule.srcHost}` : ''}
                        {' · '}
                        {rule.timeLabel} {rule.timeValue}
                        {rule.note ? ` · ${rule.note}` : ''}
                      </p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div className="xl:col-span-8 h-[min(62vh,580px)] min-h-[520px] rounded-xl border border-slate-200/80 dark:border-slate-700/70 overflow-hidden">
            <AccessRelation3D
              graph={graph}
              showDestinations={false}
              highlightVisitorIps={highlightIps}
              className="rounded-xl"
            />
          </div>
        </div>
      </div>
    </AegisModal>
  );
}
