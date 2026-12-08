import { Fragment, useEffect, useMemo, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { motion, useReducedMotion } from 'motion/react';
import { CircleCheck, Lock, Plus, Send, ShieldCheck, Terminal, Trash2 } from 'lucide-react';
import { AegisButton, AegisInput, AegisSelect } from '../ui';
import type { MicroSegTargetAsset } from './MicroSegmentationDrawer';
import { microSegPolicyKey, normalizePolicySource } from './microSegPolicies';
import type { MicroSegPolicy, MicroSegPolicyInput } from './microSegPolicies';

interface MicroSegPolicyListProps {
  mode?: 'single-port' | 'asset-ports' | 'batch-assets';
  scopedPortIds?: string[];
  targets: MicroSegTargetAsset[];
  policies: MicroSegPolicy[];
  highlightedPolicyKeys?: Set<string>;
  transferTick?: number;
  onIssuePolicies: (policies: MicroSegPolicyInput[]) => number;
  onDeletePolicy: (id: string) => void;
}

const POLICY_TYPES = [
  { value: 'allow', label: '白名单（允许）' },
  { value: 'deny', label: '黑名单（拒绝）' },
] as const;

const POLICY_COLUMNS = [
  ['源 IP', 'w-[28%]'],
  ['目的端口', 'w-[20%]'],
  ['协议', 'w-[12%]'],
  ['动作', 'w-[14%]'],
  ['方向', 'w-[16%]'],
  ['操作', 'w-[10%] text-right'],
] as const;

function isDefaultBlacklistRule(policy: MicroSegPolicyInput) {
  return policy.action === 'deny' && (policy.sourceIp === 'all' || policy.sourceIp === '0.0.0.0/0');
}

function PolicyAction({ action }: { action: MicroSegPolicyInput['action'] }) {
  return (
    <span
      className={`inline-flex min-w-11 justify-center rounded-md px-2 py-0.5 text-[11px] font-semibold ${
        action === 'allow'
          ? 'bg-emerald-50 text-emerald-700 dark:bg-emerald-500/12 dark:text-emerald-300'
          : 'bg-rose-50 text-rose-700 dark:bg-rose-500/12 dark:text-rose-300'
      }`}
    >
      {action === 'allow' ? '允许' : '拒绝'}
    </span>
  );
}

export function MicroSegPolicyList({
  mode = 'asset-ports',
  scopedPortIds,
  targets,
  policies,
  highlightedPolicyKeys,
  transferTick = 0,
  onIssuePolicies,
  onDeletePolicy,
}: MicroSegPolicyListProps) {
  const prefersReducedMotion = useReducedMotion();
  const [adding, setAdding] = useState(false);
  const [targetKey, setTargetKey] = useState('');
  const [source, setSource] = useState('');
  const [action, setAction] = useState<MicroSegPolicyInput['action']>('allow');
  const [sourceError, setSourceError] = useState('');
  const [pendingPolicy, setPendingPolicy] = useState<MicroSegPolicyInput | null>(null);
  const [pendingDeletion, setPendingDeletion] = useState<MicroSegPolicy | null>(null);
  const [notice, setNotice] = useState<{ text: string; success: boolean } | null>(null);

  const sectionRef = useRef<HTMLElement>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const deleteTriggerRef = useRef<HTMLButtonElement | null>(null);

  const availablePorts = useMemo(() => {
    const allPorts = targets.flatMap((target) =>
      target.ports.map((port) => ({ target, port, key: `${target.assetId}:${port.id}` }))
    );
    if (mode === 'single-port') {
      const scopedSet = scopedPortIds?.length ? new Set(scopedPortIds) : null;
      const singleMatches = allPorts.filter(({ port }) =>
        scopedSet ? scopedSet.has(port.id) : port.convergenceEligible !== false
      );
      if (singleMatches.length > 0) return singleMatches;
    }
    return allPorts;
  }, [mode, scopedPortIds, targets]);

  const selectedPort = availablePorts.find((item) => item.key === targetKey) ?? availablePorts[0];
  const showPortSelector = mode !== 'single-port';
  const pendingTarget = targets.find((target) => target.assetId === pendingPolicy?.assetId);

  useEffect(() => {
    if (pendingPolicy || pendingDeletion) {
      sectionRef.current?.querySelector<HTMLElement>('[data-policy-confirmation]')?.focus();
    } else if (adding) {
      sectionRef.current?.querySelector<HTMLInputElement>('form input')?.focus();
    }
  }, [adding, pendingDeletion, pendingPolicy]);

  function reviewPolicy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedPort) return;
    const sourceIp = normalizePolicySource(source);
    if (!sourceIp) {
      setSourceError('请输入有效的单个 IP（如 10.24.8.15）、CIDR（如 10.24.0.0/24）或 all');
      return;
    }

    const policy: MicroSegPolicyInput = {
      assetId: selectedPort.target.assetId,
      portId: selectedPort.port.id,
      sourceIp,
      destinationPort: selectedPort.port.port,
      protocol: selectedPort.port.protocol,
      action,
      direction: 'inbound',
    };
    const method = selectedPort.target.agentInstalled ? 'agent-microseg' : 'bypass-policy';
    if (
      policies.some(
        (existing) =>
          (existing.method ?? 'agent-microseg') === method &&
          microSegPolicyKey(existing) === microSegPolicyKey(policy)
      )
    ) {
      setSourceError('此端口已存在相同入站策略');
      return;
    }
    setSourceError('');
    setPendingPolicy(policy);
  }

  function confirmDispatch() {
    if (!pendingPolicy) return;
    const issued = onIssuePolicies([pendingPolicy]);
    setPendingPolicy(null);
    setAdding(false);
    setSource('');
    setNotice({
      text: issued > 0 ? `已手动下发 ${issued} 条入站策略` : '策略已存在，无新增策略',
      success: issued > 0,
    });
    headingRef.current?.focus();
  }

  function confirmDelete() {
    if (!pendingDeletion || isDefaultBlacklistRule(pendingDeletion)) return;
    onDeletePolicy(pendingDeletion.id);
    setPendingDeletion(null);
    setNotice({ text: '已删除 1 条入站策略', success: true });
    headingRef.current?.focus();
  }

  return (
    <section ref={sectionRef} aria-label="策略列表" className="@container space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-1">
          <h3 ref={headingRef} tabIndex={-1} className="text-sm font-semibold text-slate-900 outline-none dark:text-white">
            策略列表
          </h3>
          <span className="font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400">
            {policies.length} 条规则
          </span>
          <span className="text-[11px] text-slate-400 dark:text-slate-500">·</span>
          <span className="text-[11px] text-slate-500 dark:text-slate-400">
            默认仅控制入站方向，不控制出站流量
          </span>
        </div>

        {selectedPort && (
          <AegisButton
            variant={adding ? 'outline' : 'primary'}
            size="table"
            disabled={Boolean(pendingDeletion)}
            leftIcon={<Plus className="size-3.5" />}
            onClick={() => {
              setNotice(null);
              if (adding) {
                setAdding(false);
                setPendingPolicy(null);
                setSourceError('');
              } else {
                setAdding(true);
              }
            }}
          >
            {adding ? '收起手动下发' : '手动下发'}
          </AegisButton>
        )}
      </div>

      {notice && (
        <p
          role="status"
          className={`flex items-center gap-1.5 rounded-xl border px-3 py-2 text-xs font-medium ${
            notice.success
              ? 'border-emerald-200/80 bg-emerald-50/70 text-emerald-700 dark:border-emerald-500/25 dark:bg-emerald-500/10 dark:text-emerald-300'
              : 'border-slate-200 bg-slate-50 text-slate-600 dark:border-white/10 dark:bg-white/[0.04] dark:text-slate-300'
          }`}
        >
          {notice.success && <CircleCheck className="size-3.5 shrink-0" aria-hidden="true" />}
          {notice.text}
        </p>
      )}

      {/* 手动下发表单 */}
      {adding && !pendingPolicy && selectedPort && (
        <motion.form
          aria-label="手动下发策略"
          initial={prefersReducedMotion ? false : { opacity: 0, y: -6 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
          onSubmit={reviewPolicy}
          className="overflow-hidden rounded-2xl border border-slate-200/90 bg-white/95 shadow-xs dark:border-white/12 dark:bg-slate-900/75"
        >
          {/* 表单头部：标题与目标上下文 */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/75 bg-slate-50/80 px-4 py-2.5 dark:border-white/[0.08] dark:bg-white/[0.03]">
            <span className="text-xs font-semibold text-slate-900 dark:text-white">
              新增入站策略
            </span>
            <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
              {!showPortSelector && (
                <>
                  <span className="font-mono font-medium tabular-nums text-slate-700 dark:text-slate-200">
                    {selectedPort.target.ip}:{selectedPort.port.port}
                  </span>
                  <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                  <span>{selectedPort.port.protocol}</span>
                  <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">·</span>
                </>
              )}
              <span>入站（{selectedPort.target.agentInstalled ? 'Agent 微隔离' : '旁路策略'}）</span>
            </div>
          </div>

          {/* 表单主体 */}
          <div className="space-y-4 p-4">
            <div className={showPortSelector ? 'grid items-start gap-4 @min-[460px]:grid-cols-2' : 'space-y-2'}>
              <div>
                <AegisInput
                  label="源 IP（单个 IP / CIDR / all）"
                  placeholder="例如 10.24.8.15、10.24.0.0/24 或 all"
                  value={source}
                  autoComplete="off"
                  spellCheck={false}
                  className="font-mono"
                  onChange={(event) => {
                    setSource(event.target.value);
                    setSourceError('');
                  }}
                  onClear={() => {
                    setSource('');
                    setSourceError('');
                  }}
                  status={sourceError ? 'error' : 'default'}
                  helperText={sourceError || undefined}
                />
                <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px] text-slate-500 dark:text-slate-400">
                  <span className="shrink-0">快捷填充：</span>
                  {['all', '10.24.0.0/16', '172.16.0.0/24'].map((preset) => {
                    const isActive = source.trim().toLowerCase() === preset;
                    return (
                      <button
                        key={preset}
                        type="button"
                        onClick={() => {
                          setSource(preset);
                          setSourceError('');
                        }}
                        className={`rounded-md border px-2 py-0.5 font-mono text-[10.5px] transition-colors whitespace-nowrap ${
                          isActive
                            ? 'border-violet-400 bg-violet-50 text-violet-700 dark:border-violet-400/60 dark:bg-violet-500/15 dark:text-violet-300'
                            : 'border-slate-200/90 bg-slate-50 text-slate-600 hover:border-violet-400 hover:bg-white hover:text-violet-700 dark:border-white/12 dark:bg-white/[0.04] dark:text-slate-300 dark:hover:border-violet-400/50'
                        }`}
                      >
                        {preset}
                      </button>
                    );
                  })}
                </div>
              </div>

              {showPortSelector && (
                <AegisSelect
                  label="目的端口"
                  variant={availablePorts.length > 8 ? 'searchable' : 'standard'}
                  options={availablePorts.map(({ target, port, key }) => ({
                    value: key,
                    label: targets.length > 1 ? `${target.ip}:${port.port} · ${port.protocol}` : `:${port.port} · ${port.protocol}`,
                  }))}
                  value={selectedPort.key}
                  onChange={(value: string) => {
                    setTargetKey(value);
                    setSourceError('');
                  }}
                />
              )}
            </div>

            {/* 策略类型选择 */}
            <div className="space-y-1.5">
              <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                策略类型
              </span>
              <div role="radiogroup" aria-label="策略类型" className="grid grid-cols-2 gap-2.5">
                {POLICY_TYPES.map((option) => {
                  const selected = action === option.value;
                  const isAllow = option.value === 'allow';
                  return (
                    <button
                      key={option.value}
                      type="button"
                      role="radio"
                      aria-checked={selected}
                      onClick={() => {
                        setAction(option.value);
                        setSourceError('');
                      }}
                      className={`flex items-center justify-between gap-2 rounded-xl border px-3 py-2 text-left transition-all focus-visible:outline-2 focus-visible:outline-violet-500 ${
                        selected
                          ? isAllow
                            ? 'border-emerald-500/75 bg-emerald-50/75 text-emerald-900 ring-1 ring-emerald-500/20 dark:border-emerald-400/60 dark:bg-emerald-500/12 dark:text-emerald-100'
                            : 'border-rose-500/75 bg-rose-50/75 text-rose-900 ring-1 ring-rose-500/20 dark:border-rose-400/60 dark:bg-rose-500/12 dark:text-rose-100'
                          : 'border-slate-200/90 bg-slate-50/60 text-slate-700 hover:border-slate-300 hover:bg-white dark:border-white/10 dark:bg-white/[0.025] dark:text-slate-300 dark:hover:border-white/20'
                      }`}
                    >
                      <div className="flex min-w-0 items-center gap-2">
                        <span
                          aria-hidden="true"
                          className={`flex size-3.5 shrink-0 items-center justify-center rounded-full border transition-colors ${
                            selected
                              ? isAllow
                                ? 'border-emerald-600 bg-emerald-600 dark:border-emerald-400 dark:bg-emerald-500'
                                : 'border-rose-600 bg-rose-600 dark:border-rose-400 dark:bg-rose-500'
                              : 'border-slate-300 bg-white dark:border-white/25 dark:bg-slate-800'
                          }`}
                        >
                          {selected && <span className="size-1.5 rounded-full bg-white" />}
                        </span>
                        <span className="truncate text-xs font-medium">{option.label}</span>
                      </div>
                      <span
                        className={`shrink-0 font-mono text-[10px] font-semibold ${
                          selected
                            ? isAllow
                              ? 'text-emerald-700 dark:text-emerald-300'
                              : 'text-rose-700 dark:text-rose-300'
                            : 'text-slate-400 dark:text-slate-500'
                        }`}
                      >
                        {isAllow ? 'ALLOW' : 'DENY'}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>

          {/* 表单底部操作栏 */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-200/75 bg-slate-50/60 px-4 py-2.5 dark:border-white/[0.08] dark:bg-white/[0.02]">
            <span className="text-[11px] text-slate-500 dark:text-slate-400">
              默认仅控制入站方向，不限制出站流量
            </span>
            <div className="ml-auto flex items-center gap-2 shrink-0">
              <AegisButton
                variant="outline"
                size="table"
                onClick={() => {
                  setAdding(false);
                  setSourceError('');
                  headingRef.current?.focus();
                }}
              >
                取消
              </AegisButton>
              <AegisButton type="submit" size="table">
                生成策略预览
              </AegisButton>
            </div>
          </div>
        </motion.form>
      )}

      {/* 手动下发终端预览确认 */}
      {pendingPolicy && (
        <div
          aria-label="确认手动下发"
          className="space-y-3 rounded-2xl border border-violet-200 bg-violet-50/45 p-4 dark:border-violet-400/25 dark:bg-violet-500/[0.06]"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h4 data-policy-confirmation tabIndex={-1} className="flex items-center gap-1.5 text-xs font-semibold text-slate-900 outline-none dark:text-white">
              <ShieldCheck className="size-4 text-violet-600 dark:text-violet-400" aria-hidden="true" />
              确认手动下发入站策略
            </h4>
            <PolicyAction action={pendingPolicy.action} />
          </div>

          {/* 保留终端代码预览样式 */}
          <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950 text-slate-100">
            <div className="flex items-center justify-between border-b border-white/10 px-3 py-1.5 text-[11px] text-slate-400">
              <span className="flex items-center gap-1.5">
                <Terminal className="size-3.5 text-violet-400" aria-hidden="true" />
                策略预览
              </span>
              <span className="font-mono">
                入站 · {pendingTarget?.agentInstalled ? 'Agent 微隔离' : '旁路策略'}
              </span>
            </div>
            <div className="px-3.5 py-2.5 font-mono text-xs leading-relaxed">
              <div className="flex flex-wrap items-baseline gap-x-2.5 text-slate-200">
                <span className={`font-semibold ${pendingPolicy.action === 'allow' ? 'text-emerald-300' : 'text-rose-300'}`}>
                  {pendingPolicy.action === 'allow' ? 'ALLOW' : 'DENY'}
                </span>
                <span>
                  {pendingPolicy.sourceIp} → {pendingTarget?.ip}:{pendingPolicy.destinationPort}
                </span>
                <span className="text-slate-400">{pendingPolicy.protocol} INBOUND</span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-end gap-2">
            <AegisButton variant="outline" size="table" onClick={() => setPendingPolicy(null)}>
              返回修改
            </AegisButton>
            <AegisButton size="table" leftIcon={<Send className="size-3" />} onClick={confirmDispatch}>
              确认下发
            </AegisButton>
          </div>
        </div>
      )}

      {/* 策略表格 */}
      {policies.length > 0 ? (
        <div className="overflow-hidden rounded-2xl border border-slate-200/90 bg-white dark:border-white/10 dark:bg-white/[0.02]">
          <table
            role="table"
            aria-label="已下发入站策略"
            className="block w-full table-fixed border-separate border-spacing-0 text-left text-xs @min-[480px]:table"
          >
            <thead
              role="rowgroup"
              className="sr-only bg-slate-50/90 text-slate-500 dark:bg-white/[0.04] dark:text-slate-400 @min-[480px]:not-sr-only @min-[480px]:table-header-group"
            >
              <tr role="row">
                {POLICY_COLUMNS.map(([heading, width]) => (
                  <th
                    key={heading}
                    role="columnheader"
                    scope="col"
                    className={`whitespace-nowrap border-b border-slate-200/80 px-3 py-2.5 font-medium dark:border-white/[0.08] ${width}`}
                  >
                    {heading}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody
              role="rowgroup"
              className="block divide-y divide-slate-200/80 dark:divide-white/[0.07] @min-[480px]:table-row-group @min-[480px]:divide-y-0"
            >
              {policies.map((policy, idx) => {
                const isDeleting = pendingDeletion?.id === policy.id;
                const isLockedBlacklist = isDefaultBlacklistRule(policy);
                const isNewlyIssued = Boolean(highlightedPolicyKeys?.has(microSegPolicyKey(policy)));
                const assetIp = targets.length > 1 ? targets.find((target) => target.assetId === policy.assetId)?.ip : undefined;

                return (
                  <Fragment key={policy.id}>
                    <motion.tr
                      key={`${policy.id}-${isNewlyIssued ? transferTick : 0}`}
                      role="row"
                      initial={
                        isNewlyIssued && transferTick > 0 && !prefersReducedMotion
                          ? { opacity: 0, x: -20 }
                          : false
                      }
                      animate={{ opacity: 1, x: 0 }}
                      transition={{
                        duration: prefersReducedMotion ? 0 : 0.34,
                        delay: isNewlyIssued && transferTick > 0 && !prefersReducedMotion ? Math.min(idx * 0.04, 0.28) : 0,
                        ease: [0.22, 1, 0.36, 1],
                      }}
                      className={`grid grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto] items-center gap-x-2 gap-y-1 px-3 py-2.5 text-slate-700 transition-colors dark:text-slate-200 @min-[480px]:table-row @min-[480px]:[&>td]:border-t @min-[480px]:[&>td]:border-slate-200/70 dark:@min-[480px]:[&>td]:border-white/[0.07] ${
                        isDeleting
                          ? 'bg-rose-50/60 dark:bg-rose-500/[0.08]'
                          : isNewlyIssued
                          ? 'bg-emerald-50/65 dark:bg-emerald-500/[0.08]'
                          : isLockedBlacklist
                          ? 'bg-rose-50/30 dark:bg-rose-500/[0.03]'
                          : 'hover:bg-slate-50/80 dark:hover:bg-white/[0.025]'
                      }`}
                    >
                      <td
                        role="cell"
                        className="col-span-2 col-start-1 row-start-1 min-w-0 wrap-anywhere font-mono font-medium text-slate-900 dark:text-slate-100 @min-[480px]:px-3 @min-[480px]:py-2.5"
                      >
                        <span className="inline-flex flex-wrap items-center gap-1.5">
                          <span>{policy.sourceIp}</span>
                          {isLockedBlacklist && (
                            <span className="rounded bg-rose-500/12 px-1.5 py-0.5 font-sans text-[10px] font-medium text-rose-700 dark:text-rose-300">
                              默认黑名单
                            </span>
                          )}
                          {isNewlyIssued && (
                            <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-sans text-[10px] font-semibold text-emerald-700 dark:text-emerald-300">
                              新下发
                            </span>
                          )}
                        </span>
                      </td>
                      <td
                        role="cell"
                        className="col-start-1 row-start-2 min-w-0 wrap-anywhere font-mono tabular-nums @min-[480px]:px-3 @min-[480px]:py-2.5"
                      >
                        {assetIp && <span className="block text-[11px] text-slate-500 dark:text-slate-400">{assetIp}</span>}
                        <span className="font-sans text-[11px] text-slate-500 dark:text-slate-400 @min-[480px]:hidden" aria-hidden="true">
                          端口{' '}
                        </span>
                        {policy.destinationPort}
                      </td>
                      <td
                        role="cell"
                        className="col-start-2 row-start-2 min-w-0 wrap-anywhere @min-[480px]:px-3 @min-[480px]:py-2.5"
                      >
                        {policy.protocol}
                      </td>
                      <td role="cell" className="col-start-3 row-start-1 justify-self-end @min-[480px]:px-3 @min-[480px]:py-2.5">
                        <PolicyAction action={policy.action} />
                      </td>
                      <td
                        role="cell"
                        className="col-start-1 row-start-3 text-[11px] text-slate-500 dark:text-slate-400 @min-[480px]:px-3 @min-[480px]:py-2.5 @min-[480px]:text-xs"
                      >
                        <span>入站</span>
                        {policy.method === 'bypass-policy' && (
                          <span className="ml-1.5 text-[11px] text-slate-400 dark:text-slate-500">· 旁路</span>
                        )}
                      </td>
                      <td
                        role="cell"
                        className="col-start-3 row-start-2 row-span-2 justify-self-end text-right @min-[480px]:px-3 @min-[480px]:py-2.5"
                      >
                        {isLockedBlacklist ? (
                          <span
                            title="默认 all 黑名单规则，不可删除"
                            aria-label="默认 all 黑名单规则，不可删除"
                            className="inline-flex size-7 items-center justify-center rounded-lg text-slate-400 dark:text-slate-500"
                          >
                            <Lock className="size-3.5" aria-hidden="true" />
                          </span>
                        ) : (
                          <button
                            type="button"
                            aria-label={`删除 ${policy.sourceIp} 到端口 ${policy.destinationPort} 的策略`}
                            aria-expanded={isDeleting}
                            title="删除策略"
                            disabled={adding}
                            onClick={(event) => {
                              deleteTriggerRef.current = event.currentTarget;
                              setNotice(null);
                              setPendingDeletion(isDeleting ? null : policy);
                            }}
                            className="inline-flex size-7 items-center justify-center rounded-lg text-slate-500 transition-colors hover:bg-rose-50 hover:text-rose-700 focus-visible:outline-2 focus-visible:outline-violet-500 disabled:opacity-40 aria-expanded:bg-rose-50 aria-expanded:text-rose-700 dark:text-slate-400 dark:hover:bg-rose-500/12 dark:hover:text-rose-300 dark:aria-expanded:bg-rose-500/12 dark:aria-expanded:text-rose-300"
                          >
                            <Trash2 className="size-3.5" aria-hidden="true" />
                          </button>
                        )}
                      </td>
                    </motion.tr>
                    {isDeleting && !isLockedBlacklist && (
                      <tr role="row" className="block bg-rose-50/55 dark:bg-rose-500/[0.06] @min-[480px]:table-row">
                        <td
                          role="cell"
                          colSpan={POLICY_COLUMNS.length}
                          className="block px-3 pb-2.5 pt-1 @min-[480px]:table-cell"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-rose-200/70 pt-2 dark:border-rose-400/15">
                            <p data-policy-confirmation tabIndex={-1} className="text-xs font-medium text-rose-700 outline-none dark:text-rose-300">
                              确认删除这条入站策略？（删除后若无兜底拒绝规则，端口暴露面将重新打开）
                            </p>
                            <div className="ml-auto flex gap-2">
                              <AegisButton
                                variant="text"
                                size="table"
                                onClick={() => {
                                  setPendingDeletion(null);
                                  deleteTriggerRef.current?.focus();
                                }}
                              >
                                取消
                              </AegisButton>
                              <AegisButton variant="danger" size="table" onClick={confirmDelete}>
                                确认删除
                              </AegisButton>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="rounded-2xl border border-dashed border-slate-200 p-6 text-center text-xs text-slate-500 dark:border-white/10 dark:text-slate-400">
          暂无已下发的入站策略，可通过「访问关系」收敛生成或点击上方「手动下发」添加。
        </p>
      )}
    </section>
  );
}
