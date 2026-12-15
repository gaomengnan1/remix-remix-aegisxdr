import React, { useEffect, useMemo, useState } from 'react';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import {
  CheckCircle2,
  Clock3,
  MessageSquareText,
  Plus,
  RefreshCw,
  Search,
  Sparkles,
  X,
} from 'lucide-react';
import { useThreatEngine } from '../../../context/ThreatEngineContext';
import {
  RuleAction,
  VendorFeedbackRecord,
  VendorFeedbackStatus,
} from '../../../data/threatModuleData';
import {
  AegisButton,
  AegisDrawer,
  AegisEmptyState,
  AegisFilterTabs,
  AegisInput,
  AegisModal,
  AegisRadioGroup,
  AegisSimpleFilterBar,
  AegisTextarea,
} from '../../ui';

const FEEDBACK_STATUS_META: Record<
  VendorFeedbackStatus,
  { label: string; className: string; chipClass: string }
> = {
  pending_feedback: {
    label: '待反馈',
    className: 'text-slate-500 dark:text-slate-400',
    chipClass:
      'bg-slate-100 text-slate-600 dark:bg-white/[0.06] dark:text-slate-300 border-slate-200/80 dark:border-white/10',
  },
  submitted: {
    label: '已反馈',
    className: 'text-amber-600 dark:text-amber-400 font-medium',
    chipClass:
      'bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/20 dark:border-amber-400/25',
  },
  supplemented: {
    label: '已补充（待导入）',
    className: 'text-violet-600 dark:text-violet-400 font-semibold',
    chipClass:
      'bg-violet-500/12 text-violet-700 dark:text-violet-300 border-violet-500/25 dark:border-violet-400/30',
  },
  completed: {
    label: '已完成',
    className: 'text-emerald-600 dark:text-emerald-400 font-medium',
    chipClass:
      'bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-500/20 dark:border-emerald-400/25',
  },
};

export interface VendorFeedbackPrefill {
  vulnName: string;
  cve: string;
  scope?: string;
  description?: string;
}

export interface VendorFeedbackPanelProps {
  open: boolean;
  onClose: () => void;
  /** 外部预填并展开本页「提交反馈」区域（如待处置无 POC） */
  submitPrefill?: VendorFeedbackPrefill | null;
  onSubmitPrefillConsumed?: () => void;
  /** 确认提交后回调（可用于保持抽屉打开等） */
  onAfterSubmit?: () => void;
}

type StatusFilter = 'all' | VendorFeedbackStatus;

export function VendorFeedbackPanel({
  open,
  onClose,
  submitPrefill = null,
  onSubmitPrefillConsumed,
  onAfterSubmit,
}: VendorFeedbackPanelProps) {
  const prefersReducedMotion = useReducedMotion();
  const { vendorFeedbacks, submitVendorFeedback, importSupplementedRule } = useThreatEngine();

  const [composeOpen, setComposeOpen] = useState(false);
  const [submitSuccess, setSubmitSuccess] = useState(false);
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [keyword, setKeyword] = useState('');
  const [fbVulnName, setFbVulnName] = useState('');
  const [fbCve, setFbCve] = useState('');
  const [fbScope, setFbScope] = useState('');
  const [fbDesc, setFbDesc] = useState('');
  const [importModalFb, setImportModalFb] = useState<VendorFeedbackRecord | null>(null);
  const [importAction, setImportAction] = useState<RuleAction>('ALERT');
  const [highlightId, setHighlightId] = useState<string | null>(null);

  const counts = useMemo(() => {
    const base = {
      all: vendorFeedbacks.length,
      pending_feedback: 0,
      submitted: 0,
      supplemented: 0,
      completed: 0,
    };
    for (const item of vendorFeedbacks) {
      base[item.status] += 1;
    }
    return base;
  }, [vendorFeedbacks]);

  const filteredFeedbacks = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    return vendorFeedbacks.filter((f) => {
      if (statusFilter !== 'all' && f.status !== statusFilter) return false;
      if (!q) return true;
      return (
        f.vulnName.toLowerCase().includes(q) ||
        f.cve.toLowerCase().includes(q) ||
        f.description.toLowerCase().includes(q) ||
        f.scope.toLowerCase().includes(q) ||
        f.reporter.toLowerCase().includes(q)
      );
    });
  }, [vendorFeedbacks, statusFilter, keyword]);

  const openCompose = (prefill?: VendorFeedbackPrefill | null) => {
    setFbVulnName(prefill?.vulnName ?? '');
    setFbCve(prefill?.cve ?? '');
    setFbScope(prefill?.scope ?? '');
    setFbDesc(prefill?.description ?? '');
    setSubmitSuccess(false);
    setComposeOpen(true);
  };

  const closeCompose = () => {
    setComposeOpen(false);
    setSubmitSuccess(false);
  };

  useEffect(() => {
    if (!submitPrefill) return;
    openCompose(submitPrefill);
    onSubmitPrefillConsumed?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [submitPrefill]);

  useEffect(() => {
    if (!open) {
      setComposeOpen(false);
      setSubmitSuccess(false);
      setImportModalFb(null);
      setHighlightId(null);
    }
  }, [open]);

  useEffect(() => {
    if (!highlightId) return;
    const timer = window.setTimeout(() => setHighlightId(null), 2200);
    return () => window.clearTimeout(timer);
  }, [highlightId]);

  const handleSubmitFeedback = () => {
    if (!fbVulnName.trim() || !fbCve.trim() || !fbDesc.trim() || submitSuccess) return;

    const submittedCve = fbCve.trim();
    submitVendorFeedback({
      type: 'missing_rule',
      vulnName: fbVulnName.trim(),
      cve: submittedCve,
      scope: fbScope.trim() || '待补充影响范围',
      description: fbDesc.trim(),
    });

    setSubmitSuccess(true);
    setStatusFilter('submitted');
    setKeyword('');
    setHighlightId(`pending:${submittedCve}`);
    onAfterSubmit?.();

    window.setTimeout(() => {
      setComposeOpen(false);
      setSubmitSuccess(false);
      setFbVulnName('');
      setFbCve('');
      setFbScope('');
      setFbDesc('');
    }, prefersReducedMotion ? 0 : 520);
  };

  // 提交后用 CVE 高亮最新一条（因 submit 后 id 由 context 生成）
  useEffect(() => {
    if (!highlightId?.startsWith('pending:')) return;
    const cve = highlightId.slice('pending:'.length);
    const matched = vendorFeedbacks.find((f) => f.cve === cve && f.status === 'submitted');
    if (matched) setHighlightId(matched.id);
  }, [vendorFeedbacks, highlightId]);

  const canSubmit = Boolean(fbVulnName.trim() && fbCve.trim() && fbDesc.trim());

  const panelTransition = prefersReducedMotion
    ? { duration: 0 }
    : { duration: 0.32, ease: [0.22, 1, 0.36, 1] as const };

  return (
    <>
      <AegisDrawer
        open={open}
        onClose={onClose}
        size="xl"
        title="厂商反馈与规则补充"
        subtitle={`共 ${vendorFeedbacks.length} 条 · ${counts.supplemented} 条待导入 · 支持无规则申请、误报反馈与一键导入`}
        headerExtra={
          <AegisButton
            variant={composeOpen ? 'default' : 'primary'}
            leftIcon={
              composeOpen ? <X className="w-3.5 h-3.5" /> : <Plus className="w-3.5 h-3.5" />
            }
            onClick={() => (composeOpen ? closeCompose() : openCompose())}
          >
            {composeOpen ? '收起' : '提交反馈'}
          </AegisButton>
        }
      >
        <div className="flex flex-col gap-4">
          <AnimatePresence initial={false}>
            {composeOpen && (
              <motion.section
                key="compose-panel"
                initial={
                  prefersReducedMotion
                    ? false
                    : { opacity: 0, height: 0, y: -8, marginBottom: 0 }
                }
                animate={{ opacity: 1, height: 'auto', y: 0, marginBottom: 0 }}
                exit={
                  prefersReducedMotion
                    ? undefined
                    : { opacity: 0, height: 0, y: -6, marginBottom: 0 }
                }
                transition={panelTransition}
                className="overflow-hidden shrink-0"
              >
                <div
                  className={`rounded-2xl border px-4 py-4 space-y-3.5 transition-colors duration-300 ${
                    submitSuccess
                      ? 'border-emerald-500/30 bg-emerald-500/[0.07] dark:bg-emerald-500/[0.1]'
                      : 'border-violet-500/25 bg-violet-500/[0.05] dark:bg-violet-500/[0.08]'
                  }`}
                >
                  <AnimatePresence mode="wait" initial={false}>
                    {submitSuccess ? (
                      <motion.div
                        key="success"
                        initial={prefersReducedMotion ? false : { opacity: 0, scale: 0.97 }}
                        animate={{ opacity: 1, scale: 1 }}
                        exit={prefersReducedMotion ? undefined : { opacity: 0 }}
                        transition={{ duration: prefersReducedMotion ? 0 : 0.22 }}
                        className="flex items-center gap-3 py-2"
                      >
                        <span className="inline-flex h-9 w-9 items-center justify-center rounded-full bg-emerald-500/15 text-emerald-600 dark:text-emerald-300">
                          <CheckCircle2 className="w-5 h-5" />
                        </span>
                        <div className="min-w-0">
                          <p className="text-[13.5px] font-semibold text-emerald-800 dark:text-emerald-200">
                            反馈已提交
                          </p>
                          <p className="text-[12px] text-emerald-700/80 dark:text-emerald-300/80 mt-0.5">
                            已写入列表「已反馈」筛选，可继续追踪厂商回复与规则导入进度
                          </p>
                        </div>
                      </motion.div>
                    ) : (
                      <motion.div
                        key="form"
                        initial={prefersReducedMotion ? false : { opacity: 0, y: 6 }}
                        animate={{ opacity: 1, y: 0 }}
                        exit={prefersReducedMotion ? undefined : { opacity: 0, y: -4 }}
                        transition={{ duration: prefersReducedMotion ? 0 : 0.22 }}
                        className="space-y-3.5"
                      >
                        <div className="flex flex-wrap items-start justify-between gap-2">
                          <div className="min-w-0">
                            <h3 className="text-[13.5px] font-semibold text-slate-900 dark:text-slate-100">
                              通知厂商补充检测规则
                            </h3>
                            <p className="text-[11.5px] text-slate-500 dark:text-slate-400 mt-0.5">
                              针对暂无 POC / 无关联威胁检测规则的关键漏洞提交补充申请
                            </p>
                          </div>
                        </div>

                        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                          <AegisInput
                            label="关联漏洞名称"
                            required
                            placeholder="例如：Citrix NetScaler 内存溢出漏洞"
                            value={fbVulnName}
                            onChange={(e) => setFbVulnName(e.target.value)}
                          />
                          <AegisInput
                            label="CVE / 漏洞编号"
                            required
                            placeholder="例如：CVE-2025-5777"
                            value={fbCve}
                            onChange={(e) => setFbCve(e.target.value)}
                          />
                        </div>
                        <AegisInput
                          label="影响资产范围"
                          placeholder="例如：公网接入网关 3 台 / 10.20.1.12:443"
                          value={fbScope}
                          onChange={(e) => setFbScope(e.target.value)}
                        />
                        <AegisTextarea
                          label="补充说明"
                          required
                          rows={4}
                          placeholder="请填写漏洞背景、部署位置、无 POC 原因及期望补充的检测特征说明..."
                          value={fbDesc}
                          onChange={(e) => setFbDesc(e.target.value)}
                        />
                        <div className="flex flex-wrap items-center justify-end gap-2.5 pt-0.5">
                          <AegisButton variant="default" onClick={closeCompose}>
                            取消
                          </AegisButton>
                          <AegisButton
                            variant="primary"
                            disabled={!canSubmit}
                            onClick={handleSubmitFeedback}
                          >
                            确认反馈
                          </AegisButton>
                        </div>
                      </motion.div>
                    )}
                  </AnimatePresence>
                </div>
              </motion.section>
            )}
          </AnimatePresence>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 shrink-0">
            {[
              {
                key: 'all' as const,
                label: '全部反馈',
                value: counts.all,
                icon: MessageSquareText,
                tone: 'text-slate-700 dark:text-slate-200',
              },
              {
                key: 'submitted' as const,
                label: '待厂商回复',
                value: counts.submitted,
                icon: Clock3,
                tone: 'text-amber-700 dark:text-amber-300',
              },
              {
                key: 'supplemented' as const,
                label: '待导入规则',
                value: counts.supplemented,
                icon: Sparkles,
                tone: 'text-violet-700 dark:text-violet-300',
              },
              {
                key: 'completed' as const,
                label: '已完成',
                value: counts.completed,
                icon: CheckCircle2,
                tone: 'text-emerald-700 dark:text-emerald-300',
              },
            ].map((item) => {
              const Icon = item.icon;
              const active = statusFilter === item.key;
              return (
                <button
                  key={item.key}
                  type="button"
                  onClick={() => setStatusFilter(item.key)}
                  className={`rounded-2xl border px-3.5 py-3 text-left transition-all cursor-pointer ${
                    active
                      ? 'border-violet-500/35 bg-violet-500/[0.08] shadow-[0_1px_2px_rgba(109,40,217,0.08)]'
                      : 'border-slate-200/80 dark:border-white/[0.08] bg-white/70 dark:bg-white/[0.03] hover:border-violet-400/30 hover:bg-white dark:hover:bg-white/[0.05]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] text-slate-500 dark:text-slate-400">
                      {item.label}
                    </span>
                    <Icon className={`w-3.5 h-3.5 ${item.tone}`} />
                  </div>
                  <p className={`mt-1.5 text-xl font-semibold tabular-nums font-mono ${item.tone}`}>
                    {item.value}
                  </p>
                </button>
              );
            })}
          </div>

          <AegisSimpleFilterBar
            countText={
              keyword.trim() || statusFilter !== 'all'
                ? `命中 ${filteredFeedbacks.length} / ${counts.all}`
                : `共 ${filteredFeedbacks.length} 条`
            }
            hasActiveFilters={Boolean(keyword.trim()) || statusFilter !== 'all'}
            onReset={() => {
              setKeyword('');
              setStatusFilter('all');
            }}
          >
            <AegisFilterTabs
              value={statusFilter}
              onChange={(v) => setStatusFilter(v as StatusFilter)}
              ariaLabel="厂商反馈状态筛选"
              items={[
                { id: 'all', label: '全部', count: counts.all },
                { id: 'submitted', label: '已反馈', count: counts.submitted },
                { id: 'supplemented', label: '待导入', count: counts.supplemented },
                { id: 'completed', label: '已完成', count: counts.completed },
              ]}
            />
            <AegisInput
              prefixIcon={<Search className="w-3.5 h-3.5" />}
              placeholder="搜索 CVE / 漏洞名 / 反馈人..."
              value={keyword}
              onChange={(e) => setKeyword(e.target.value)}
              onClear={() => setKeyword('')}
              containerClassName="w-full sm:w-64"
            />
          </AegisSimpleFilterBar>

          <div className="rounded-2xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/70 dark:bg-white/[0.03] px-3.5 py-2.5 text-[12px] text-slate-600 dark:text-slate-300 leading-relaxed shrink-0">
            无 POC / 无关联检测规则时可在此向厂商申请补充特征；厂商补充完成后，在列表中点击「导入并重新关联」即可写入检测规则库。
          </div>

          <div className="space-y-2.5">
            {filteredFeedbacks.length === 0 ? (
              <AegisEmptyState
                variant="glass"
                title="暂无匹配的厂商反馈"
                description="可调整筛选条件，或点击右上角「提交反馈」发起无规则漏洞补充申请。"
                actionLabel={keyword || statusFilter !== 'all' ? '清空筛选' : '提交反馈'}
                onAction={() => {
                  if (keyword || statusFilter !== 'all') {
                    setKeyword('');
                    setStatusFilter('all');
                  } else {
                    openCompose();
                  }
                }}
              />
            ) : (
              filteredFeedbacks.map((f) => {
                const statusMeta = FEEDBACK_STATUS_META[f.status];
                const highlighted = highlightId === f.id;
                return (
                  <motion.article
                    key={f.id}
                    layout={!prefersReducedMotion}
                    initial={false}
                    animate={
                      highlighted && !prefersReducedMotion
                        ? {
                            boxShadow: [
                              '0 0 0 0 rgba(139,92,246,0)',
                              '0 0 0 3px rgba(139,92,246,0.28)',
                              '0 0 0 0 rgba(139,92,246,0)',
                            ],
                          }
                        : undefined
                    }
                    transition={{ duration: 1.6, ease: 'easeOut' }}
                    className={`rounded-2xl border bg-white/90 dark:bg-[#172136]/75 backdrop-blur-xl px-4 py-3.5 shadow-[0_1px_2px_rgba(15,23,42,0.04)] transition-colors duration-500 ${
                      highlighted
                        ? 'border-violet-500/45 bg-violet-500/[0.06] dark:bg-violet-500/[0.1]'
                        : 'border-slate-200/85 dark:border-white/[0.08]'
                    }`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0 flex-1 space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <h3 className="text-[13.5px] font-semibold text-slate-900 dark:text-slate-100 truncate">
                            {f.vulnName}
                          </h3>
                          <span
                            className={`inline-flex items-center h-5 px-2 rounded-full border text-[11px] whitespace-nowrap ${statusMeta.chipClass}`}
                          >
                            {statusMeta.label}
                          </span>
                        </div>
                        <p className="text-[12px] text-slate-500 dark:text-slate-400">
                          <span className="font-mono text-violet-600 dark:text-violet-400">
                            {f.cve}
                          </span>
                          <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                          <span>
                            {f.type === 'missing_rule' ? '无关联规则补充' : '规则误报反馈'}
                          </span>
                          <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                          <span>
                            {f.reporter} · {f.createdAt.slice(5)}
                          </span>
                        </p>
                      </div>

                      {f.status === 'supplemented' && (
                        <AegisButton
                          variant="primary"
                          size="table"
                          leftIcon={<RefreshCw className="w-3.5 h-3.5" />}
                          onClick={() => {
                            setImportAction('ALERT');
                            setImportModalFb(f);
                          }}
                        >
                          导入并重新关联
                        </AegisButton>
                      )}
                    </div>

                    <div className="mt-3 grid grid-cols-1 sm:grid-cols-[1fr_auto] gap-3">
                      <div className="rounded-xl border border-slate-200/70 dark:border-white/[0.07] bg-slate-50/80 dark:bg-white/[0.03] px-3 py-2.5">
                        <p className="text-[12.5px] text-slate-700 dark:text-slate-200 leading-relaxed">
                          {f.description}
                        </p>
                        <p className="mt-1.5 text-[11.5px] text-slate-500 dark:text-slate-400">
                          影响范围：{f.scope}
                        </p>
                      </div>
                      <div className="sm:w-36 rounded-xl border border-slate-200/70 dark:border-white/[0.07] bg-white/70 dark:bg-white/[0.03] px-3 py-2.5 text-[11.5px] text-slate-500 dark:text-slate-400 space-y-1">
                        <div>
                          反馈编号
                          <p className="mt-0.5 font-mono text-slate-700 dark:text-slate-200">
                            {f.id}
                          </p>
                        </div>
                        {f.ruleName && (
                          <div>
                            关联规则
                            <p className="mt-0.5 text-slate-700 dark:text-slate-200 truncate">
                              {f.ruleName}
                            </p>
                          </div>
                        )}
                      </div>
                    </div>
                  </motion.article>
                );
              })
            )}
          </div>
        </div>
      </AegisDrawer>

      <AegisModal
        open={Boolean(importModalFb)}
        onClose={() => setImportModalFb(null)}
        size="standard"
        title="导入厂商补充规则并重新关联"
        subtitle={
          importModalFb ? `${importModalFb.cve} · ${importModalFb.vulnName}` : undefined
        }
        footer={
          <>
            <AegisButton variant="default" onClick={() => setImportModalFb(null)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              onClick={() => {
                if (importModalFb) {
                  importSupplementedRule(importModalFb.id, importAction);
                }
                setImportModalFb(null);
              }}
            >
              导入并生成检测规则
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <p className="text-[13px] text-slate-600 dark:text-slate-300 leading-relaxed">
            厂商已提供该关键漏洞对应的威胁检测规则。请选择初始规则动作（默认告警），导入后将自动完成原漏洞重新关联并写入规则库。
          </p>
          <AegisRadioGroup
            label="选择生成规则的初始动作"
            value={importAction}
            onChange={(val) => setImportAction(val as RuleAction)}
            options={[
              {
                value: 'ALERT',
                label: '告警（ALERT，默认）',
                description: '匹配后产生告警，不主动阻断',
              },
              {
                value: 'BLOCK',
                label: '拒绝（BLOCK）',
                description: '匹配后直接拦截流量',
              },
              {
                value: 'PASS',
                label: '允许（PASS）',
                description: '匹配后允许流量通过',
              },
            ]}
          />
        </div>
      </AegisModal>
    </>
  );
}
