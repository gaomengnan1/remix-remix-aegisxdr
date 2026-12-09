import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle,
  BookOpenCheck,
  Check,
  RefreshCw,
  Sparkles,
} from 'lucide-react';

export interface DispositionAdviceContext {
  scenario: 'exploit' | 'scan' | 'block_log';
  srcIp: string;
  srcPort?: number;
  srcHost?: string;
  srcHasAgent?: boolean;
  dstIp?: string;
  dstPort?: number;
  dstHost?: string;
  vulnName?: string;
  cve?: string;
  severity?: string;
  ruleId?: string;
  ruleName?: string;
  ruleAction?: string;
  blockResult?: string;
  hitCount?: number;
  payloadSnippet?: string;
  targetSummary?: string;
  scanMode?: string;
  policyName?: string;
  blockAction?: string;
  blockReason?: string;
  sensor?: string;
  destinationsCount?: number;
  destinationsPreview?: string[];
  whitelisted?: boolean;
}

export interface BackendRuleAdvice {
  ruleId: string;
  ruleName: string;
  priority: 'P0 紧急' | 'P1 高优' | 'P2 常规';
  recommendedActionId: string;
  recommendedActionLabel: string;
  matchedConditions: string[];
  steps: string[];
  autoPolicyPreview: string;
}

export interface AiDispositionAdvice {
  riskJudgment: string;
  falsePositiveRisk: string;
  recommendedActionId: string;
  recommendedActionLabel: string;
  confidence: string;
  analysisPoints: string[];
  remediationSteps: string[];
  businessImpactNote: string;
}

interface DispositionAdvicePanelProps {
  context: DispositionAdviceContext;
  /** 当前弹窗已选中的动作 ID（用于对比提示是否已采纳） */
  activeActionId?: string;
  /** 可选：点击「采纳建议」后联动切换弹窗中的处置方案或执行快捷操作 */
  onAdoptAction?: (actionId: string) => void;
  /** 哪些动作 ID 在当前弹窗中支持一键采纳 */
  adoptableActionIds?: string[];
  /** 布局方式：side-by-side（左右双栏）或 stacked（上下堆叠） */
  layout?: 'side-by-side' | 'stacked';
}

function getPriorityTextClass(priority: BackendRuleAdvice['priority']) {
  if (priority.startsWith('P0')) return 'text-rose-600 dark:text-rose-400';
  if (priority.startsWith('P1')) return 'text-amber-600 dark:text-amber-400';
  return 'text-sky-600 dark:text-sky-400';
}

function getFalsePositiveTextClass(level: string) {
  if (level.includes('高')) return 'text-amber-600 dark:text-amber-400';
  if (level.includes('中')) return 'text-sky-600 dark:text-sky-400';
  return 'text-emerald-600 dark:text-emerald-400';
}

export function DispositionAdvicePanel({
  context,
  activeActionId,
  onAdoptAction,
  adoptableActionIds,
  layout = 'side-by-side',
}: DispositionAdvicePanelProps) {
  const [ruleAdvice, setRuleAdvice] = useState<BackendRuleAdvice | null>(null);
  const [ruleLoading, setRuleLoading] = useState(true);
  const [ruleError, setRuleError] = useState<string | null>(null);

  const [aiAdvice, setAiAdvice] = useState<AiDispositionAdvice | null>(null);
  const [aiLoading, setAiLoading] = useState(true);
  const [aiError, setAiError] = useState<string | null>(null);

  const contextKey = useMemo(() => JSON.stringify(context), [context]);
  const abortRef = useRef<AbortController | null>(null);

  const fetchRuleAdvice = useCallback(
    async (signal?: AbortSignal) => {
      setRuleLoading(true);
      setRuleError(null);
      try {
        const res = await fetch('/api/disposition/rule-advice', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: contextKey,
          signal,
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data?.error || '后端处置规则获取失败');
        }
        setRuleAdvice(data.advice as BackendRuleAdvice);
      } catch (err: unknown) {
        if ((err as { name?: string })?.name === 'AbortError') return;
        setRuleError(err instanceof Error ? err.message : '后端规则服务暂不可用');
      } finally {
        if (!signal?.aborted) setRuleLoading(false);
      }
    },
    [contextKey]
  );

  const fetchAiAdvice = useCallback(
    async (signal?: AbortSignal) => {
      setAiLoading(true);
      setAiError(null);
      try {
        const res = await fetch('/api/disposition/ai-advice', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: contextKey,
          signal,
        });
        const data = await res.json();
        if (!res.ok) {
          throw new Error(data?.error || 'AI 处置建议生成失败');
        }
        setAiAdvice(data.advice as AiDispositionAdvice);
      } catch (err: unknown) {
        if ((err as { name?: string })?.name === 'AbortError') return;
        setAiError(err instanceof Error ? err.message : 'AI 研判服务请求异常');
      } finally {
        if (!signal?.aborted) setAiLoading(false);
      }
    },
    [contextKey]
  );

  useEffect(() => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    fetchRuleAdvice(controller.signal);
    fetchAiAdvice(controller.signal);

    return () => {
      controller.abort();
    };
  }, [fetchRuleAdvice, fetchAiAdvice]);

  const canAdopt = (actionId?: string) => {
    if (!actionId || !onAdoptAction) return false;
    if (!adoptableActionIds) return true;
    return adoptableActionIds.includes(actionId);
  };

  return (
    <div
      className={
        layout === 'side-by-side'
          ? 'grid grid-cols-1 lg:grid-cols-2 gap-3'
          : 'space-y-3'
      }
    >
      {/* 左 / 上：后端预置处置规则 */}
      <div className="rounded-2xl border border-slate-200/85 dark:border-white/[0.09] bg-slate-50/75 dark:bg-white/[0.025] p-3.5 flex flex-col gap-2.5">
        <div className="flex items-center justify-between gap-2 pb-2 border-b border-slate-200/70 dark:border-white/[0.07]">
          <div className="flex items-center gap-2 min-w-0">
            <BookOpenCheck className="w-4 h-4 text-slate-700 dark:text-slate-200 shrink-0" />
            <span className="text-xs font-semibold text-slate-900 dark:text-white truncate">
              后端预置处置规则
            </span>
          </div>
          {ruleAdvice && (
            <div className="flex items-center gap-2 text-[11px] shrink-0">
              <span className="font-mono text-slate-400 dark:text-slate-500">
                {ruleAdvice.ruleId}
              </span>
              <span className={`font-semibold ${getPriorityTextClass(ruleAdvice.priority)}`}>
                {ruleAdvice.priority}
              </span>
            </div>
          )}
        </div>

        {ruleLoading ? (
          <div className="space-y-2 py-2 animate-pulse">
            <div className="h-3.5 w-3/4 rounded bg-slate-200/80 dark:bg-slate-800" />
            <div className="h-3 w-full rounded bg-slate-200/60 dark:bg-slate-800/80" />
            <div className="h-3 w-5/6 rounded bg-slate-200/60 dark:bg-slate-800/80" />
          </div>
        ) : ruleError ? (
          <div className="flex items-start gap-2 text-xs text-rose-600 dark:text-rose-400 py-1">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>{ruleError}</span>
          </div>
        ) : ruleAdvice ? (
          <>
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <p className="text-[12.5px] font-semibold text-slate-900 dark:text-white leading-snug">
                  {ruleAdvice.ruleName}
                </p>
                <p className="mt-0.5 text-[11.5px] text-slate-500 dark:text-slate-400">
                  规则建议：
                  <strong className="font-semibold text-violet-700 dark:text-violet-300">
                    {ruleAdvice.recommendedActionLabel}
                  </strong>
                </p>
              </div>
              {canAdopt(ruleAdvice.recommendedActionId) && (
                <button
                  type="button"
                  disabled={activeActionId === ruleAdvice.recommendedActionId}
                  onClick={() => onAdoptAction?.(ruleAdvice.recommendedActionId)}
                  className={`inline-flex items-center gap-1 h-7 px-2.5 rounded-lg text-[11px] font-medium transition-colors shrink-0 ${
                    activeActionId === ruleAdvice.recommendedActionId
                      ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 cursor-default'
                      : 'bg-white dark:bg-white/[0.06] border border-slate-200/90 dark:border-white/[0.12] text-slate-700 dark:text-slate-200 hover:border-violet-400 hover:text-violet-700 dark:hover:text-violet-300 cursor-pointer'
                  }`}
                >
                  {activeActionId === ruleAdvice.recommendedActionId && (
                    <Check className="w-3 h-3 shrink-0" />
                  )}
                  <span>
                    {activeActionId === ruleAdvice.recommendedActionId ? '已选中' : '采纳规则'}
                  </span>
                </button>
              )}
            </div>

            <div className="space-y-1">
              <p className="text-[11px] font-medium text-slate-400 dark:text-slate-500">
                命中判定条件
              </p>
              <ul className="space-y-1 text-[11.5px] text-slate-600 dark:text-slate-300 leading-relaxed">
                {ruleAdvice.matchedConditions.map((cond, idx) => (
                  <li key={idx} className="flex items-start gap-1.5">
                    <span className="mt-1.5 w-1 h-1 rounded-full bg-slate-400 dark:bg-slate-500 shrink-0" />
                    <span>{cond}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="space-y-1">
              <p className="text-[11px] font-medium text-slate-400 dark:text-slate-500">
                标准处置指引
              </p>
              <ol className="space-y-1 text-[11.5px] text-slate-600 dark:text-slate-300 leading-relaxed list-decimal list-inside">
                {ruleAdvice.steps.map((step, idx) => (
                  <li key={idx}>{step}</li>
                ))}
              </ol>
            </div>

            <div className="mt-auto pt-2 border-t border-slate-200/60 dark:border-white/[0.06]">
              <p className="text-[10.5px] font-mono text-slate-500 dark:text-slate-400 break-all">
                {ruleAdvice.autoPolicyPreview}
              </p>
            </div>
          </>
        ) : null}
      </div>

      {/* 右 / 下：AI 分析处置建议 */}
      <div className="rounded-2xl border border-violet-200/85 dark:border-violet-500/25 bg-gradient-to-br from-violet-50/60 via-white/80 to-white/70 dark:from-violet-500/[0.09] dark:via-[#162033]/75 dark:to-[#131C2E]/70 p-3.5 flex flex-col gap-2.5">
        <div className="flex items-center justify-between gap-2 pb-2 border-b border-violet-200/65 dark:border-violet-500/20">
          <div className="flex items-center gap-2 min-w-0">
            <Sparkles className="w-4 h-4 text-violet-600 dark:text-violet-400 shrink-0" />
            <span className="text-xs font-semibold text-slate-900 dark:text-white truncate">
              AI 分析处置建议
            </span>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            {aiAdvice && !aiLoading && (
              <span className="text-[11px] text-slate-500 dark:text-slate-400 whitespace-nowrap">
                误报风险{' '}
                <strong className={`font-semibold ${getFalsePositiveTextClass(aiAdvice.falsePositiveRisk)}`}>
                  {aiAdvice.falsePositiveRisk}
                </strong>
                {' · '}置信度 {aiAdvice.confidence}
              </span>
            )}
            <button
              type="button"
              disabled={aiLoading}
              onClick={() => fetchAiAdvice()}
              title="重新生成 AI 分析建议"
              className="inline-flex items-center gap-1 text-[11px] font-medium text-violet-600 dark:text-violet-300 hover:underline disabled:opacity-50 cursor-pointer"
            >
              <RefreshCw className={`w-3 h-3 ${aiLoading ? 'animate-spin' : ''}`} />
              <span>{aiLoading ? '分析中' : '重算'}</span>
            </button>
          </div>
        </div>

        {aiLoading ? (
          <div className="space-y-2.5 py-2 animate-pulse">
            <div className="flex items-center gap-2 text-xs text-violet-600 dark:text-violet-300">
              <span>正在结合告警上下文、载荷与源侧 Agent 状态生成研判建议...</span>
            </div>
            <div className="h-3.5 w-4/5 rounded bg-violet-200/50 dark:bg-violet-500/15" />
            <div className="h-3 w-full rounded bg-slate-200/70 dark:bg-slate-800/80" />
            <div className="h-3 w-11/12 rounded bg-slate-200/70 dark:bg-slate-800/80" />
            <div className="h-3 w-2/3 rounded bg-slate-200/60 dark:bg-slate-800/60" />
          </div>
        ) : aiError ? (
          <div className="space-y-2 py-1">
            <div className="flex items-start gap-2 text-xs text-rose-600 dark:text-rose-400 leading-relaxed">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{aiError}</span>
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              可先参考左侧「后端预置处置规则」完成响应，或点击右上角「重算」重试 AI 研判。
            </p>
          </div>
        ) : aiAdvice ? (
          <>
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <p className="text-[12.5px] font-semibold text-slate-900 dark:text-white leading-snug">
                  {aiAdvice.riskJudgment}
                </p>
                <p className="mt-0.5 text-[11.5px] text-slate-500 dark:text-slate-400">
                  AI 建议：
                  <strong className="font-semibold text-violet-700 dark:text-violet-300">
                    {aiAdvice.recommendedActionLabel}
                  </strong>
                </p>
              </div>
              {canAdopt(aiAdvice.recommendedActionId) && (
                <button
                  type="button"
                  disabled={activeActionId === aiAdvice.recommendedActionId}
                  onClick={() => onAdoptAction?.(aiAdvice.recommendedActionId)}
                  className={`inline-flex items-center gap-1 h-7 px-2.5 rounded-lg text-[11px] font-medium transition-colors shrink-0 ${
                    activeActionId === aiAdvice.recommendedActionId
                      ? 'bg-emerald-500/12 text-emerald-700 dark:text-emerald-300 cursor-default'
                      : 'bg-violet-600 hover:bg-violet-700 text-white cursor-pointer'
                  }`}
                >
                  {activeActionId === aiAdvice.recommendedActionId && (
                    <Check className="w-3 h-3 shrink-0" />
                  )}
                  <span>
                    {activeActionId === aiAdvice.recommendedActionId ? '已采纳' : '采纳 AI 建议'}
                  </span>
                </button>
              )}
            </div>

            <div className="space-y-1">
              <p className="text-[11px] font-medium text-violet-700/80 dark:text-violet-300/80">
                研判依据
              </p>
              <ul className="space-y-1 text-[11.5px] text-slate-700 dark:text-slate-200 leading-relaxed">
                {aiAdvice.analysisPoints.map((pt, idx) => (
                  <li key={idx} className="flex items-start gap-1.5">
                    <span className="mt-1.5 w-1 h-1 rounded-full bg-violet-500 shrink-0" />
                    <span>{pt}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="space-y-1">
              <p className="text-[11px] font-medium text-violet-700/80 dark:text-violet-300/80">
                补充排查与加固
              </p>
              <ol className="space-y-1 text-[11.5px] text-slate-600 dark:text-slate-300 leading-relaxed list-decimal list-inside">
                {aiAdvice.remediationSteps.map((step, idx) => (
                  <li key={idx}>{step}</li>
                ))}
              </ol>
            </div>

            {aiAdvice.businessImpactNote && (
              <div className="mt-auto pt-2 border-t border-violet-200/60 dark:border-violet-500/15">
                <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                  <span className="font-medium text-slate-700 dark:text-slate-200">影响提示：</span>
                  {aiAdvice.businessImpactNote}
                </p>
              </div>
            )}
          </>
        ) : null}
      </div>
    </div>
  );
}
