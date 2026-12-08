import React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  RotateCcw,
  ShieldAlert,
} from 'lucide-react';
import { TriageQueueTask, VulnIntelRecord } from '../../../data/vulnIntel';
import { AegisButton } from '../../aegis/AegisButton';
import { AegisDialog } from '../../aegis/AegisDialog';
import { AegisSelect } from '../../aegis/AegisSelect';

export interface VulnIntelModalsProps {
  // Modal 1: Condition-based triage
  condModalOpen: boolean;
  onCloseCondModal: () => void;
  condKeyword: string;
  setCondKeyword: (v: string) => void;
  condComponent: string;
  setCondComponent: (v: string) => void;
  condFingerprint: string;
  setCondFingerprint: (v: string) => void;
  condTriggerNowIfOff: boolean;
  setCondTriggerNowIfOff: (v: boolean) => void;
  componentOptions: { value: string; label: string }[];
  condMatchedIntel: VulnIntelRecord[];
  autoTriageEnabled: boolean;
  onSubmitConditionTriage: () => void;

  // Modal 2: Feedback
  feedbackTarget: VulnIntelRecord | null;
  onCloseFeedbackModal: () => void;
  feedbackType: 'false-positive' | 'severity-adjust' | 'version-fix' | 'mitigated';
  setFeedbackType: (v: 'false-positive' | 'severity-adjust' | 'version-fix' | 'mitigated') => void;
  feedbackComment: string;
  setFeedbackComment: (v: string) => void;
  feedbackUpstream: boolean;
  setFeedbackUpstream: (v: boolean) => void;
  onSubmitFeedback: () => void;

  // Modal 3: Re-triage confirm
  rerunConfirmTask: TriageQueueTask | null;
  onCloseRerunConfirm: () => void;
  onConfirmRerun: (task: TriageQueueTask) => void;
}

export function VulnIntelModals({
  condModalOpen,
  onCloseCondModal,
  condKeyword,
  setCondKeyword,
  condComponent,
  setCondComponent,
  condFingerprint,
  setCondFingerprint,
  condTriggerNowIfOff,
  setCondTriggerNowIfOff,
  componentOptions,
  condMatchedIntel,
  autoTriageEnabled,
  onSubmitConditionTriage,
  feedbackTarget,
  onCloseFeedbackModal,
  feedbackType,
  setFeedbackType,
  feedbackComment,
  setFeedbackComment,
  feedbackUpstream,
  setFeedbackUpstream,
  onSubmitFeedback,
  rerunConfirmTask,
  onCloseRerunConfirm,
  onConfirmRerun,
}: VulnIntelModalsProps) {
  return (
    <>
      {/* ==================== MODAL 1: 基于条件的排查 ==================== */}
      <AegisDialog
        open={condModalOpen}
        onClose={onCloseCondModal}
        width="default"
        title="基于条件的排查"
        description="按漏洞名称、CVE 编号、指纹或组件筛选漏洞情报库，命中条目将按序进入「待排查列表」排队执行。"
        footer={
          <>
            <AegisButton variant="outline" size="sm" onClick={onCloseCondModal}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              size="sm"
              disabled={condMatchedIntel.length === 0}
              onClick={onSubmitConditionTriage}
            >
              下发 {condMatchedIntel.length} 条至待排查列表
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[12px] font-medium text-[var(--c-text-secondary)] mb-1.5">
                漏洞名称 / CVE 编号
              </label>
              <input
                type="text"
                value={condKeyword}
                onChange={(e) => setCondKeyword(e.target.value)}
                placeholder="如 OpenSSH 或 CVE-2026-"
                className="w-full h-8 px-3 rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-card)] text-[12.5px] text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] focus:outline-none focus:border-[var(--c-primary)]"
              />
            </div>

            <div>
              <label className="block text-[12px] font-medium text-[var(--c-text-secondary)] mb-1.5">
                影响组件
              </label>
              <AegisSelect
                value={condComponent}
                onChange={setCondComponent}
                groupLabel="按组件筛选"
                options={componentOptions}
                className="w-full"
              />
            </div>
          </div>

          <div>
            <label className="block text-[12px] font-medium text-[var(--c-text-secondary)] mb-1.5">
              指纹规则关键词
            </label>
            <input
              type="text"
              value={condFingerprint}
              onChange={(e) => setCondFingerprint(e.target.value)}
              placeholder="如 ssh-banner / java-jar / nginx"
              className="w-full h-8 px-3 rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-card)] text-[12.5px] font-mono text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] focus:outline-none focus:border-[var(--c-primary)]"
            />
          </div>

          {/* Real-time Matched Preview */}
          <div className="rounded-[12px] border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/50 p-3 space-y-2">
            <div className="flex items-center justify-between text-[12px]">
              <span className="font-medium text-[var(--c-text)]">
                命中有效情报：
                <strong className="font-mono text-[var(--c-primary-light)]">
                  {condMatchedIntel.length}
                </strong>{' '}
                条
              </span>
              <span className="text-[11px] text-[var(--c-text-muted)]">已自动排除云端下线情报</span>
            </div>
            <div className="max-h-[140px] overflow-y-auto space-y-1.5">
              {condMatchedIntel.length === 0 ? (
                <div className="py-4 text-center text-[12px] text-[var(--c-text-muted)]">
                  当前条件未命中任何有效漏洞情报
                </div>
              ) : (
                condMatchedIntel.map((item) => (
                  <div
                    key={item.id}
                    className="px-2.5 py-1.5 rounded-[8px] bg-[var(--c-bg-card)] border border-[var(--c-border-light)] flex items-center justify-between gap-2 text-[12px]"
                  >
                    <span className="truncate text-[var(--c-text)]">{item.title}</span>
                    <span className="font-mono text-[11px] text-[var(--c-primary-light)] shrink-0">
                      {item.cveId}
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>

          {autoTriageEnabled ? (
            <div className="px-3.5 py-2.5 rounded-[10px] border border-[var(--c-success)]/25 bg-[var(--c-success-bg)]/60 flex items-center gap-2 text-[12px] text-[var(--c-success)]">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>当前「自动排查」已开启，下发后将按入队顺序自动排队执行。</span>
            </div>
          ) : (
            <div className="px-3.5 py-2.5 rounded-[10px] border border-[var(--c-warn)]/30 bg-[var(--c-warn-bg)]/60 space-y-2 text-[12px]">
              <div className="flex items-center gap-2 text-[var(--c-warn)] font-medium">
                <ShieldAlert className="w-4 h-4 shrink-0" />
                <span>当前「自动排查」已关闭，建议下发后立即触发排队排查</span>
              </div>
              <label className="inline-flex items-center gap-2 text-[var(--c-text-secondary)] cursor-pointer">
                <input
                  type="checkbox"
                  checked={condTriggerNowIfOff}
                  onChange={(e) => setCondTriggerNowIfOff(e.target.checked)}
                  className="h-3.5 w-3.5 rounded accent-[var(--c-primary)]"
                />
                <span>下发完成后立即按序触发本次队列排查</span>
              </label>
            </div>
          )}
        </div>
      </AegisDialog>

      {/* ==================== MODAL 2: 情报反馈 ==================== */}
      <AegisDialog
        open={Boolean(feedbackTarget)}
        onClose={onCloseFeedbackModal}
        width="default"
        title={feedbackTarget ? `情报反馈 · ${feedbackTarget.cveId}` : '情报反馈'}
        description={feedbackTarget?.title}
        footer={
          <>
            <AegisButton variant="outline" size="sm" onClick={onCloseFeedbackModal}>
              取消
            </AegisButton>
            <AegisButton variant="primary" size="sm" onClick={onSubmitFeedback}>
              提交反馈
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <div>
            <label className="block text-[12px] font-medium text-[var(--c-text-secondary)] mb-1.5">
              反馈类型
            </label>
            <AegisSelect
              value={feedbackType}
              onChange={(v) => setFeedbackType(v as typeof feedbackType)}
              groupLabel="选择反馈原因"
              options={[
                { value: 'false-positive', label: '误报 / 实际不受影响' },
                { value: 'severity-adjust', label: '危害等级评估修正' },
                { value: 'version-fix', label: '受影响版本范围勘误' },
                { value: 'mitigated', label: '已有边界或 WAF 缓解措施' },
              ]}
              className="w-full"
            />
          </div>

          <div>
            <label className="block text-[12px] font-medium text-[var(--c-text-secondary)] mb-1.5">
              详细说明
            </label>
            <textarea
              rows={3}
              value={feedbackComment}
              onChange={(e) => setFeedbackComment(e.target.value)}
              placeholder="请补充指纹命中情况、实际组件小版本或现场核验结论..."
              className="w-full p-3 rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-card)] text-[12.5px] text-[var(--c-text)] placeholder:text-[var(--c-text-muted)] focus:outline-none focus:border-[var(--c-primary)] resize-none"
            />
          </div>

          <label className="inline-flex items-center gap-2 text-[12px] text-[var(--c-text-secondary)] cursor-pointer">
            <input
              type="checkbox"
              checked={feedbackUpstream}
              onChange={(e) => setFeedbackUpstream(e.target.checked)}
              className="h-3.5 w-3.5 rounded accent-[var(--c-primary)]"
            />
            <span>同步上报至云端漏洞情报平台研究员复核</span>
          </label>
        </div>
      </AegisDialog>

      {/* ==================== MODAL 3: 重新排查二次确认 ==================== */}
      <AegisDialog
        open={Boolean(rerunConfirmTask)}
        onClose={onCloseRerunConfirm}
        width="default"
        title="确认重新排查该漏洞？"
        description={
          rerunConfirmTask ? `${rerunConfirmTask.cveId} · ${rerunConfirmTask.vulnTitle}` : undefined
        }
        footer={
          <>
            <AegisButton variant="outline" size="sm" onClick={onCloseRerunConfirm}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              size="sm"
              leftIcon={<RotateCcw className="w-3.5 h-3.5" />}
              onClick={() => {
                if (rerunConfirmTask) onConfirmRerun(rerunConfirmTask);
              }}
            >
              确认重新排查
            </AegisButton>
          </>
        }
      >
        <div className="space-y-2.5 text-[12.5px] text-[var(--c-text-secondary)] leading-relaxed">
          <div className="p-3 rounded-[10px] border border-[var(--c-warn)]/35 bg-[var(--c-warn-bg)]/55 text-[var(--c-warn)] flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <span>
              该任务已存在定向 POC 验证、误报排除或盲区补扫记录。重新排查将按当前最新资产快照重新比对并重置本次单机验证与盲区扫描状态。
            </span>
          </div>
          <p className="text-[12px] text-[var(--c-text-muted)]">
            已写入「资产 → 漏洞列表」的历史记录不受影响，重跑完成后将按{' '}
            <code className="font-mono">CVE + IP + 端口</code> 自动回填为「已确认入库」，不会产生重复入库。
          </p>
        </div>
      </AegisDialog>
    </>
  );
}
