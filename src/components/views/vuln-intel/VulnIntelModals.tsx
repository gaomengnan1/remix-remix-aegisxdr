import React from 'react';
import { AlertTriangle, RotateCcw, ShieldAlert } from 'lucide-react';
import { TriageQueueTask, VulnIntelRecord } from '../../../data/vulnIntel';
import { AegisButton } from '../../aegis/AegisButton';
import { AegisDialog } from '../../aegis/AegisDialog';
import { AegisSelect } from '../../aegis/AegisSelect';

export interface VulnIntelModalsProps {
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
