import React from 'react';
import { CheckCircle2, History, Loader2, MessageSquarePlus, MinusCircle, Play } from 'lucide-react';
import { VulnIntelRecord } from '../../../data/vulnIntel';
import { AegisButton } from '../../aegis/AegisButton';
import { AegisSeverityBadge } from '../../aegis/AegisBadge';
import { AegisDrawer } from '../../aegis/AegisDrawer';
import { RiskUiEdition } from '../../../context/RiskDiscoveryContext';
import { StatusPill } from './vulnIntelMeta';

export interface IntelDetailDrawerProps {
  edition?: RiskUiEdition;
  intel: VulnIntelRecord | null;
  isVerifying?: boolean;
  onClose: () => void;
  onOpenFeedbackModal: (record: VulnIntelRecord) => void;
  onTriggerSingleFromIntel: (record: VulnIntelRecord) => void;
}

export function IntelDetailDrawer({
  edition = 'classic',
  intel,
  isVerifying = false,
  onClose,
  onOpenFeedbackModal,
  onTriggerSingleFromIntel,
}: IntelDetailDrawerProps) {
  return (
    <AegisDrawer
      open={Boolean(intel)}
      onClose={onClose}
      size="md"
      variant={edition === 'refined' ? 'docked' : 'floating'}
      title={intel?.title ?? ''}
      headerExtra={
        intel && (
          <>
            <span className="font-mono text-[12px] font-semibold text-[var(--c-primary-light)]">
              {intel.cveId}
            </span>
            <AegisSeverityBadge severity={intel.severity} size="sm" />
            {intel.lifecycleStatus === 'offline' && (
              <StatusPill
                label="云端已下线"
                colorVar="var(--c-text-muted)"
                bgVar="var(--c-neutral-bg)"
              />
            )}
          </>
        )
      }
      subtitle={
        intel
          ? `最后更新：${intel.updatedAt} · ${
              intel.syncedAfterAuth ? '授权生效后同步' : '授权生效前历史情报'
            }`
          : ''
      }
      footer={
        intel && (
          <>
            <AegisButton
              variant="outline"
              size="sm"
              leftIcon={<MessageSquarePlus className="w-3.5 h-3.5" />}
              onClick={() => onOpenFeedbackModal(intel)}
            >
              提交反馈
            </AegisButton>
            <AegisButton
              variant="primary"
              size="sm"
              disabled={intel.lifecycleStatus === 'offline' || isVerifying}
              leftIcon={
                isVerifying ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Play className="w-3.5 h-3.5" />
                )
              }
              onClick={() => {
                onTriggerSingleFromIntel(intel);
              }}
            >
              {isVerifying ? '验证中...' : '发起验证'}
            </AegisButton>
          </>
        )
      }
    >
      {intel && (
        <div className="space-y-5 text-[13px]">
          <div className="grid grid-cols-[96px_1fr] gap-y-2.5 pb-4 border-b border-[var(--c-border-light)]">
            <span className="text-[12px] text-[var(--c-text-muted)]">影响范围</span>
            <span className="text-[var(--c-text)]">{intel.impact}</span>
            <span className="text-[12px] text-[var(--c-text-muted)]">组件 / 指纹</span>
            <span className="font-mono text-[12px] text-[var(--c-text-secondary)]">
              {intel.fingerprint}
            </span>
          </div>

          <div className="space-y-1.5">
            <div className="text-[12px] font-semibold text-[var(--c-text-muted)]">漏洞描述</div>
            <p className="text-[var(--c-text-secondary)] leading-relaxed">{intel.description}</p>
          </div>

          <div className="p-3.5 rounded-[12px] border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/55 space-y-2">
            <div className="text-[12px] font-semibold text-[var(--c-text)]">
              云端 POC / EXP 与威胁检测规则
            </div>
            <div className="text-[12px] text-[var(--c-text-secondary)]">
              <strong>POC 覆盖：</strong>
              {intel.pocSummary}
            </div>
            <div className="font-mono text-[11.5px] text-[var(--c-primary-light)] bg-[var(--c-bg-card)] px-2.5 py-2 rounded-[8px] border border-[var(--c-border-light)] overflow-x-auto">
              {intel.detectionRule}
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="text-[12px] font-semibold text-[var(--c-text-muted)]">修复与缓解建议</div>
            <p className="text-[var(--c-text-secondary)] leading-relaxed">{intel.remediation}</p>
          </div>

          <div className="space-y-2 pt-3 border-t border-[var(--c-border-light)]">
            <div className="flex items-center justify-between">
              <div className="inline-flex items-center gap-1.5 text-[12px] font-semibold text-[var(--c-text-muted)]">
                <History className="w-3.5 h-3.5" />
                <span>验证记录 ({intel.verificationHistory?.length ?? 0})</span>
              </div>
              <span className="text-[11px] text-[var(--c-text-muted)]">
                每次点击发起验证均记录结果（有 / 没有）
              </span>
            </div>

            {!intel.verificationHistory || intel.verificationHistory.length === 0 ? (
              <div className="p-3 rounded-[10px] border border-dashed border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/35 text-[12px] text-[var(--c-text-muted)]">
                暂无验证记录，点击下方「发起验证」执行指纹匹配后将在此记录结果。
              </div>
            ) : (
              <div className="space-y-2">
                {intel.verificationHistory.map((ver) => (
                  <div
                    key={ver.id}
                    className="p-3 rounded-[10px] border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/45 text-[12px] space-y-1.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        {ver.matched ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300 text-[11.5px] font-semibold">
                            <CheckCircle2 className="w-3 h-3" />
                            有（命中 {ver.matchedCount} 台）
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md border border-[var(--c-border)] bg-[var(--c-bg-card)] text-[var(--c-text-secondary)] text-[11.5px] font-semibold">
                            <MinusCircle className="w-3 h-3 text-[var(--c-text-muted)]" />
                            没有
                          </span>
                        )}
                        <span className="text-[11px] text-[var(--c-text-muted)]">
                          {ver.triggerSource}
                        </span>
                      </div>
                      <span className="font-mono text-[11px] tabular-nums text-[var(--c-text-muted)]">
                        {ver.verifiedAt}
                      </span>
                    </div>
                    <p className="text-[var(--c-text-secondary)] leading-relaxed">{ver.summary}</p>
                  </div>
                ))}
              </div>
            )}
          </div>

          {intel.feedbackHistory.length > 0 && (
            <div className="space-y-2 pt-3 border-t border-[var(--c-border-light)]">
              <div className="text-[12px] font-semibold text-[var(--c-text-muted)]">
                反馈记录 ({intel.feedbackHistory.length})
              </div>
              {intel.feedbackHistory.map((fb) => (
                <div
                  key={fb.id}
                  className="p-3 rounded-[10px] border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/45 text-[12px] space-y-1"
                >
                  <div className="flex items-center justify-between text-[var(--c-text-muted)]">
                    <span className="font-medium text-[var(--c-text)]">{fb.typeLabel}</span>
                    <span className="font-mono text-[11px]">{fb.createdAt}</span>
                  </div>
                  <p className="text-[var(--c-text-secondary)]">{fb.comment}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </AegisDrawer>
  );
}
