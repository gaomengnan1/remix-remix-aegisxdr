import React, { useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  Fingerprint,
  Loader2,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  AgentToolKey,
  SyncLogStatus,
  ToolEvidenceRecord,
  ToolExecStatus,
  TriageConclusion,
  TriageExceptionSubStatus,
  TriageMainStatus,
} from '../../../data/vulnIntel';

export type WorkspaceTabId = 'intel-db' | 'triage-queue';

export const BLIND_SPOT_BATCH_LIMIT = 50;

export const MAIN_STATUS_META: Record<
  TriageMainStatus,
  { label: string; colorVar: string; bgVar: string; hint: string }
> = {
  pending: {
    label: '待排查',
    colorVar: 'var(--c-text-secondary)',
    bgVar: 'var(--c-neutral-bg)',
    hint: '已进入待排查列表，按进入时间等待通过 supervisorAgent 发起两步查询',
  },
  running: {
    label: '排查中',
    colorVar: 'var(--c-primary-light)',
    bgVar: 'var(--c-primary-bg)',
    hint: '正在执行指纹匹配与未命中资产 Agent 覆盖率统计',
  },
  completed: {
    label: '已完成',
    colorVar: 'var(--c-success)',
    bgVar: 'var(--c-success-bg)',
    hint: '两步查询均返回成功并输出三项结构化结果（含发现受影响 / 存在盲区 / 确认不受影响）',
  },
  error: {
    label: '排查异常',
    colorVar: 'var(--c-warn)',
    bgVar: 'var(--c-warn-bg)',
    hint: '接口返回非成功码、WebSocket 断开或手动中止，直接说明无法比对，绝不补假数字',
  },
};

export const CONCLUSION_META: Record<
  TriageConclusion,
  {
    label: string;
    shortLabel: string;
    colorVar: string;
    bgVar: string;
    desc: string;
  }
> = {
  affected: {
    label: '发现受影响资产',
    shortLabel: '受影响',
    colorVar: 'var(--c-danger)',
    bgVar: 'var(--c-danger-bg)',
    desc: '按端口指纹匹配并经模型筛选受影响版本后，命中受影响资产数量 > 0',
  },
  blind_spot: {
    label: '存在未确认盲区',
    shortLabel: '有盲区',
    colorVar: 'var(--c-warn)',
    bgVar: 'var(--c-warn-bg)',
    desc: '命中受影响资产为 0，但未命中资产中存在未安装 Agent 的主机，无法全部确认安全',
  },
  unaffected: {
    label: '确认不受影响',
    shortLabel: '不受影响',
    colorVar: 'var(--c-success)',
    bgVar: 'var(--c-success-bg)',
    desc: '命中受影响资产为 0，且全部未命中资产均已安装 Agent（100% 确认不受影响）',
  },
};

export const EXCEPTION_META: Record<
  TriageExceptionSubStatus,
  { label: string; colorVar: string; bgVar: string; policyHint: string; actionLabel: string }
> = {
  api_failed: {
    label: '接口失败',
    colorVar: 'var(--c-warn)',
    bgVar: 'var(--c-warn-bg)',
    policyHint: '资产查询服务暂时不可用或响应超时；直接说明无法比对，绝不补估算数字',
    actionLabel: '重试',
  },
  ws_disconnected: {
    label: '连接断开 / 超时',
    colorVar: 'var(--c-warn)',
    bgVar: 'var(--c-warn-bg)',
    policyHint: '排查连接异常断开或响应超时，未生成完整结论，需重新发起排查',
    actionLabel: '重试',
  },
  user_aborted: {
    label: '用户中止',
    colorVar: 'var(--c-warn)',
    bgVar: 'var(--c-warn-bg)',
    policyHint: '运营人员手动中止了本次排查，未生成完整结论，可随时重新排查',
    actionLabel: '重新排查',
  },
};

export const SYNC_STATUS_META: Record<
  SyncLogStatus,
  { label: string; colorVar: string; bgVar: string }
> = {
  syncing: { label: '同步中', colorVar: 'var(--c-primary-light)', bgVar: 'var(--c-primary-bg)' },
  success: { label: '同步成功', colorVar: 'var(--c-success)', bgVar: 'var(--c-success-bg)' },
  partial: { label: '部分成功', colorVar: 'var(--c-warn)', bgVar: 'var(--c-warn-bg)' },
  failed: { label: '同步失败', colorVar: 'var(--c-danger)', bgVar: 'var(--c-danger-bg)' },
};

export function renderToolIcon(tool: AgentToolKey, className = 'w-3 h-3') {
  switch (tool) {
    case 'query_assets_by_finger':
      return <Fingerprint className={className} />;
    case 'query_agent_install_exclude_ids':
      return <Server className={className} />;
  }
}

export function formatNow(withSeconds = true): string {
  const now = new Date();
  const pad = (n: number) => String(n).padStart(2, '0');
  const date = '2026-11-30';
  const time = withSeconds
    ? `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`
    : `${pad(now.getHours())}:${pad(now.getMinutes())}`;
  return `${date} ${time}`;
}

export function buildVulnDedupKey(cveId: string, ip: string, port: number | string): string {
  return `${cveId.toUpperCase()}::${ip}::${String(port)}`;
}

export function StatusPill({
  label,
  colorVar,
  bgVar,
  spinning = false,
  title,
}: {
  label: string;
  colorVar: string;
  bgVar: string;
  spinning?: boolean;
  title?: string;
}) {
  return (
    <span
      title={title}
      className="inline-flex items-center gap-1 px-2 py-0.5 rounded-[var(--r-sm)] text-[11px] font-semibold border whitespace-nowrap"
      style={{
        color: colorVar,
        backgroundColor: bgVar,
        borderColor: `color-mix(in srgb, ${colorVar} 30%, transparent)`,
      }}
    >
      {spinning && <Loader2 className="w-3 h-3 animate-spin shrink-0" />}
      <span>{label}</span>
    </span>
  );
}

/** 统一「主状态」样式：状态圆点 / 加载图标 + 纯文字（表格、详情抽屉一致） */
export function MainStatusIndicator({ status }: { status: TriageMainStatus }) {
  const meta = MAIN_STATUS_META[status];
  const dotColor =
    status === 'completed'
      ? 'var(--c-success)'
      : status === 'error'
        ? 'var(--c-warn)'
        : status === 'running'
          ? 'var(--c-primary-light)'
          : 'var(--c-text-muted)';

  return (
    <span
      title={meta.hint}
      className={`inline-flex items-center gap-1.5 text-[12px] whitespace-nowrap ${
        status === 'running'
          ? 'font-medium text-[var(--c-primary-light)]'
          : status === 'error'
            ? 'font-medium text-[var(--c-warn)]'
            : status === 'completed'
              ? 'text-[var(--c-text)]'
              : 'text-[var(--c-text-secondary)]'
      }`}
    >
      {status === 'running' ? (
        <Loader2 className="w-3.5 h-3.5 animate-spin shrink-0 text-[var(--c-primary-light)]" />
      ) : (
        <span
          className="w-2 h-2 rounded-full shrink-0"
          style={{ backgroundColor: dotColor }}
        />
      )}
      <span>{meta.label}</span>
    </span>
  );
}

/** 统一「结论」样式：带语义图标的无边框柔底圆角标签（看板、表格、详情抽屉一致） */
export function ConclusionBadge({
  conclusion,
  compact = false,
  short = false,
  square = false,
}: {
  conclusion: TriageConclusion;
  compact?: boolean;
  short?: boolean;
  square?: boolean;
}) {
  const meta = CONCLUSION_META[conclusion];
  return (
    <span
      title={short ? `${meta.label}：${meta.desc}` : meta.desc}
      className={`inline-flex items-center gap-1 ${
        square ? 'rounded-[6px]' : 'rounded-full'
      } font-semibold whitespace-nowrap shrink-0 ${
        compact ? 'px-2 py-0.5 text-[11px]' : 'px-2.5 py-0.5 text-[11.5px]'
      }`}
      style={{
        color: meta.colorVar,
        backgroundColor: meta.bgVar,
      }}
    >
      {conclusion === 'affected' ? (
        <ShieldAlert className={compact ? 'w-3 h-3 shrink-0' : 'w-3.5 h-3.5 shrink-0'} />
      ) : conclusion === 'blind_spot' ? (
        <AlertTriangle className={compact ? 'w-3 h-3 shrink-0' : 'w-3.5 h-3.5 shrink-0'} />
      ) : (
        <ShieldCheck className={compact ? 'w-3 h-3 shrink-0' : 'w-3.5 h-3.5 shrink-0'} />
      )}
      <span>{short ? meta.shortLabel : meta.label}</span>
    </span>
  );
}

/** 统一「异常原因」样式：虚线边框 + 告警图标（看板、表格、详情抽屉一致） */
export function ExceptionBadge({
  subStatus,
  compact = false,
}: {
  subStatus: TriageExceptionSubStatus;
  compact?: boolean;
}) {
  const meta = EXCEPTION_META[subStatus];
  return (
    <span
      title={meta.policyHint}
      className={`inline-flex items-center gap-1 rounded-[6px] font-medium border border-dashed whitespace-nowrap shrink-0 ${
        compact ? 'px-1.5 py-0.5 text-[11px]' : 'px-2 py-0.5 text-[11.5px]'
      }`}
      style={{
        color: meta.colorVar,
        backgroundColor: 'color-mix(in srgb, var(--c-warn-bg) 55%, transparent)',
        borderColor: 'color-mix(in srgb, var(--c-warn) 45%, transparent)',
      }}
    >
      <AlertTriangle className="w-3 h-3 shrink-0" />
      <span>{meta.label}</span>
    </span>
  );
}

/** 统一「入库进展」轻量文字提示（无多余胶囊，看板、表格一致；已排除误报的资产不计入待入库分母） */
export function IngestProgressText({
  ingested,
  total,
  dismissed = 0,
}: {
  ingested: number;
  total: number;
  dismissed?: number;
}) {
  const allDismissed = total === 0 && dismissed > 0;
  const allDone = allDismissed || (total > 0 && ingested === total);
  return (
    <span
      title={
        allDismissed
          ? `共 ${dismissed} 台疑似命中资产已由定向 POC 验证并排除误报`
          : '点详情勾选命中资产后可手动加入「资产 -> 漏洞列表」'
      }
      className="inline-flex items-center gap-1 text-[11px] font-medium tabular-nums whitespace-nowrap shrink-0"
      style={{
        color: allDone ? 'var(--c-success)' : 'var(--c-primary-light)',
      }}
    >
      {allDone ? (
        <CheckCircle2 className="w-3 h-3 shrink-0" />
      ) : (
        <Database className="w-3 h-3 shrink-0" />
      )}
      <span>
        {allDismissed
          ? `已排除误报 (${dismissed})`
          : allDone
            ? `已入库 ${ingested}/${total}`
            : ingested > 0
              ? `部分入库 ${ingested}/${total}`
              : '待确认入库'}
      </span>
    </span>
  );
}

/** 表格单元格无裁切悬停提示框（Portal 挂载，避免被表格 overflow 截断） */
export function CellHoverTooltip({
  content,
  children,
}: {
  content: React.ReactNode;
  children: React.ReactNode;
}) {
  const triggerRef = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ left: number; top: number; placement: 'top' | 'bottom' } | null>(
    null
  );

  const show = () => {
    const el = triggerRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const centerX = rect.left + rect.width / 2;
    const clampedX = Math.max(180, Math.min(window.innerWidth - 180, centerX));
    const preferTop = rect.top > 150;
    setPos({
      left: clampedX,
      top: preferTop ? rect.top - 8 : rect.bottom + 8,
      placement: preferTop ? 'top' : 'bottom',
    });
  };

  const hide = () => setPos(null);

  return (
    <div
      ref={triggerRef}
      onMouseEnter={show}
      onMouseLeave={hide}
      className="inline-block max-w-full align-middle"
    >
      {children}
      {pos &&
        typeof document !== 'undefined' &&
        createPortal(
          <div
            role="tooltip"
            style={{
              left: pos.left,
              top: pos.top,
              transform:
                pos.placement === 'top' ? 'translate(-50%, -100%)' : 'translate(-50%, 0)',
            }}
            className="fixed z-[1200] pointer-events-none w-max max-w-[340px] rounded-[10px] border border-[var(--c-border-strong)] bg-[var(--c-bg-card)] text-[var(--c-text)] px-3 py-2.5 shadow-[var(--shadow-lg)] text-[11.5px] leading-relaxed"
          >
            {content}
          </div>,
          document.body
        )}
    </div>
  );
}

export function ToolEvidenceChip({ record }: { record: ToolEvidenceRecord }) {
  const palette: Record<ToolExecStatus, { text: string; bg: string; border: string }> = {
    running: {
      text: 'var(--c-primary-light)',
      bg: 'var(--c-primary-bg)',
      border: 'var(--c-primary)',
    },
    done: {
      text: 'var(--c-text-secondary)',
      bg: 'var(--c-bg-hover)',
      border: 'var(--c-border)',
    },
    failed: {
      text: 'var(--c-danger)',
      bg: 'var(--c-danger-bg)',
      border: 'color-mix(in srgb, var(--c-danger) 40%, transparent)',
    },
  };
  const p = palette[record.status];

  return (
    <span
      title={`${record.toolLabel} (${record.endpoint})：${record.responseSummary}`}
      className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-[6px] text-[10.5px] font-medium border whitespace-nowrap"
      style={{ color: p.text, backgroundColor: p.bg, borderColor: p.border }}
    >
      {record.status === 'running' ? (
        <Loader2 className="w-2.5 h-2.5 animate-spin shrink-0" />
      ) : (
        renderToolIcon(record.tool, 'w-2.5 h-2.5 shrink-0')
      )}
      <span>
        {record.toolLabel}·{record.resultTag}
      </span>
    </span>
  );
}
