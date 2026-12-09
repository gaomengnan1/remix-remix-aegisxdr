import React from 'react';
import { ArrowLeft, Loader2, Play, Radar } from 'lucide-react';
import { RiskUiEdition } from '../../../context/RiskDiscoveryContext';
import { ScanScheduleMode, ScanTabType, ScanTaskRecord } from '../../../types/aegis';
import { AegisButton } from '../../aegis/AegisButton';
import { AegisDialog } from '../../aegis/AegisDialog';
import { AegisDrawer } from '../../aegis/AegisDrawer';
import { CreateScanTaskModal } from './CreateScanTaskModal';
import {
  deriveTaskStatus,
  SCAN_CATEGORIES,
  ScanCategoryMeta,
  SubTaskStatusIndicator,
} from './scanTaskMeta';

export interface ScanTaskModalsProps {
  edition?: RiskUiEdition;
  detailTask: ScanTaskRecord | null;
  onCloseDetail: () => void;
  activeResultSubId: string | null;
  onBackToLogs: () => void;
  onStartTask: (task: ScanTaskRecord) => void;
  renderTaskDetailContent: (task: ScanTaskRecord) => React.ReactNode;

  createOpen: boolean;
  onCloseCreate: () => void;
  createTaskType: ScanTabType;
  onCreateTaskTypeChange: (tab: ScanTabType) => void;
  createCategory: ScanCategoryMeta;
  onSubmitCreatedTask?: (task: ScanTaskRecord, startImmediately: boolean) => void;
  // 可选兼容保留旧版受控 props，避免现有外部调用报错
  newTaskName?: string;
  setNewTaskName?: (v: string) => void;
  newTaskTarget?: string;
  setNewTaskTarget?: (v: string) => void;
  newTaskPorts?: string;
  setNewTaskPorts?: (v: string) => void;
  newTaskMode?: ScanScheduleMode;
  setNewTaskMode?: (v: ScanScheduleMode) => void;
  onCreateTask?: () => void;

  deleteTarget: ScanTaskRecord | null;
  onCloseDelete: () => void;
  onConfirmDelete: () => void;
}

export function ScanTaskModals({
  edition = 'refined',
  detailTask,
  onCloseDetail,
  activeResultSubId,
  onBackToLogs,
  onStartTask,
  renderTaskDetailContent,
  createOpen,
  onCloseCreate,
  createTaskType,
  onCreateTaskTypeChange,
  createCategory,
  onSubmitCreatedTask,
  deleteTarget,
  onCloseDelete,
  onConfirmDelete,
}: ScanTaskModalsProps) {
  const isRefined = edition === 'refined';
  const detailCategoryMeta = SCAN_CATEGORIES.find((c) => c.id === detailTask?.tab);
  const DetailCategoryIcon = detailCategoryMeta?.icon ?? Radar;
  const detailDerivedStatus = detailTask ? deriveTaskStatus(detailTask.subTasks) : 'idle';
  const detailRunningSub = detailTask?.subTasks.find((s) => s.status === 'running');
  const detailIsRunning = detailDerivedStatus === 'running';

  const detailFooterLeft = detailTask
    ? activeResultSubId
      ? (
        <button
          type="button"
          onClick={onBackToLogs}
          className="inline-flex items-center gap-1.5 text-[12px] font-medium text-[var(--c-primary-light)] hover:underline cursor-pointer"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>返回执行日志</span>
        </button>
      )
      : (
        <span className="font-mono tabular-nums">
          共 {detailTask.subTasks.length} 条子任务执行记录 · 点击任意子任务查看扫描结果
        </span>
      )
    : null;

  const detailFooter = detailTask ? (
    <>
      <AegisButton variant="outline" size="sm" onClick={onCloseDetail}>
        关闭
      </AegisButton>
      {!activeResultSubId && (
        <AegisButton
          variant="primary"
          size="sm"
          disabled={isRefined && detailIsRunning}
          title={isRefined && detailIsRunning ? '当前任务已有子任务执行中' : undefined}
          leftIcon={
            isRefined && detailIsRunning ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <Play className="w-3.5 h-3.5" />
            )
          }
          onClick={() => onStartTask(detailTask)}
        >
          {isRefined && detailIsRunning ? '子任务扫描中' : '启动新子任务'}
        </AegisButton>
      )}
    </>
  ) : null;

  return (
    <>
      {/* Scan Manager Detail Modal / Docked Drawer */}
      {isRefined ? (
        <AegisDrawer
          open={Boolean(detailTask)}
          onClose={onCloseDetail}
          variant="docked"
          size="xl"
          title={detailTask?.name ?? ''}
          subtitle={
            detailTask
              ? `${
                  detailTask.scheduleMode === 'periodic'
                    ? `周期扫描${detailTask.scheduleSummary ? `（${detailTask.scheduleSummary}）` : ''}`
                    : detailTask.scheduleMode === 'scheduled'
                      ? `定时扫描${detailTask.scheduleSummary ? `（${detailTask.scheduleSummary}）` : ''}`
                      : '手动扫描'
                } · 创建于 ${detailTask.createdAt}`
              : undefined
          }
          headerExtra={
            detailTask && (
              <>
                <span className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-[6px] border border-[var(--c-border)] bg-[var(--c-primary-bg)]/80 text-[11.5px] font-medium text-[var(--c-primary-light)]">
                  <DetailCategoryIcon className="w-3.5 h-3.5" />
                  <span>{detailCategoryMeta?.label ?? '扫描任务'}</span>
                </span>
                <SubTaskStatusIndicator
                  status={detailDerivedStatus}
                  progress={detailRunningSub?.progress}
                />
              </>
            )
          }
          footerLeft={detailFooterLeft}
          footer={detailFooter}
        >
          {detailTask && <div className="-mx-6 -my-5">{renderTaskDetailContent(detailTask)}</div>}
        </AegisDrawer>
      ) : (
        <AegisDialog
          open={Boolean(detailTask)}
          onClose={onCloseDetail}
          width="xwide"
          bodyClassName="p-0 overflow-y-auto"
          headerIcon={
            detailTask && (
              <div className="w-9 h-9 rounded-[10px] border border-[var(--c-border)] bg-[var(--c-primary-bg)] flex items-center justify-center text-[var(--c-primary-light)]">
                <DetailCategoryIcon className="w-[18px] h-[18px]" />
              </div>
            )
          }
          headerBadge={
            detailTask && (
              <SubTaskStatusIndicator
                status={detailDerivedStatus}
                progress={detailRunningSub?.progress}
              />
            )
          }
          title={detailTask?.name ?? ''}
          description={
            detailTask
              ? `${
                  detailTask.scheduleMode === 'periodic'
                    ? '周期扫描'
                    : detailTask.scheduleMode === 'scheduled'
                      ? '定时扫描'
                      : '手动扫描'
                } · 创建于 ${detailTask.createdAt}`
              : undefined
          }
          footerLeft={detailFooterLeft}
          footer={detailFooter}
        >
          {detailTask && renderTaskDetailContent(detailTask)}
        </AegisDialog>
      )}

      {/* Rich Create Scan Task Modal (Asset Scan & Vuln Scan) */}
      <CreateScanTaskModal
        open={createOpen}
        onClose={onCloseCreate}
        createTaskType={createTaskType}
        onCreateTaskTypeChange={onCreateTaskTypeChange}
        createCategory={createCategory}
        onSubmitCreatedTask={onSubmitCreatedTask}
      />

      {/* Delete Confirm Modal */}
      <AegisDialog
        open={Boolean(deleteTarget)}
        onClose={onCloseDelete}
        title="确认删除扫描任务"
        description="删除后该扫描任务及其下的历史子任务记录将一并移除。"
        footer={
          <>
            <AegisButton variant="ghost" size="sm" onClick={onCloseDelete}>
              取消
            </AegisButton>
            <AegisButton variant="danger" size="sm" onClick={onConfirmDelete}>
              确认删除
            </AegisButton>
          </>
        }
      >
        <p className="text-[13px] text-[var(--c-text-secondary)] leading-relaxed">
          确定要删除任务 <strong className="text-[var(--c-text)]">「{deleteTarget?.name}」</strong> 吗？
        </p>
      </AegisDialog>
    </>
  );
}
