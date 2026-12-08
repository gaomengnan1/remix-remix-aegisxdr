import React from 'react';
import { ArrowLeft, Loader2, Play, Radar } from 'lucide-react';
import { RiskUiEdition } from '../../../context/RiskDiscoveryContext';
import { ScanScheduleMode, ScanTabType, ScanTaskRecord } from '../../../types/aegis';
import { AegisButton } from '../../aegis/AegisButton';
import { AegisDialog } from '../../aegis/AegisDialog';
import { AegisDrawer } from '../../aegis/AegisDrawer';
import { AegisSelect } from '../../aegis/AegisSelect';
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
  newTaskName: string;
  setNewTaskName: (v: string) => void;
  newTaskTarget: string;
  setNewTaskTarget: (v: string) => void;
  newTaskPorts: string;
  setNewTaskPorts: (v: string) => void;
  newTaskMode: ScanScheduleMode;
  setNewTaskMode: (v: ScanScheduleMode) => void;
  onCreateTask: () => void;

  deleteTarget: ScanTaskRecord | null;
  onCloseDelete: () => void;
  onConfirmDelete: () => void;
}

export function ScanTaskModals({
  edition = 'classic',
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
  newTaskName,
  setNewTaskName,
  newTaskTarget,
  setNewTaskTarget,
  newTaskPorts,
  setNewTaskPorts,
  newTaskMode,
  setNewTaskMode,
  onCreateTask,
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
              ? `${detailTask.scheduleMode === 'scheduled' ? '定时扫描' : '手动扫描'} · 创建于 ${detailTask.createdAt}`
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
              ? `${detailTask.scheduleMode === 'scheduled' ? '定时扫描' : '手动扫描'} · 创建于 ${detailTask.createdAt}`
              : undefined
          }
          footerLeft={detailFooterLeft}
          footer={detailFooter}
        >
          {detailTask && renderTaskDetailContent(detailTask)}
        </AegisDialog>
      )}

      {/* Create Scan Task Modal */}
      <AegisDialog
        open={createOpen}
        onClose={onCloseCreate}
        title="新建扫描任务"
        description="先选择任务类型，再填写对应扫描配置"
        footer={
          <>
            <AegisButton variant="ghost" size="sm" onClick={onCloseCreate}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              size="sm"
              disabled={newTaskName.trim().length < 2}
              onClick={onCreateTask}
            >
              确认创建
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <div className="space-y-2">
            <label className="block text-[12px] font-medium text-[var(--c-text-secondary)]">
              任务类型
            </label>
            <div className="grid grid-cols-2 gap-2">
              {SCAN_CATEGORIES.map((cat) => {
                const Icon = cat.icon;
                const active = createTaskType === cat.id;
                return (
                  <button
                    key={cat.id}
                    type="button"
                    onClick={() => onCreateTaskTypeChange(cat.id)}
                    className={`flex items-start gap-2 rounded-xl border px-3 py-2.5 text-left transition-colors cursor-pointer ${
                      active
                        ? 'border-[var(--c-primary)] bg-[var(--c-primary-bg)]/70'
                        : 'border-[var(--c-border)] bg-[var(--c-bg-card)] hover:border-[var(--c-border-strong)]'
                    }`}
                  >
                    <Icon
                      className={`w-4 h-4 mt-0.5 shrink-0 ${
                        active ? 'text-[var(--c-primary-light)]' : 'text-[var(--c-text-muted)]'
                      }`}
                    />
                    <span className="min-w-0">
                      <span
                        className={`block text-[12.5px] font-medium ${
                          active ? 'text-[var(--c-primary-light)]' : 'text-[var(--c-text)]'
                        }`}
                      >
                        {cat.label}
                      </span>
                      <span className="block mt-0.5 text-[11px] text-[var(--c-text-muted)] leading-snug">
                        {cat.id === 'asset'
                          ? '网段存活与端口测绘'
                          : cat.id === 'vuln'
                            ? '通用漏洞检出'
                            : cat.id === 'critical_vuln'
                              ? '关键漏洞专项'
                              : '弱口令字典探测'}
                      </span>
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="rounded-xl border border-[var(--c-border-light)] bg-[var(--c-bg-hover)]/50 px-3 py-2 text-[11.5px] text-[var(--c-text-muted)]">
            当前配置：<span className="text-[var(--c-text-secondary)] font-medium">{createCategory.label}</span>
            {createTaskType === 'asset'
              ? ' · 侧重存活主机与端口探测'
              : createTaskType === 'vuln'
                ? ' · 侧重通用漏洞检出'
                : createTaskType === 'critical_vuln'
                  ? ' · 侧重关键漏洞专项'
                  : ' · 侧重弱口令字典探测'}
          </div>

          <div className="space-y-1.5">
            <label className="block text-[12px] font-medium text-[var(--c-text-secondary)]">
              任务名称（必填）
            </label>
            <input
              type="text"
              value={newTaskName}
              onChange={(e) => setNewTaskName(e.target.value)}
              placeholder={`请输入${createCategory.label}任务名称`}
              className="w-full h-8 px-3 rounded-[var(--r-md)] border border-[var(--c-border)] hover:border-[var(--c-border-strong)] bg-[var(--c-bg-input)] text-[12px] text-[var(--c-text)] transition-colors duration-150 focus:outline-none focus:border-[var(--c-primary)]"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div className="space-y-1.5">
              <label className="block text-[12px] font-medium text-[var(--c-text-secondary)]">
                扫描目标（支持逗号分隔多个网段/IP）
              </label>
              <input
                type="text"
                value={newTaskTarget}
                onChange={(e) => setNewTaskTarget(e.target.value)}
                className="w-full h-8 px-3 rounded-[var(--r-md)] border border-[var(--c-border)] hover:border-[var(--c-border-strong)] bg-[var(--c-bg-input)] font-mono text-[12px] text-[var(--c-text)] transition-colors duration-150 focus:outline-none focus:border-[var(--c-primary)]"
              />
            </div>

            <div className="space-y-1.5">
              <label className="block text-[12px] font-medium text-[var(--c-text-secondary)]">
                目标端口数
              </label>
              <input
                type="number"
                value={newTaskPorts}
                onChange={(e) => setNewTaskPorts(e.target.value)}
                className="w-full h-8 px-3 rounded-[var(--r-md)] border border-[var(--c-border)] hover:border-[var(--c-border-strong)] bg-[var(--c-bg-input)] font-mono text-[12px] text-[var(--c-text)] transition-colors duration-150 focus:outline-none focus:border-[var(--c-primary)]"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="block text-[12px] font-medium text-[var(--c-text-secondary)]">
              扫描模式
            </label>
            <AegisSelect
              value={newTaskMode}
              onChange={(v) => setNewTaskMode(v as ScanScheduleMode)}
              groupLabel="扫描模式"
              options={[
                { value: 'manual', label: '手动' },
                { value: 'scheduled', label: '定时' },
              ]}
              className="w-full"
            />
          </div>
        </div>
      </AegisDialog>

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
