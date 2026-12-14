import React, { useEffect, useMemo, useState } from 'react';
import {
  AlignLeft,
  Calendar,
  Check,
  ChevronUp,
  Hash,
  ListFilter,
  Lock,
  Pencil,
  Plus,
  Tag,
  Trash2,
  Type,
  X,
} from 'lucide-react';
import {
  AegisButton,
  AegisEmptyState,
  AegisInput,
  AegisModal,
  AegisSelect,
  AegisSwitch,
  AegisTabs,
  AegisTextarea,
} from '../ui';
import {
  parseTagFieldValue,
  serializeTagFieldValue,
  SYSTEM_VULN_FIELDS,
  VulnCustomFieldDef,
  VulnCustomFieldType,
} from '../../data/vulnCustomFields';
import { VulnerabilityRecord } from '../../types/aegis';
import { useRiskDiscovery } from '../../context/RiskDiscoveryContext';

interface VulnCustomFieldsModalProps {
  open: boolean;
  onClose: () => void;
  vulnRecords: VulnerabilityRecord[];
  onNotify?: (tone: 'success' | 'info' | 'error', title: string, description?: string) => void;
}

type ModalTab = 'custom' | 'system';

const FIELD_TYPE_OPTIONS: Array<{
  value: VulnCustomFieldType;
  label: string;
  hint: string;
}> = [
  { value: 'tags', label: '多标签', hint: '支持自由输入与推荐快捷标签，如漏洞标签、影响范围' },
  { value: 'text', label: '单行文本', hint: '短文本输入，如整改工单号、责任人' },
  { value: 'textarea', label: '多行文本', hint: '长文本说明，如处置备注、误报核销依据' },
  { value: 'select', label: '下拉单选', hint: '预设可选枚举值，保证填报规范' },
  { value: 'number', label: '数字', hint: '数值字段，如 SLA 天数、影响实例数' },
  { value: 'date', label: '日期', hint: '日期选择，如计划修复日期、复测截止日' },
];

const FIELD_TYPE_LABEL: Record<VulnCustomFieldType, string> = {
  tags: '多标签',
  text: '单行文本',
  textarea: '多行文本',
  select: '下拉单选',
  number: '数字',
  date: '日期',
};

const FIELD_TYPE_ICON: Record<
  VulnCustomFieldType,
  React.ComponentType<{ className?: string }>
> = {
  tags: Tag,
  text: Type,
  textarea: AlignLeft,
  select: ListFilter,
  number: Hash,
  date: Calendar,
};

interface FieldDraft {
  label: string;
  fieldType: VulnCustomFieldType;
  options: string[];
  optionInput: string;
  required: boolean;
  placeholder: string;
}

function createEmptyDraft(): FieldDraft {
  return {
    label: '',
    fieldType: 'text',
    options: [],
    optionInput: '',
    required: false,
    placeholder: '',
  };
}

function draftFromField(field: VulnCustomFieldDef): FieldDraft {
  return {
    label: field.label,
    fieldType: field.fieldType,
    options: field.options ? [...field.options] : [],
    optionInput: '',
    required: field.required,
    placeholder: field.placeholder ?? '',
  };
}

function appendParsedOptions(draft: FieldDraft): FieldDraft {
  const parsed = draft.optionInput
    .split(/[,，\n]/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (parsed.length === 0) return draft;
  const next = [...draft.options];
  parsed.forEach((opt) => {
    if (!next.includes(opt)) next.push(opt);
  });
  return { ...draft, options: next, optionInput: '' };
}

function resolveOptions(target: FieldDraft): string[] {
  const next = [...target.options];
  if ((target.fieldType === 'select' || target.fieldType === 'tags') && target.optionInput.trim()) {
    target.optionInput
      .split(/[,，\n]/)
      .map((s) => s.trim())
      .filter(Boolean)
      .forEach((opt) => {
        if (!next.includes(opt)) next.push(opt);
      });
  }
  return next;
}

interface OptionsEditorProps {
  draft: FieldDraft;
  onChange: (updater: (prev: FieldDraft) => FieldDraft) => void;
  onClearError: () => void;
}

function OptionsEditor({ draft, onChange, onClearError }: OptionsEditorProps) {
  const isTags = draft.fieldType === 'tags';

  const handleAppend = () => {
    onChange((prev) => appendParsedOptions(prev));
    onClearError();
  };

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
          {isTags ? '推荐快捷标签（可选）' : '下拉可选项'}{' '}
          {!isTags && <span className="text-rose-500">*</span>}
        </span>
        <span className="text-[11px] font-mono tabular-nums text-slate-400 dark:text-slate-500">
          已配置 {draft.options.length} 项
        </span>
      </div>
      <div className="flex items-center gap-2">
        <div className="flex-1 min-w-0">
          <AegisInput
            value={draft.optionInput}
            onChange={(e) => {
              onChange((prev) => ({ ...prev, optionInput: e.target.value }));
              onClearError();
            }}
            onClear={() => {
              onChange((prev) => ({ ...prev, optionInput: '' }));
              onClearError();
            }}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                e.preventDefault();
                handleAppend();
              }
            }}
            placeholder={
              isTags
                ? '输入推荐标签后按 Enter（支持逗号分隔，如：互联网暴露, 核心资产, 待复测）'
                : '输入选项后按 Enter（支持逗号分隔批量添加，如：待复测, 复测通过, 仍存在风险）'
            }
          />
        </div>
        <AegisButton
          type="button"
          size="default"
          variant="default"
          onClick={handleAppend}
          className="h-[31px]"
        >
          {isTags ? '添加标签' : '添加选项'}
        </AegisButton>
      </div>
      {draft.options.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {draft.options.map((opt) => (
            <span
              key={opt}
              className={`inline-flex items-center gap-1 h-[25px] pl-2.5 pr-1.5 rounded-md border text-xs ${
                isTags
                  ? 'border-violet-200/85 dark:border-violet-400/25 bg-violet-50/75 dark:bg-violet-500/15 text-violet-700 dark:text-violet-200'
                  : 'border-slate-200/90 dark:border-white/[0.1] bg-white dark:bg-slate-900/75 text-slate-700 dark:text-slate-200'
              }`}
            >
              <span>{opt}</span>
              <button
                type="button"
                onClick={() =>
                  onChange((prev) => ({
                    ...prev,
                    options: prev.options.filter((item) => item !== opt),
                  }))
                }
                aria-label={`移除选项 ${opt}`}
                className="p-0.5 rounded text-slate-400 hover:text-rose-600 dark:hover:text-rose-400 transition-colors cursor-pointer"
              >
                <X className="w-3 h-3" />
              </button>
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

export function VulnCustomFieldsModal({
  open,
  onClose,
  vulnRecords,
  onNotify,
}: VulnCustomFieldsModalProps) {
  const {
    customVulnFields,
    addCustomVulnField,
    updateCustomVulnField,
    deleteCustomVulnField,
  } = useRiskDiscovery();

  const [activeTab, setActiveTab] = useState<ModalTab>('custom');

  // 顶部内联新增面板状态（不跳转页面）
  const [addOpen, setAddOpen] = useState(false);
  const [addDraft, setAddDraft] = useState<FieldDraft>(createEmptyDraft);
  const [addError, setAddError] = useState<string | null>(null);

  // 原位行内编辑状态
  const [editingFieldId, setEditingFieldId] = useState<string | null>(null);
  const [editDraft, setEditDraft] = useState<FieldDraft>(createEmptyDraft);
  const [editError, setEditError] = useState<string | null>(null);

  // 原位删除二次确认
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);

  useEffect(() => {
    if (!open) {
      setAddOpen(false);
      setAddDraft(createEmptyDraft());
      setAddError(null);
      setEditingFieldId(null);
      setEditDraft(createEmptyDraft());
      setEditError(null);
      setConfirmDeleteId(null);
    }
  }, [open]);

  const filledCountByFieldId = useMemo(() => {
    const map: Record<string, number> = {};
    customVulnFields.forEach((f) => {
      map[f.id] = 0;
    });
    vulnRecords.forEach((vuln) => {
      Object.entries(vuln.customFields ?? {}).forEach(([fieldId, val]) => {
        if (String(val ?? '').trim() && fieldId in map) {
          map[fieldId] += 1;
        }
      });
    });
    return map;
  }, [vulnRecords, customVulnFields]);

  const openTopAddPanel = () => {
    setActiveTab('custom');
    setEditingFieldId(null);
    setEditError(null);
    setConfirmDeleteId(null);
    setAddDraft(createEmptyDraft());
    setAddError(null);
    setAddOpen(true);
  };

  const closeTopAddPanel = () => {
    setAddOpen(false);
    setAddError(null);
  };

  const startInlineEdit = (field: VulnCustomFieldDef) => {
    setAddOpen(false);
    setAddError(null);
    setConfirmDeleteId(null);
    setEditingFieldId(field.id);
    setEditDraft(draftFromField(field));
    setEditError(null);
  };

  const cancelInlineEdit = () => {
    setEditingFieldId(null);
    setEditError(null);
  };

  const handleAddSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const finalOptions = resolveOptions(addDraft);
    const res = addCustomVulnField({
      label: addDraft.label,
      fieldType: addDraft.fieldType,
      options:
        addDraft.fieldType === 'select' || addDraft.fieldType === 'tags'
          ? finalOptions
          : undefined,
      required: addDraft.required,
      placeholder: addDraft.placeholder,
    });
    if (!res.ok) {
      setAddError(res.error ?? '添加自定义字段失败');
      return;
    }
    const created = res.field!;
    setAddOpen(false);
    setAddDraft(createEmptyDraft());
    setAddError(null);
    onNotify?.(
      'success',
      `已新增字段「${created.label}」`,
      '已同步至添加漏洞弹框与漏洞详情。'
    );
  };

  const handleEditSubmit = (e: React.FormEvent, fieldId: string) => {
    e.preventDefault();
    const finalOptions = resolveOptions(editDraft);
    const res = updateCustomVulnField(fieldId, {
      label: editDraft.label,
      fieldType: editDraft.fieldType,
      options:
        editDraft.fieldType === 'select' || editDraft.fieldType === 'tags'
          ? finalOptions
          : undefined,
      required: editDraft.required,
      placeholder: editDraft.placeholder,
    });
    if (!res.ok) {
      setEditError(res.error ?? '更新字段失败');
      return;
    }
    const updated = res.field!;
    setEditingFieldId(null);
    setEditError(null);
    onNotify?.(
      'success',
      `已更新字段「${updated.label}」`,
      '添加漏洞弹框与漏洞详情已同步更新。'
    );
  };

  const handleDeleteField = (field: VulnCustomFieldDef) => {
    const removed = deleteCustomVulnField(field.id);
    setConfirmDeleteId(null);
    if (editingFieldId === field.id) {
      setEditingFieldId(null);
    }
    if (removed) {
      onNotify?.(
        'success',
        `已删除字段「${removed.label}」`,
        '已从表单与详情中移除，漏洞列表与系统自带字段不受影响。'
      );
    }
  };

  return (
    <AegisModal
      open={open}
      onClose={onClose}
      size="wide"
      title="字段管理"
      subtitle="自定义字段仅在添加漏洞弹框与漏洞详情中展示，不作为漏洞列表列显示"
      footerLeft={
        <span className="text-[11.5px] text-slate-500 dark:text-slate-400 font-mono tabular-nums">
          自定义 {customVulnFields.length} 项 · 系统自带 {SYSTEM_VULN_FIELDS.length} 项
        </span>
      }
      footer={
        <AegisButton variant="default" onClick={onClose}>
          关闭
        </AegisButton>
      }
    >
      {/* 顶栏导航：左对齐下划线 Tab + 右侧单入口新增触发 */}
      <div className="-mx-6 -mt-6 px-6 bg-slate-50/55 dark:bg-white/[0.02] border-b border-slate-200/80 dark:border-white/[0.08] flex items-center justify-between gap-4">
        <AegisTabs
          variant="underline"
          ariaLabel="漏洞字段类型视图切换"
          className="border-b-0"
          value={activeTab}
          onChange={(nextTab) => {
            setActiveTab(nextTab);
            setConfirmDeleteId(null);
          }}
          items={[
            { id: 'custom', label: '自定义字段', count: customVulnFields.length },
            { id: 'system', label: '系统自带字段', count: SYSTEM_VULN_FIELDS.length, icon: Lock },
          ]}
        />

        {activeTab === 'custom' &&
          (addOpen ? (
            <AegisButton
              variant="text"
              size="table"
              leftIcon={<ChevronUp className="w-3.5 h-3.5" />}
              onClick={closeTopAddPanel}
            >
              收起面板
            </AegisButton>
          ) : (
            <AegisButton
              variant="primary"
              size="table"
              leftIcon={<Plus className="w-3.5 h-3.5" />}
              onClick={openTopAddPanel}
            >
              新增字段
            </AegisButton>
          ))}
      </div>

      {activeTab === 'custom' ? (
        <div className="space-y-4">
          {/* 顶部内联新增区 */}
          {addOpen && (
            <form
              onSubmit={handleAddSubmit}
              className="-mx-6 px-6 py-4 bg-violet-50/40 dark:bg-violet-500/[0.05] border-b border-violet-200/70 dark:border-violet-500/20 space-y-3.5"
            >
              <div className="flex items-center justify-between gap-3">
                <span className="text-xs font-semibold text-slate-900 dark:text-white">
                  新增自定义字段
                </span>
                <span className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                  {FIELD_TYPE_OPTIONS.find((o) => o.value === addDraft.fieldType)?.hint}
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-[minmax(0,1fr)_168px_124px] gap-3 items-end">
                <AegisInput
                  label="字段名称"
                  required
                  autoFocus
                  value={addDraft.label}
                  onChange={(e) => {
                    setAddDraft((prev) => ({ ...prev, label: e.target.value }));
                    setAddError(null);
                  }}
                  onClear={() => {
                    setAddDraft((prev) => ({ ...prev, label: '' }));
                    setAddError(null);
                  }}
                  placeholder="例如：整改工单号、复测结论、关联应用"
                />

                <AegisSelect
                  label="字段类型"
                  variant="standard"
                  value={addDraft.fieldType}
                  onChange={(val) => {
                    setAddDraft((prev) => ({
                      ...prev,
                      fieldType: val as VulnCustomFieldType,
                    }));
                    setAddError(null);
                  }}
                  options={FIELD_TYPE_OPTIONS.map((o) => ({
                    value: o.value,
                    label: o.label,
                  }))}
                />

                <div className="space-y-1.5">
                  <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    校验规则
                  </span>
                  <div className="h-[31px] px-3 rounded-xl border border-slate-200/90 dark:border-slate-700/80 bg-white dark:bg-slate-900/90 flex items-center justify-between gap-2">
                    <span className="text-xs text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      必填
                    </span>
                    <AegisSwitch
                      size="sm"
                      checked={addDraft.required}
                      onChange={(checked) =>
                        setAddDraft((prev) => ({ ...prev, required: checked }))
                      }
                    />
                  </div>
                </div>
              </div>

              {(addDraft.fieldType === 'select' || addDraft.fieldType === 'tags') && (
                <OptionsEditor
                  draft={addDraft}
                  onChange={setAddDraft}
                  onClearError={() => setAddError(null)}
                />
              )}

              <div className="grid grid-cols-1 sm:grid-cols-[minmax(0,1fr)_auto] gap-3 items-end">
                <AegisInput
                  label="输入提示（可选）"
                  value={addDraft.placeholder}
                  onChange={(e) =>
                    setAddDraft((prev) => ({ ...prev, placeholder: e.target.value }))
                  }
                  onClear={() =>
                    setAddDraft((prev) => ({ ...prev, placeholder: '' }))
                  }
                  placeholder="填写添加漏洞表单占位提示文案"
                />

                <div className="flex items-center justify-end gap-2">
                  <AegisButton
                    type="button"
                    size="default"
                    variant="default"
                    onClick={closeTopAddPanel}
                    className="h-[31px]"
                  >
                    取消
                  </AegisButton>
                  <AegisButton
                    type="submit"
                    size="default"
                    variant="primary"
                    leftIcon={<Check className="w-3.5 h-3.5" />}
                    className="h-[31px]"
                  >
                    确认添加
                  </AegisButton>
                </div>
              </div>

              {addError && (
                <p className="text-xs text-rose-600 dark:text-rose-400">{addError}</p>
              )}
            </form>
          )}

          {/* 非表格形态字段卡片流 */}
          <div className={addOpen ? 'pt-1' : 'pt-4'}>
            {customVulnFields.length === 0 ? (
              <AegisEmptyState
                variant="glass"
                title="暂无自定义字段"
                description="点击右上角「新增字段」即可在顶部快速创建，保存后自动联动添加漏洞弹框与漏洞详情。"
                actionLabel="新增第一个字段"
                onAction={openTopAddPanel}
              />
            ) : (
              <div className="space-y-2.5">
                {customVulnFields.map((field) => {
                  const TypeIcon = FIELD_TYPE_ICON[field.fieldType];
                  const isEditing = editingFieldId === field.id;
                  const isConfirmingDelete = confirmDeleteId === field.id;
                  const filledCount = filledCountByFieldId[field.id] ?? 0;

                  if (isEditing) {
                    return (
                      <form
                        key={field.id}
                        onSubmit={(e) => handleEditSubmit(e, field.id)}
                        className="rounded-xl border border-violet-400/75 dark:border-violet-500/45 bg-violet-50/25 dark:bg-violet-500/[0.05] p-4 space-y-3.5 transition-all"
                      >
                        <div className="flex items-center justify-between gap-3">
                          <div className="flex items-center gap-2 min-w-0">
                            <TypeIcon className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300 shrink-0" />
                            <span className="text-xs font-semibold text-slate-900 dark:text-white truncate">
                              编辑字段 · {field.label}
                            </span>
                          </div>
                          <label className="inline-flex items-center gap-2 cursor-pointer select-none shrink-0">
                            <span className="text-xs text-slate-600 dark:text-slate-300">
                              设为必填
                            </span>
                            <AegisSwitch
                              size="sm"
                              checked={editDraft.required}
                              onChange={(checked) =>
                                setEditDraft((prev) => ({ ...prev, required: checked }))
                              }
                            />
                          </label>
                        </div>

                        <div className="grid grid-cols-1 sm:grid-cols-[minmax(0,1fr)_168px] gap-3 items-start">
                          <AegisInput
                            label="字段名称"
                            required
                            autoFocus
                            value={editDraft.label}
                            onChange={(e) => {
                              setEditDraft((prev) => ({
                                ...prev,
                                label: e.target.value,
                              }));
                              setEditError(null);
                            }}
                            onClear={() => {
                              setEditDraft((prev) => ({ ...prev, label: '' }));
                              setEditError(null);
                            }}
                            placeholder="输入字段名称"
                          />
                          <AegisSelect
                            label="字段类型"
                            variant="standard"
                            value={editDraft.fieldType}
                            onChange={(val) => {
                              setEditDraft((prev) => ({
                                ...prev,
                                fieldType: val as VulnCustomFieldType,
                              }));
                              setEditError(null);
                            }}
                            options={FIELD_TYPE_OPTIONS.map((o) => ({
                              value: o.value,
                              label: o.label,
                            }))}
                          />
                        </div>

                        {(editDraft.fieldType === 'select' || editDraft.fieldType === 'tags') && (
                          <OptionsEditor
                            draft={editDraft}
                            onChange={setEditDraft}
                            onClearError={() => setEditError(null)}
                          />
                        )}

                        <AegisInput
                          label="输入提示（可选）"
                          value={editDraft.placeholder}
                          onChange={(e) =>
                            setEditDraft((prev) => ({
                              ...prev,
                              placeholder: e.target.value,
                            }))
                          }
                          onClear={() =>
                            setEditDraft((prev) => ({ ...prev, placeholder: '' }))
                          }
                          placeholder="填写添加漏洞表单占位提示文案"
                        />

                        {editError && (
                          <p className="text-xs text-rose-600 dark:text-rose-400">
                            {editError}
                          </p>
                        )}

                        <div className="pt-2.5 border-t border-slate-200/75 dark:border-white/[0.08] flex items-center justify-between gap-3">
                          <span className="text-[11px] text-slate-400 dark:text-slate-500 font-mono tabular-nums">
                            当前已填 {filledCount} / {vulnRecords.length} 条漏洞
                          </span>
                          <div className="flex items-center gap-2 shrink-0">
                            <AegisButton
                              type="button"
                              size="table"
                              variant="default"
                              onClick={cancelInlineEdit}
                            >
                              取消
                            </AegisButton>
                            <AegisButton
                              type="submit"
                              size="table"
                              variant="primary"
                              leftIcon={<Check className="w-3.5 h-3.5" />}
                            >
                              保存修改
                            </AegisButton>
                          </div>
                        </div>
                      </form>
                    );
                  }

                  const secondaryDetail =
                    field.fieldType === 'select' && field.options?.length
                      ? `选项：${field.options.join(' / ')}`
                      : field.fieldType === 'tags' && field.options?.length
                        ? `推荐标签：${field.options.join(' · ')}`
                        : field.placeholder
                          ? `提示：${field.placeholder}`
                          : null;

                  return (
                    <div
                      key={field.id}
                      className="group rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-white dark:bg-white/[0.025] hover:border-slate-300/95 dark:hover:border-white/[0.16] hover:bg-slate-50/45 dark:hover:bg-white/[0.04] px-4 py-3 transition-all duration-150"
                    >
                      <div className="flex items-center justify-between gap-4">
                        <div className="min-w-0 flex-1 space-y-1">
                          <div className="flex items-center gap-2 min-w-0">
                            <TypeIcon className="w-3.5 h-3.5 text-slate-400 dark:text-slate-500 shrink-0" />
                            <span className="text-[13.5px] font-semibold text-slate-900 dark:text-white truncate">
                              {field.label}
                            </span>
                            <span
                              className="text-slate-300 dark:text-slate-600 shrink-0"
                              aria-hidden="true"
                            >
                              ·
                            </span>
                            <span className="text-xs text-slate-500 dark:text-slate-400 shrink-0 whitespace-nowrap">
                              {FIELD_TYPE_LABEL[field.fieldType]}
                            </span>
                            {field.required && (
                              <>
                                <span
                                  className="text-slate-300 dark:text-slate-600 shrink-0"
                                  aria-hidden="true"
                                >
                                  ·
                                </span>
                                <span className="text-[11.5px] font-medium text-rose-600 dark:text-rose-400 shrink-0 whitespace-nowrap">
                                  必填
                                </span>
                              </>
                            )}
                          </div>

                          {secondaryDetail && (
                            <p
                              title={secondaryDetail}
                              className="pl-[22px] text-[12px] text-slate-400 dark:text-slate-500 truncate"
                            >
                              {secondaryDetail}
                            </p>
                          )}
                        </div>

                        <div className="flex items-center gap-3.5 shrink-0">
                          <span className="hidden sm:inline font-mono text-xs text-slate-400 dark:text-slate-500 tabular-nums whitespace-nowrap">
                            {filledCount} / {vulnRecords.length} 条
                          </span>

                          <span
                            className="hidden sm:inline-block h-3.5 w-px bg-slate-200/80 dark:bg-white/[0.08]"
                            aria-hidden="true"
                          />

                          {isConfirmingDelete ? (
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => handleDeleteField(field)}
                                className="h-[26px] px-2.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-[11.5px] font-medium transition-colors whitespace-nowrap cursor-pointer"
                              >
                                确认删除
                              </button>
                              <button
                                type="button"
                                onClick={() => setConfirmDeleteId(null)}
                                className="h-[26px] px-2 rounded-lg text-[11.5px] text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-white/[0.08] transition-colors whitespace-nowrap cursor-pointer"
                              >
                                取消
                              </button>
                            </div>
                          ) : (
                            <div className="inline-flex items-center gap-1">
                              <button
                                type="button"
                                onClick={() => startInlineEdit(field)}
                                className="inline-flex items-center gap-1 h-7 px-2.5 rounded-lg text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-violet-700 dark:hover:text-violet-300 hover:bg-violet-500/[0.08] transition-colors whitespace-nowrap cursor-pointer"
                              >
                                <Pencil className="w-3 h-3" />
                                <span>编辑</span>
                              </button>
                              <button
                                type="button"
                                onClick={() => setConfirmDeleteId(field.id)}
                                className="inline-flex items-center gap-1 h-7 px-2 rounded-lg text-xs font-medium text-slate-400 dark:text-slate-500 hover:text-rose-600 dark:hover:text-rose-400 hover:bg-rose-500/[0.08] transition-colors whitespace-nowrap cursor-pointer"
                              >
                                <Trash2 className="w-3 h-3" />
                                <span>删除</span>
                              </button>
                            </div>
                          )}
                        </div>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      ) : (
        /* 系统自带字段：非表格双列清单卡片 */
        <div className="pt-4 space-y-3">
          <p className="text-xs text-slate-500 dark:text-slate-400">
            系统自带字段用于驱动漏洞列表展示、等级评分与防护规则关联，默认锁定只读，不可编辑或删除。
          </p>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
            {SYSTEM_VULN_FIELDS.map((field) => {
              const scopes = [
                field.showInTable ? '列表' : null,
                field.showInForm ? '表单' : null,
                field.showInDetail ? '详情' : null,
              ]
                .filter(Boolean)
                .join(' · ');

              return (
                <div
                  key={field.key}
                  className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/55 dark:bg-white/[0.02] px-3.5 py-3 space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-1.5 min-w-0">
                      <span className="text-[13px] font-semibold text-slate-900 dark:text-white truncate">
                        {field.label}
                      </span>
                      <Lock
                        className="w-3 h-3 text-slate-400 dark:text-slate-500 shrink-0"
                        aria-label="系统锁定字段"
                      />
                    </div>
                    <span className="text-[11px] text-slate-400 dark:text-slate-500 shrink-0 whitespace-nowrap">
                      {scopes}
                    </span>
                  </div>
                  <p className="text-[11.5px] text-slate-500 dark:text-slate-400 leading-relaxed line-clamp-1">
                    <span className="text-slate-700 dark:text-slate-300 font-medium">
                      {field.fieldTypeLabel}
                    </span>
                    <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                    <span>{field.note}</span>
                  </p>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </AegisModal>
  );
}

interface VulnCustomFieldInputProps {
  field: VulnCustomFieldDef;
  value: string;
  onChange: (nextVal: string) => void;
}

export function VulnCustomFieldInput({
  field,
  value,
  onChange,
}: VulnCustomFieldInputProps) {
  const [tagDraft, setTagDraft] = useState('');

  if (field.fieldType === 'tags') {
    const selectedTags = parseTagFieldValue(value);
    const presets = (field.options ?? []).filter((opt) => !selectedTags.includes(opt));

    const commitTag = (raw: string) => {
      const additions = parseTagFieldValue(raw);
      if (additions.length === 0) return;
      const merged = Array.from(new Set([...selectedTags, ...additions]));
      onChange(serializeTagFieldValue(merged));
      setTagDraft('');
    };

    const removeTag = (target: string) => {
      onChange(serializeTagFieldValue(selectedTags.filter((t) => t !== target)));
    };

    return (
      <div className="space-y-2">
        <div className="flex items-center gap-2">
          <div className="flex-1 min-w-0">
            <AegisInput
              value={tagDraft}
              onChange={(e) => setTagDraft(e.target.value)}
              onClear={() => setTagDraft('')}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  commitTag(tagDraft);
                }
              }}
              placeholder={field.placeholder || '输入标签后按回车添加，支持逗号分隔'}
            />
          </div>
          <AegisButton
            type="button"
            variant="default"
            size="table"
            onClick={() => commitTag(tagDraft)}
          >
            添加标签
          </AegisButton>
        </div>

        {(selectedTags.length > 0 || presets.length > 0) && (
          <div className="flex flex-wrap items-center gap-1.5">
            {selectedTags.map((tag) => (
              <span
                key={tag}
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11.5px] font-medium bg-violet-50 text-violet-700 border border-violet-200/80 dark:bg-violet-500/15 dark:text-violet-300 dark:border-violet-400/25"
              >
                <span>{tag}</span>
                <button
                  type="button"
                  onClick={() => removeTag(tag)}
                  className="hover:text-rose-600 cursor-pointer"
                  aria-label={`移除标签 ${tag}`}
                >
                  <X className="w-3 h-3" />
                </button>
              </span>
            ))}
            {presets.map((preset) => (
              <button
                key={preset}
                type="button"
                onClick={() => commitTag(preset)}
                className="inline-flex items-center gap-0.5 px-2 py-0.5 rounded-md text-[11px] text-slate-500 hover:text-violet-700 bg-slate-100/80 hover:bg-violet-50 dark:bg-white/[0.05] dark:text-slate-400 dark:hover:text-violet-300 transition-colors cursor-pointer"
              >
                <Plus className="w-2.5 h-2.5" />
                <span>{preset}</span>
              </button>
            ))}
          </div>
        )}
      </div>
    );
  }

  if (field.fieldType === 'select') {
    return (
      <AegisSelect
        variant="standard"
        clearable
        value={value}
        placeholder={field.placeholder || `请选择${field.label}`}
        onChange={onChange}
        options={(field.options ?? []).map((opt) => ({
          value: opt,
          label: opt,
        }))}
      />
    );
  }

  if (field.fieldType === 'textarea') {
    return (
      <AegisTextarea
        rows={2}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={field.placeholder || `请输入${field.label}`}
      />
    );
  }

  if (field.fieldType === 'date') {
    return (
      <input
        type="date"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={field.placeholder}
        className="h-[31px] w-full rounded-xl border border-slate-200/90 dark:border-slate-700/80 bg-white dark:bg-slate-900/90 px-3 text-xs font-mono tabular-nums text-slate-800 dark:text-slate-100 focus:outline-none focus:border-violet-500 dark:focus:border-violet-400 focus:ring-2 focus:ring-violet-500/20 transition-colors"
      />
    );
  }

  return (
    <AegisInput
      type={field.fieldType === 'number' ? 'number' : 'text'}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      onClear={() => onChange('')}
      placeholder={field.placeholder || `请输入${field.label}`}
    />
  );
}

