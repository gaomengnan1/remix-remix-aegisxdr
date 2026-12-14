import React, { useEffect, useMemo, useState } from 'react';
import {
  Check,
  ChevronDown,
  ChevronRight,
  Plus,
  SlidersHorizontal,
  X,
} from 'lucide-react';
import {
  AegisButton,
  AegisInput,
  AegisModal,
  AegisSelect,
  AegisSwitch,
} from '../ui';
import {
  ASSET_IMPORTANCE_LEVELS,
  AssetCategory,
  AssetCustomFieldDef,
  AssetCustomFieldType,
  AssetImportanceLevel,
  AssetListRecord,
  computeAssetRiskScore,
  getAssetRiskMeta,
  mapImportanceToCriticality,
  matchAssetExposures,
  matchPortExposures,
} from '../../data/assetListData';
import { inferSubnet24FromIp, isRfc1918Ip } from '../../data/baselineLearning';
import { OBJECT_OWNERS } from '../../data/objectCatalogData';
import { useRiskDiscovery } from '../../context/RiskDiscoveryContext';

interface AssetFormModalProps {
  open: boolean;
  mode: 'add' | 'edit';
  editingAsset?: AssetListRecord | null;
  onClose: () => void;
  onOpenFieldManager: () => void;
  onSaved: (result: {
    mode: 'add' | 'edit';
    asset: AssetListRecord;
    inRfc1918?: boolean;
    subnetAdded?: boolean;
  }) => void;
  onFieldCreated?: (field: AssetCustomFieldDef) => void;
}

const IMPORTANCE_OPTION_META: Record<
  AssetImportanceLevel,
  { hint: string; activeClass: string }
> = {
  重点: {
    hint: '核心保障',
    activeClass:
      'bg-rose-500/12 text-rose-700 dark:bg-rose-500/20 dark:text-rose-300 border-rose-300/90 dark:border-rose-500/45 ring-1 ring-rose-500/20 font-semibold',
  },
  一级: {
    hint: '关键业务',
    activeClass:
      'bg-violet-500/12 text-violet-700 dark:bg-violet-500/20 dark:text-violet-300 border-violet-300/90 dark:border-violet-500/45 ring-1 ring-violet-500/20 font-semibold',
  },
  二级: {
    hint: '重要系统',
    activeClass:
      'bg-amber-500/12 text-amber-700 dark:bg-amber-500/20 dark:text-amber-300 border-amber-300/90 dark:border-amber-500/45 ring-1 ring-amber-500/20 font-semibold',
  },
  三级: {
    hint: '一般资产',
    activeClass:
      'bg-slate-900 text-white dark:bg-white dark:text-slate-900 border-slate-900 dark:border-white font-semibold',
  },
};

const QUICK_OWNER_NAMES = Array.from(
  new Set(['安全运营部', '基础运维部', ...OBJECT_OWNERS.map((o) => o.name)])
).slice(0, 4);

export function AssetFormModal({
  open,
  mode,
  editingAsset,
  onClose,
  onOpenFieldManager,
  onSaved,
  onFieldCreated,
}: AssetFormModalProps) {
  const {
    subnetCatalog,
    customAssetFields,
    exposureAssets,
    addAssetRecord,
    updateAssetRecord,
    addCustomAssetField,
  } = useRiskDiscovery();

  // 5 核心自带字段
  const [ip, setIp] = useState('');
  const [subnet, setSubnet] = useState('');
  const [securityZone, setSecurityZone] = useState('');
  const [customZoneMode, setCustomZoneMode] = useState(false);
  const [subnetEdited, setSubnetEdited] = useState(false);
  const [systemName, setSystemName] = useState('');
  const [owner, setOwner] = useState('');
  const [importanceLevel, setImportanceLevel] = useState<AssetImportanceLevel>('二级');

  // 补充系统属性（可折叠）
  const [showExtraSystem, setShowExtraSystem] = useState(false);
  const [name, setName] = useState('');
  const [os, setOs] = useState('Linux 5.15 LTS');
  const [osHost, setOsHost] = useState('linux-custom');
  const [category, setCategory] = useState<AssetCategory>('主机');
  const [agentStatus, setAgentStatus] = useState<AssetListRecord['agentStatus']>('未部署');

  // 自定义字段值
  const [customValues, setCustomValues] = useState<Record<string, string>>({});
  const [submitError, setSubmitError] = useState<string | null>(null);

  // 内联快速新增自定义字段
  const [quickFieldOpen, setQuickFieldOpen] = useState(false);
  const [quickFieldLabel, setQuickFieldLabel] = useState('');
  const [quickFieldType, setQuickFieldType] = useState<AssetCustomFieldType>('text');
  const [quickFieldOptions, setQuickFieldOptions] = useState('');
  const [quickFieldRequired, setQuickFieldRequired] = useState(false);
  const [quickFieldError, setQuickFieldError] = useState<string | null>(null);

  // 初始化表单数据
  useEffect(() => {
    if (!open) return;
    setSubmitError(null);
    setQuickFieldOpen(false);
    setQuickFieldError(null);
    setQuickFieldLabel('');
    setQuickFieldType('text');
    setQuickFieldOptions('');
    setQuickFieldRequired(false);

    if (mode === 'edit' && editingAsset) {
      setIp(editingAsset.ip);
      setSubnet(editingAsset.subnet);
      setSecurityZone(editingAsset.securityZone);
      const inCatalog = subnetCatalog.some((s) => s.cidr === editingAsset.subnet);
      setCustomZoneMode(!inCatalog);
      setSubnetEdited(true);
      setSystemName(editingAsset.systemName);
      setOwner(editingAsset.owner);
      setImportanceLevel(editingAsset.importanceLevel);
      setName(editingAsset.name);
      setOs(editingAsset.os);
      setOsHost(editingAsset.osHost);
      setCategory(editingAsset.category);
      setAgentStatus(editingAsset.agentStatus);
      setShowExtraSystem(false);

      const initialCustom: Record<string, string> = {};
      customAssetFields.forEach((f) => {
        initialCustom[f.id] = editingAsset.customFields?.[f.id] ?? '';
      });
      setCustomValues(initialCustom);
    } else {
      const defaultCatalog = subnetCatalog[0];
      setIp('');
      setSubnet(defaultCatalog?.cidr ?? '');
      setSecurityZone(defaultCatalog?.zone ?? '内网业务区');
      setCustomZoneMode(false);
      setSubnetEdited(false);
      setSystemName('');
      setOwner('安全运营部');
      setImportanceLevel('二级');
      setName('');
      setOs('Linux 5.15 LTS');
      setOsHost('linux-custom');
      setCategory('主机');
      setAgentStatus('未部署');
      setShowExtraSystem(false);

      const initialCustom: Record<string, string> = {};
      customAssetFields.forEach((f) => {
        if (f.defaultValue) initialCustom[f.id] = f.defaultValue;
      });
      setCustomValues(initialCustom);
    }
    // Only reset when opening or switching target asset
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, mode, editingAsset?.id]);

  // 当字段管理新增自定义字段时，自动补全默认值（保留当前已输入内容）
  useEffect(() => {
    if (!open) return;
    setCustomValues((prev) => {
      const next = { ...prev };
      customAssetFields.forEach((f) => {
        if (!(f.id in next) && f.defaultValue) {
          next[f.id] = f.defaultValue;
        }
      });
      return next;
    });
  }, [customAssetFields, open]);

  const securityZoneSelectOptions = useMemo(
    () => [
      ...subnetCatalog.map((item) => ({
        value: item.cidr,
        label: `${item.zone} · ${item.cidr}`,
      })),
      { value: '__custom__', label: '自定义安全域 / 按 IP 自动推导' },
    ],
    [subnetCatalog]
  );

  const handleIpChange = (val: string) => {
    setIp(val);
    setSubmitError(null);
    if (mode === 'add' && !subnetEdited && (customZoneMode || !subnet)) {
      const inferred = inferSubnet24FromIp(val);
      setSubnet(inferred);
      if (inferred) {
        setSecurityZone(isRfc1918Ip(val.trim()) ? '内网业务区' : 'DMZ 接入区');
      }
    }
  };

  const handleZoneSelectChange = (val: string) => {
    setSubmitError(null);
    if (val === '__custom__') {
      setCustomZoneMode(true);
      if (mode === 'add' && ip.trim()) {
        const inferred = inferSubnet24FromIp(ip);
        if (inferred) setSubnet(inferred);
      }
      return;
    }
    setCustomZoneMode(false);
    setSubnetEdited(true);
    setSubnet(val);
    const matched = subnetCatalog.find((s) => s.cidr === val);
    if (matched) {
      setSecurityZone(matched.zone);
    }
  };

  const handleQuickCreateField = () => {
    const parsedOptions =
      quickFieldType === 'select'
        ? quickFieldOptions
            .split(/[,，\n]/)
            .map((s) => s.trim())
            .filter(Boolean)
        : undefined;
    const res = addCustomAssetField({
      label: quickFieldLabel,
      fieldType: quickFieldType,
      options: parsedOptions,
      required: quickFieldRequired,
    });
    if (!res.ok) {
      setQuickFieldError(res.error ?? '创建字段失败');
      return;
    }
    const created = res.field!;
    setQuickFieldOpen(false);
    setQuickFieldLabel('');
    setQuickFieldType('text');
    setQuickFieldOptions('');
    setQuickFieldRequired(false);
    setQuickFieldError(null);
    onFieldCreated?.(created);
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitError(null);

    if (!ip.trim()) {
      setSubmitError('请输入资产 IP 地址');
      return;
    }
    if (!systemName.trim()) {
      setSubmitError('请输入系统名称');
      return;
    }
    if (!owner.trim()) {
      setSubmitError('请输入资产负责人');
      return;
    }

    // 校验必填自定义字段
    for (const field of customAssetFields) {
      if (field.required && !String(customValues[field.id] ?? '').trim()) {
        setSubmitError(`请填写自定义必填字段「${field.label}」`);
        return;
      }
    }

    const mappedCriticality = mapImportanceToCriticality(importanceLevel);

    if (mode === 'add') {
      const res = addAssetRecord({
        ip,
        name: name.trim() || undefined,
        systemName,
        securityZone,
        subnet,
        os,
        osHost,
        category,
        criticality: mappedCriticality,
        importanceLevel,
        owner,
        agentStatus,
        customFields: customValues,
      });
      if (!res.ok) {
        setSubmitError(res.error ?? '新增资产失败');
        return;
      }
      onSaved({
        mode: 'add',
        asset: res.asset!,
        inRfc1918: res.inRfc1918,
        subnetAdded: res.subnetAdded,
      });
      return;
    }

    if (!editingAsset) return;
    const res = updateAssetRecord({
      id: editingAsset.id,
      ip,
      name: name.trim() || editingAsset.name,
      systemName,
      securityZone,
      subnet,
      os,
      osHost,
      category,
      criticality: mappedCriticality,
      importanceLevel,
      owner,
      agentStatus,
      customFields: customValues,
    });
    if (!res.ok) {
      setSubmitError(res.error ?? '更新资产失败');
      return;
    }
    onSaved({
      mode: 'edit',
      asset: res.asset!,
    });
  };

  const formId = mode === 'add' ? 'asset-create-form' : 'asset-edit-form';
  const previewScore =
    mode === 'edit' && editingAsset
      ? (() => {
          const matchedExposures = matchAssetExposures(
            { ip: ip.trim() || editingAsset.ip, name: name.trim() || editingAsset.name },
            exposureAssets
          );
          const exposedPortCount = editingAsset.ports.filter(
            (p) => matchPortExposures(p.port, matchedExposures).length > 0
          ).length;
          return computeAssetRiskScore({
            criticality: mapImportanceToCriticality(importanceLevel),
            ports: editingAsset.ports,
            exposedPortCount,
            agentStatus,
            os,
          });
        })()
      : 0;
  const previewMeta = getAssetRiskMeta(previewScore);

  return (
    <AegisModal
      open={open}
      onClose={onClose}
      size="wide"
      title={mode === 'add' ? '新增资产' : '编辑资产'}
      subtitle={
        mode === 'add'
          ? '录入系统基础字段及自定义字段；自定义字段仅在详情与编辑中呈现，不在台账表格展示'
          : `${editingAsset?.name ?? ''} · ${editingAsset?.ip ?? ''}`
      }
      footerLeft={
        <button
          type="button"
          onClick={onOpenFieldManager}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 transition-colors whitespace-nowrap"
        >
          <SlidersHorizontal className="w-3.5 h-3.5" />
          <span>字段管理（{customAssetFields.length}）</span>
        </button>
      }
      footer={
        <div className="flex items-center justify-end gap-2">
          <AegisButton type="button" variant="default" onClick={onClose}>
            取消
          </AegisButton>
          <AegisButton
            type="submit"
            form={formId}
            variant="primary"
            disabled={!ip.trim()}
          >
            {mode === 'add' ? '保存资产' : '保存修改'}
          </AegisButton>
        </div>
      }
    >
      <form id={formId} onSubmit={handleSubmit} className="space-y-6">
        {/* 第一部分：系统自带核心字段 */}
        <section className="space-y-4">
          <div className="flex items-center justify-between gap-3 pb-2 border-b border-slate-200/80 dark:border-white/[0.08]">
            <h3 className="text-[13.5px] font-semibold text-slate-900 dark:text-white font-display">
              基础信息
            </h3>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 items-start">
            {/* 1. 资产 IP */}
            <AegisInput
              label="资产 IP"
              required
              value={ip}
              onChange={(e) => handleIpChange(e.target.value)}
              onClear={() => handleIpChange('')}
              placeholder="例如 10.24.18.14 或 198.51.100.88"
              className="font-mono tabular-nums"
            />

            {/* 2. 安全域 */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  安全域 <span className="text-rose-500">*</span>
                </span>
                <button
                  type="button"
                  onClick={() => setCustomZoneMode((prev) => !prev)}
                  className="text-[11px] font-medium text-violet-600 dark:text-violet-300 hover:underline whitespace-nowrap"
                >
                  {customZoneMode ? '从已有选择' : '自定义网段'}
                </button>
              </div>
              {!customZoneMode ? (
                <AegisSelect
                  variant="standard"
                  value={
                    subnetCatalog.some((s) => s.cidr === subnet) ? subnet : '__custom__'
                  }
                  onChange={handleZoneSelectChange}
                  options={securityZoneSelectOptions}
                />
              ) : (
                <div className="grid grid-cols-2 gap-2">
                  <AegisInput
                    value={securityZone}
                    onChange={(e) => setSecurityZone(e.target.value)}
                    onClear={() => setSecurityZone('')}
                    placeholder="安全域，如 生产核心"
                  />
                  <AegisInput
                    value={subnet}
                    onChange={(e) => {
                      setSubnet(e.target.value);
                      setSubnetEdited(true);
                      setSubmitError(null);
                    }}
                    onClear={() => {
                      setSubnet('');
                      setSubnetEdited(true);
                    }}
                    placeholder="10.24.18.0/24"
                    className="font-mono tabular-nums"
                  />
                </div>
              )}
            </div>

            {/* 3. 系统名称 */}
            <AegisInput
              label="系统名称"
              required
              value={systemName}
              onChange={(e) => {
                setSystemName(e.target.value);
                setSubmitError(null);
              }}
              onClear={() => {
                setSystemName('');
                setSubmitError(null);
              }}
              placeholder="例如：统一 API 网关系统、计费清结算平台"
            />

            {/* 4. 资产负责人 */}
            <div className="space-y-1.5">
              <AegisInput
                label="资产负责人"
                required
                value={owner}
                onChange={(e) => {
                  setOwner(e.target.value);
                  setSubmitError(null);
                }}
                onClear={() => {
                  setOwner('');
                  setSubmitError(null);
                }}
                placeholder="输入负责人或团队名称"
              />
              <div className="flex items-center gap-2 text-[11px] whitespace-nowrap overflow-hidden">
                <span className="text-slate-400 dark:text-slate-500 shrink-0">常用：</span>
                <div className="flex items-center gap-2.5 overflow-x-auto no-scrollbar">
                  {QUICK_OWNER_NAMES.map((person) => (
                    <button
                      key={person}
                      type="button"
                      onClick={() => {
                        setOwner(person);
                        setSubmitError(null);
                      }}
                      className={`transition-colors whitespace-nowrap shrink-0 ${
                        owner === person
                          ? 'text-violet-700 dark:text-violet-300 font-medium'
                          : 'text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
                      }`}
                    >
                      {person}
                    </button>
                  ))}
                </div>
              </div>
            </div>
          </div>

          {/* 5. 资产重要等级（一级、二级、三级、重点） */}
          <div className="space-y-1.5">
            <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              资产重要等级 <span className="text-rose-500">*</span>
            </span>
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
              {ASSET_IMPORTANCE_LEVELS.map((lvl) => {
                const active = importanceLevel === lvl;
                const meta = IMPORTANCE_OPTION_META[lvl];
                return (
                  <button
                    key={lvl}
                    type="button"
                    onClick={() => setImportanceLevel(lvl)}
                    className={`h-9 px-3 rounded-xl border text-left flex items-center justify-between gap-2 transition-all whitespace-nowrap ${
                      active
                        ? meta.activeClass
                        : 'bg-white dark:bg-slate-900/90 border-slate-200/90 dark:border-slate-700/80 text-slate-700 dark:text-slate-200 hover:border-slate-300 dark:hover:border-slate-600'
                    }`}
                  >
                    <span className="text-[12.5px]">{lvl}</span>
                    <span
                      className={`text-[11px] ${
                        active ? 'opacity-85' : 'text-slate-400 dark:text-slate-500'
                      }`}
                    >
                      {meta.hint}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* 补充主机与探针属性（折叠区） */}
          <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/60 dark:bg-white/[0.02] overflow-hidden">
            <button
              type="button"
              onClick={() => setShowExtraSystem((prev) => !prev)}
              className="w-full px-3.5 py-2 flex items-center justify-between gap-2 text-xs text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white transition-colors"
            >
              <span className="inline-flex items-center gap-1.5 font-medium">
                {showExtraSystem ? (
                  <ChevronDown className="w-3.5 h-3.5 text-slate-400" />
                ) : (
                  <ChevronRight className="w-3.5 h-3.5 text-slate-400" />
                )}
                <span>更多主机与探针属性（可选）</span>
              </span>
              <span className="text-[11px] text-slate-400 dark:text-slate-500 truncate">
                {name || '自动生成主机名'} · {category} · {os} · Agent {agentStatus}
              </span>
            </button>
            {showExtraSystem && (
              <div className="px-3.5 pb-3.5 pt-2.5 border-t border-slate-200/70 dark:border-white/[0.06] grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                <AegisInput
                  label="资产名称（主机名）"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  onClear={() => setName('')}
                  placeholder="留空则按 IP 自动生成主机名"
                />
                <AegisInput
                  label="操作系统"
                  value={os}
                  onChange={(e) => setOs(e.target.value)}
                  onClear={() => setOs('')}
                />
                <AegisSelect
                  label="资产类型"
                  variant="standard"
                  value={category}
                  onChange={(v) => setCategory(v as AssetCategory)}
                  options={[
                    { value: '主机', label: '主机' },
                    { value: '容器', label: '容器' },
                    { value: '数据库', label: '数据库' },
                    { value: '网关', label: '网关' },
                    { value: '中间件', label: '中间件' },
                  ]}
                />
                <AegisSelect
                  label="Agent 状态"
                  variant="standard"
                  value={agentStatus}
                  onChange={(v) =>
                    setAgentStatus(v as AssetListRecord['agentStatus'])
                  }
                  options={[
                    { value: '在线', label: 'Agent 已安装（在线）' },
                    { value: '离线', label: 'Agent 离线' },
                    { value: '未部署', label: '未安装 Agent' },
                  ]}
                />
              </div>
            )}
          </div>

          {mode === 'add' && ip.trim() && (
            <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/80 dark:bg-slate-900/50 px-3.5 py-2 text-[11.5px] text-slate-600 dark:text-slate-300">
              {isRfc1918Ip(ip.trim()) ? (
                <p>
                  该 IP 属于 <span className="font-semibold text-slate-900 dark:text-white">RFC1918 私网</span>，原本已在学习范围内；保存仅写入资产台账，不自动生成访问关系。
                </p>
              ) : (
                <p>
                  该 IP 在 RFC1918 之外：保存成功起，子网{' '}
                  <span className="font-mono font-semibold text-violet-700 dark:text-violet-300">
                    {subnet || inferSubnet24FromIp(ip.trim())}
                  </span>{' '}
                  将自动并入学习范围，不回溯历史流量。
                </p>
              )}
            </div>
          )}

          {mode === 'edit' && editingAsset && (
            <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/80 dark:bg-slate-900/50 px-3.5 py-2 flex items-center justify-between gap-3 text-xs">
              <span className="text-slate-500 dark:text-slate-400">
                {editingAsset.inactivePortZombie === 1
                  ? '当前因「无活跃端口」风险分清零（以下为基础评估分）'
                  : '保存后预计综合风险值（结合重要等级与探针覆盖动态重算）'}
              </span>
              {editingAsset.inactivePortZombie === 1 ? (
                <span className="inline-flex items-baseline gap-2 tabular-nums shrink-0">
                  <strong className="font-mono text-[14px] font-bold text-slate-400 dark:text-slate-500">
                    0
                  </strong>
                  <span className="inline-flex items-center gap-1 text-[11.5px] font-medium text-slate-400 dark:text-slate-500">
                    <span aria-hidden="true" className="w-1.5 h-1.5 rounded-full bg-slate-300 dark:bg-slate-600" />
                    <span>已清零（基础 {previewScore}）</span>
                  </span>
                </span>
              ) : (
                <span className="inline-flex items-baseline gap-2 tabular-nums shrink-0">
                  <strong className={`font-mono text-[14px] font-bold tracking-tight ${previewMeta.textClass}`}>
                    {previewScore}
                  </strong>
                  <span className={`inline-flex items-center gap-1 text-[11.5px] font-medium ${previewMeta.textClass}`}>
                    <span aria-hidden="true" className={`w-1.5 h-1.5 rounded-full ${previewMeta.barClass}`} />
                    <span>{previewMeta.level}</span>
                  </span>
                </span>
              )}
            </div>
          )}
        </section>

        {/* 第二部分：自定义字段（与字段管理实时联动，无子分类嵌套） */}
        <section className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-200/80 dark:border-white/[0.08]">
            <div className="flex items-baseline gap-2">
              <h3 className="text-[13.5px] font-semibold text-slate-900 dark:text-white font-display">
                自定义字段
              </h3>
              <span className="text-[11px] font-mono text-slate-400 dark:text-slate-500 tabular-nums">
                {customAssetFields.length} 项
              </span>
            </div>
            <button
              type="button"
              onClick={() => {
                setQuickFieldOpen((prev) => !prev);
                setQuickFieldError(null);
              }}
              className="inline-flex items-center gap-1 text-xs font-medium text-violet-600 dark:text-violet-300 hover:text-violet-700 dark:hover:text-violet-200 transition-colors whitespace-nowrap"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>{quickFieldOpen ? '收起快速新增' : '快速新增字段'}</span>
            </button>
          </div>

          {/* 内联快速新增自定义字段 */}
          {quickFieldOpen && (
            <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.1] bg-slate-50/75 dark:bg-white/[0.025] p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-900 dark:text-white">
                  快速新增自定义字段（实时追加至下方表单）
                </span>
                <button
                  type="button"
                  onClick={() => setQuickFieldOpen(false)}
                  aria-label="关闭快速新增"
                  className="p-1 rounded-lg text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 hover:bg-slate-200/50 dark:hover:bg-white/[0.08] transition-colors"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-[minmax(0,1.4fr)_150px_132px] gap-3 items-end">
                <AegisInput
                  label="字段名称"
                  required
                  value={quickFieldLabel}
                  onChange={(e) => {
                    setQuickFieldLabel(e.target.value);
                    setQuickFieldError(null);
                  }}
                  onClear={() => {
                    setQuickFieldLabel('');
                    setQuickFieldError(null);
                  }}
                  placeholder="例如：采购批次、机房位置"
                />
                <AegisSelect
                  label="字段类型"
                  variant="standard"
                  value={quickFieldType}
                  onChange={(v) => setQuickFieldType(v as AssetCustomFieldType)}
                  options={[
                    { value: 'text', label: '单行文本' },
                    { value: 'textarea', label: '多行文本' },
                    { value: 'select', label: '下拉单选' },
                    { value: 'number', label: '数字' },
                    { value: 'date', label: '日期' },
                  ]}
                />
                <div className="space-y-1.5">
                  <span className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    校验规则
                  </span>
                  <div className="h-[31px] px-2.5 rounded-xl border border-slate-200/90 dark:border-slate-700/80 bg-white dark:bg-slate-900/90 flex items-center justify-between gap-2">
                    <span className="text-xs text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      必填
                    </span>
                    <AegisSwitch
                      size="sm"
                      checked={quickFieldRequired}
                      onChange={setQuickFieldRequired}
                    />
                  </div>
                </div>
              </div>
              {quickFieldType === 'select' && (
                <AegisInput
                  label="下拉可选项"
                  required
                  value={quickFieldOptions}
                  onChange={(e) => {
                    setQuickFieldOptions(e.target.value);
                    setQuickFieldError(null);
                  }}
                  onClear={() => {
                    setQuickFieldOptions('');
                    setQuickFieldError(null);
                  }}
                  placeholder="多个选项以逗号分隔（如：生产, 预发, 测试）"
                />
              )}
              {quickFieldError && (
                <p className="text-[11.5px] text-rose-600 dark:text-rose-400">
                  {quickFieldError}
                </p>
              )}
              <div className="flex items-center justify-end gap-2 pt-2 border-t border-slate-200/75 dark:border-white/[0.08]">
                <AegisButton
                  type="button"
                  size="table"
                  variant="default"
                  onClick={() => setQuickFieldOpen(false)}
                >
                  取消
                </AegisButton>
                <AegisButton
                  type="button"
                  size="table"
                  variant="primary"
                  leftIcon={<Check className="w-3.5 h-3.5" />}
                  onClick={handleQuickCreateField}
                >
                  添加并使用
                </AegisButton>
              </div>
            </div>
          )}

          {customAssetFields.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-200 dark:border-white/[0.12] px-4 py-5 text-center space-y-2">
              <p className="text-xs text-slate-500 dark:text-slate-400">
                当前暂无自定义字段
              </p>
              <button
                type="button"
                onClick={() => setQuickFieldOpen(true)}
                className="inline-flex items-center gap-1 text-xs font-medium text-violet-600 dark:text-violet-300 hover:underline"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>新增第一个自定义字段</span>
              </button>
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 items-start">
              {customAssetFields.map((field) => {
                const val = customValues[field.id] ?? '';
                const isWide = field.fieldType === 'textarea';
                return (
                  <div
                    key={field.id}
                    className={`flex flex-col gap-1.5 ${
                      isWide ? 'sm:col-span-2' : ''
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                        {field.label}
                        {field.required && (
                          <span className="text-rose-500 ml-0.5">*</span>
                        )}
                      </span>
                      {field.description && (
                        <span
                          title={field.description}
                          className="text-[11px] text-slate-400 dark:text-slate-500 truncate max-w-[180px]"
                        >
                          {field.description}
                        </span>
                      )}
                    </div>

                    {field.fieldType === 'select' ? (
                      <AegisSelect
                        variant="standard"
                        clearable
                        value={val}
                        placeholder={field.placeholder || `请选择${field.label}`}
                        onChange={(nextVal) =>
                          setCustomValues((prev) => ({
                            ...prev,
                            [field.id]: nextVal,
                          }))
                        }
                        options={(field.options ?? []).map((opt) => ({
                          value: opt,
                          label: opt,
                        }))}
                      />
                    ) : field.fieldType === 'textarea' ? (
                      <textarea
                        rows={2}
                        value={val}
                        onChange={(e) =>
                          setCustomValues((prev) => ({
                            ...prev,
                            [field.id]: e.target.value,
                          }))
                        }
                        placeholder={field.placeholder || `请输入${field.label}`}
                        className="w-full px-3 py-2 rounded-xl border border-slate-200/90 dark:border-slate-700 bg-white dark:bg-slate-900 text-[12.5px] text-slate-900 dark:text-white focus:outline-none focus:border-violet-500 resize-y min-h-[64px]"
                      />
                    ) : (
                      <AegisInput
                        type={
                          field.fieldType === 'number'
                            ? 'number'
                            : field.fieldType === 'date'
                            ? 'date'
                            : 'text'
                        }
                        value={val}
                        onChange={(e) =>
                          setCustomValues((prev) => ({
                            ...prev,
                            [field.id]: e.target.value,
                          }))
                        }
                        onClear={() =>
                          setCustomValues((prev) => ({
                            ...prev,
                            [field.id]: '',
                          }))
                        }
                        placeholder={field.placeholder || `请输入${field.label}`}
                        className={
                          field.fieldType === 'number' || field.fieldType === 'date'
                            ? 'font-mono tabular-nums'
                            : ''
                        }
                      />
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </section>

        {submitError && (
          <p className="text-[12px] text-rose-600 dark:text-rose-400">{submitError}</p>
        )}
      </form>
    </AegisModal>
  );
}
