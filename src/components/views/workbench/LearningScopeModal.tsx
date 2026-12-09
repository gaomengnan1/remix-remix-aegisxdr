import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Clock,
  Globe,
  Lock,
  Pencil,
  Play,
  Plus,
  ShieldCheck,
  Square,
  Trash2,
  X,
} from 'lucide-react';
import { useRiskDiscovery } from '../../../context/RiskDiscoveryContext';
import { isRfc1918Ip, RFC1918_CIDRS } from '../../../data/baselineLearning';
import { AegisButton, AegisModal } from '../../ui';

interface LearningScopeModalProps {
  open: boolean;
  onClose: () => void;
  /** 可选：打开时直接弹出“确认结束学习”二次确认条 */
  initialConfirmEnd?: boolean;
  onPhaseChanged?: (msg: string) => void;
}

export function LearningScopeModal({
  open,
  onClose,
  initialConfirmEnd = false,
  onPhaseChanged,
}: LearningScopeModalProps) {
  const {
    learningPhase,
    learningStartedAt,
    learningEndedAt,
    assetSubnets,
    publicAccessSources,
    maxPublicAccessSources,
    baselineRelations,
    learningEvents,
    startLearning,
    endLearning,
    addPublicAccessSource,
    updatePublicAccessSource,
    removePublicAccessSource,
  } = useRiskDiscovery();

  const [newSourceValue, setNewSourceValue] = useState('');
  const [newSourceLabel, setNewSourceLabel] = useState('');
  const [sourceError, setSourceError] = useState<string | null>(null);

  const [editingId, setEditingId] = useState<string | null>(null);
  const [editValue, setEditValue] = useState('');
  const [editLabel, setEditLabel] = useState('');
  const [editError, setEditError] = useState<string | null>(null);

  const [confirmEndOpen, setConfirmEndOpen] = useState(initialConfirmEnd);

  useEffect(() => {
    if (open) {
      setConfirmEndOpen(initialConfirmEnd);
      setSourceError(null);
      setEditError(null);
    }
  }, [open, initialConfirmEnd]);

  const confirmedCount = baselineRelations.filter((r) => r.confirmStatus === 'confirmed').length;
  const unconfirmedCount = baselineRelations.filter((r) => r.confirmStatus === 'unconfirmed').length;
  const externalAssetSubnets = assetSubnets.filter((cidr) => !isRfc1918Ip(cidr.split('/')[0]));
  const coveredPrivateSubnets = assetSubnets.filter((cidr) => isRfc1918Ip(cidr.split('/')[0]));
  const isAtCap = publicAccessSources.length >= maxPublicAccessSources;
  const [showCoveredPrivate, setShowCoveredPrivate] = useState(false);

  const handleAddSource = (e: React.FormEvent) => {
    e.preventDefault();
    const res = addPublicAccessSource(newSourceValue, newSourceLabel);
    if (!res.ok) {
      setSourceError(res.error ?? '添加失败');
      return;
    }
    setNewSourceValue('');
    setNewSourceLabel('');
    setSourceError(null);
  };

  const beginEdit = (id: string, value: string, label: string) => {
    setEditingId(id);
    setEditValue(value);
    setEditLabel(label);
    setEditError(null);
  };

  const saveEdit = () => {
    if (!editingId) return;
    const res = updatePublicAccessSource(editingId, editValue, editLabel);
    if (!res.ok) {
      setEditError(res.error ?? '保存失败');
      return;
    }
    setEditingId(null);
    setEditError(null);
  };

  const handleConfirmEnd = () => {
    endLearning();
    setConfirmEndOpen(false);
    onPhaseChanged?.(
      `已手动结束学习期：${confirmedCount} 条基线保持已确认，后续范围内新访问将进入基线异常等待人工确认。`
    );
  };

  const handleStart = () => {
    startLearning();
    setConfirmEndOpen(false);
    onPhaseChanged?.('已开启基线学习期：不设到期日，手动结束前范围内新访问将自动记为正常基线。');
  };

  return (
    <AegisModal
      open={open}
      onClose={onClose}
      size="wide"
      title="基线学习期与学习范围管理"
      subtitle="源 IP 和目的 IP 都属于「默认私网、资产子网、公网访问源」任意一类时才会记录 · 手动控制起止"
      footer={
        <div className="flex items-center justify-between gap-3 w-full">
          <p className="text-[11.5px] text-slate-500 dark:text-slate-400">
            标准私网与资产子网自动覆盖且不可手改；公网访问源可随时编辑，最多 {maxPublicAccessSources} 个。
          </p>
          <AegisButton variant="default" onClick={onClose}>
            关闭
          </AegisButton>
        </div>
      }
    >
      <div className="space-y-4">
        {/* 1. 学习期状态与手动控制区 */}
        <div
          className={`rounded-2xl border p-4 space-y-3 ${
            learningPhase === 'learning'
              ? 'border-violet-300/80 bg-violet-50/75 dark:border-violet-400/35 dark:bg-violet-500/10'
              : learningPhase === 'ended'
                ? 'border-emerald-300/80 bg-emerald-50/70 dark:border-emerald-400/30 dark:bg-emerald-500/10'
                : 'border-slate-200/90 bg-slate-50/80 dark:border-white/[0.1] dark:bg-slate-900/60'
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-1 min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                {learningPhase === 'learning' ? (
                  <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-violet-600 text-white">
                    <span className="w-1.5 h-1.5 rounded-full bg-white animate-pulse" />
                    学习中
                  </span>
                ) : learningPhase === 'ended' ? (
                  <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-600 text-white">
                    <ShieldCheck className="w-3.5 h-3.5" />
                    常态基线监控中
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-slate-600 text-white">
                    <Clock className="w-3.5 h-3.5" />
                    未开始学习
                  </span>
                )}
                <span className="text-[13px] font-semibold text-slate-900 dark:text-white">
                  {learningPhase === 'learning'
                    ? '学习中，新的访问会记为正常基线'
                    : learningPhase === 'ended'
                      ? '已结束学习期，范围内新增访问将标为未确认'
                      : '尚未开启基线学习'}
                </span>
              </div>
              <p className="text-[12px] text-slate-600 dark:text-slate-300">
                {learningPhase === 'learning'
                  ? `开始时间 ${learningStartedAt ?? '—'} · 不设到期日，不到点自动结束；已确认基线 ${confirmedCount} 条（不产生异常与新资产通知）。`
                  : learningPhase === 'ended'
                    ? `结束时间 ${learningEndedAt ?? '—'} · 已确认基线 ${confirmedCount} 条保持有效；待确认基线异常 ${unconfirmedCount} 条。`
                    : '点击「开始学习」后，源/目的均在学习范围内的访问将自动收敛为正常基线。'}
              </p>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {learningPhase === 'learning' ? (
                <AegisButton
                  variant="primary"
                  size="table"
                  leftIcon={<Square className="w-3 h-3" />}
                  onClick={() => setConfirmEndOpen(true)}
                >
                  结束学习
                </AegisButton>
              ) : (
                <AegisButton
                  variant="primary"
                  size="table"
                  leftIcon={<Play className="w-3 h-3" />}
                  onClick={handleStart}
                >
                  {learningPhase === 'ended' ? '重新开启学习' : '开始学习'}
                </AegisButton>
              )}
            </div>
          </div>

          {confirmEndOpen && learningPhase === 'learning' && (
            <div className="rounded-xl border border-amber-300/90 dark:border-amber-400/35 bg-white/95 dark:bg-slate-950/75 p-3 space-y-2.5">
              <div className="flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-500 shrink-0 mt-0.5" />
                <div className="text-[12px] space-y-1">
                  <p className="font-semibold text-slate-900 dark:text-white">
                    确认手动结束当前学习期？
                  </p>
                  <ul className="list-disc pl-4 space-y-0.5 text-slate-600 dark:text-slate-300">
                    <li>已自动确认的 {confirmedCount} 条访问关系将保持为正常基线，不要求再确认。</li>
                    <li>结束后新出现的范围内访问将标为「未确认」，进入基线异常并启用工作台新发现待办。</li>
                    <li>学习范围仍会自动跟随资产子网更新，公网访问源仍可随时编辑。</li>
                  </ul>
                </div>
              </div>
              <div className="flex items-center justify-end gap-2">
                <AegisButton variant="ghost" size="table" onClick={() => setConfirmEndOpen(false)}>
                  继续保持学习中
                </AegisButton>
                <AegisButton variant="primary" size="table" onClick={handleConfirmEnd}>
                  确认结束学习
                </AegisButton>
              </div>
            </div>
          )}
        </div>

        {/* 2. 自动范围：标准私网 + 资产子网（锁定只读，自动更新） */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/70 dark:bg-slate-900/50 p-3.5 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[12.5px] font-semibold text-slate-900 dark:text-white">
                1. 标准私网范围（RFC1918 默认兜底）
              </span>
              <span className="inline-flex items-center gap-1 text-[11px] text-slate-500 dark:text-slate-400 shrink-0">
                <Lock className="w-3 h-3" />
                内置固定 · 不可改
              </span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {RFC1918_CIDRS.map((cidr) => (
                <span
                  key={cidr}
                  className="px-2 py-1 rounded-lg bg-white dark:bg-slate-800 border border-slate-200/80 dark:border-white/[0.08] font-mono text-[11.5px] text-slate-700 dark:text-slate-200"
                >
                  {cidr}
                </span>
              ))}
            </div>
            <p className="text-[11.5px] text-slate-600 dark:text-slate-300 leading-relaxed">
              代表企业内网常用的 <span className="font-mono">10.x / 172.16~31.x / 192.168.x</span> 三大内网段。只要资产 IP 落在这三段内，就算还没登记到资产列表，也会自动参与学习；补登资产只更新台账。
            </p>
          </div>

          <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/70 dark:bg-slate-900/50 p-3.5 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[12.5px] font-semibold text-slate-900 dark:text-white">
                2. 资产子网范围（随资产台账自动补充）
              </span>
              <span className="inline-flex items-center gap-1 text-[11px] text-emerald-700 dark:text-emerald-400 shrink-0">
                <Lock className="w-3 h-3" />
                自动同步 · 不可改
              </span>
            </div>

            <div className="space-y-1.5">
              <div className="text-[11px] font-medium text-violet-700 dark:text-violet-300">
                私网之外的新增补充网段（{externalAssetSubnets.length} 个）：
              </div>
              {externalAssetSubnets.length > 0 ? (
                <div className="flex flex-wrap gap-1.5">
                  {externalAssetSubnets.map((cidr) => (
                    <span
                      key={cidr}
                      className="px-2 py-0.5 rounded-lg border font-mono text-[11px] bg-violet-50/90 dark:bg-violet-500/15 border-violet-300/80 dark:border-violet-400/35 text-violet-700 dark:text-violet-300"
                    >
                      {cidr}
                    </span>
                  ))}
                </div>
              ) : (
                <p className="text-[11px] text-slate-400">暂无非私网资产段</p>
              )}
            </div>

            <div className="pt-1 border-t border-slate-200/70 dark:border-white/[0.06]">
              <button
                type="button"
                onClick={() => setShowCoveredPrivate((v) => !v)}
                className="text-[11px] text-slate-500 dark:text-slate-400 hover:text-violet-600 dark:hover:text-violet-300 cursor-pointer"
              >
                {showCoveredPrivate ? '收起' : '查看'}已被左侧标准私网包含的资产网段（{coveredPrivateSubnets.length} 个）
              </button>
              {showCoveredPrivate && (
                <div className="mt-1.5 flex flex-wrap gap-1 max-h-20 overflow-y-auto pr-1">
                  {coveredPrivateSubnets.map((cidr) => (
                    <span
                      key={cidr}
                      className="px-1.5 py-0.5 rounded-md border font-mono text-[10.5px] bg-white dark:bg-slate-800 border-slate-200/80 dark:border-white/[0.08] text-slate-500 dark:text-slate-400"
                    >
                      {cidr}
                    </span>
                  ))}
                </div>
              )}
            </div>

            <p className="text-[11.5px] text-slate-600 dark:text-slate-300 leading-relaxed">
              与左侧的区别：台账中 <span className="font-mono">10.x</span> 等内网段本已被左侧覆盖；这里真正扩大范围的是「非私网资产段」（如公网业务网段），新资产保存后即时并入（不回溯历史流量）。
            </p>
          </div>
        </div>

        {/* 3. 公网访问源列表（可编辑，最多 X 个） */}
        <div className="rounded-xl border border-slate-200/90 dark:border-white/[0.08] bg-white dark:bg-slate-900/60 p-3.5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Globe className="w-4 h-4 text-violet-600 dark:text-violet-300" />
              <span className="text-[13px] font-semibold text-slate-900 dark:text-white">
                公网访问源白名单
              </span>
              <span
                className={`font-mono text-[11.5px] px-2 py-0.5 rounded-md tabular-nums ${
                  isAtCap
                    ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300 font-semibold'
                    : 'bg-slate-100 dark:bg-white/[0.08] text-slate-600 dark:text-slate-300'
                }`}
              >
                {publicAccessSources.length} / {maxPublicAccessSources} 个
              </span>
            </div>
            <span className="text-[11.5px] text-slate-500 dark:text-slate-400">
              学习期内及结束后均可人工编辑，最多存储 {maxPublicAccessSources} 个
            </span>
          </div>

          <form onSubmit={handleAddSource} className="flex flex-wrap items-start gap-2">
            <input
              type="text"
              value={newSourceValue}
              onChange={(e) => {
                setNewSourceValue(e.target.value);
                setSourceError(null);
              }}
              disabled={isAtCap}
              placeholder="公网 IP 或 CIDR（如 198.51.100.24 或 203.0.113.0/24）"
              className="flex-1 min-w-[220px] h-8 px-2.5 rounded-lg border border-slate-200/90 dark:border-slate-700/80 bg-white dark:bg-slate-950/60 text-[12px] font-mono text-slate-800 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-violet-500 disabled:opacity-50"
            />
            <input
              type="text"
              value={newSourceLabel}
              onChange={(e) => setNewSourceLabel(e.target.value)}
              disabled={isAtCap}
              placeholder="备注（可选，如合作伙伴出口）"
              className="w-48 h-8 px-2.5 rounded-lg border border-slate-200/90 dark:border-slate-700/80 bg-white dark:bg-slate-950/60 text-[12px] text-slate-800 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:border-violet-500 disabled:opacity-50"
            />
            <AegisButton
              type="submit"
              variant="primary"
              size="table"
              disabled={isAtCap || !newSourceValue.trim()}
              leftIcon={<Plus className="w-3.5 h-3.5" />}
            >
              添加访问源
            </AegisButton>
          </form>

          {sourceError && (
            <p className="text-[11.5px] text-rose-600 dark:text-rose-400">{sourceError}</p>
          )}

          {isAtCap && (
            <p className="text-[11.5px] text-amber-600 dark:text-amber-400">
              已达到公网访问源存储上限（{maxPublicAccessSources} 个），如需新增请先删除已有条目。
            </p>
          )}

          <div className="divide-y divide-slate-200/70 dark:divide-white/[0.06] border border-slate-200/75 dark:border-white/[0.06] rounded-xl overflow-hidden max-h-48 overflow-y-auto">
            {publicAccessSources.length === 0 ? (
              <div className="py-6 text-center text-[12px] text-slate-400">
                暂无公网访问源配置，可上方添加（最多 {maxPublicAccessSources} 个）
              </div>
            ) : (
              publicAccessSources.map((src) => {
                const isEditing = editingId === src.id;
                return (
                  <div
                    key={src.id}
                    className="px-3 py-2 flex flex-wrap items-center justify-between gap-2 bg-white/80 dark:bg-slate-950/30"
                  >
                    {isEditing ? (
                      <div className="flex flex-wrap items-center gap-2 flex-1 min-w-0">
                        <input
                          type="text"
                          value={editValue}
                          onChange={(e) => {
                            setEditValue(e.target.value);
                            setEditError(null);
                          }}
                          className="w-44 h-7 px-2 rounded-md border border-violet-400 bg-white dark:bg-slate-900 font-mono text-[12px]"
                        />
                        <input
                          type="text"
                          value={editLabel}
                          onChange={(e) => setEditLabel(e.target.value)}
                          placeholder="备注"
                          className="flex-1 min-w-[140px] h-7 px-2 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-[12px]"
                        />
                        <button
                          type="button"
                          onClick={saveEdit}
                          className="h-7 px-2 rounded-md bg-violet-600 text-white text-[11.5px] inline-flex items-center gap-1 cursor-pointer"
                        >
                          <Check className="w-3 h-3" /> 保存
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setEditingId(null);
                            setEditError(null);
                          }}
                          className="h-7 px-2 rounded-md border border-slate-200 dark:border-slate-700 text-[11.5px] inline-flex items-center gap-1 cursor-pointer"
                        >
                          <X className="w-3 h-3" /> 取消
                        </button>
                        {editError && (
                          <span className="w-full text-[11px] text-rose-600 dark:text-rose-400">
                            {editError}
                          </span>
                        )}
                      </div>
                    ) : (
                      <>
                        <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                          <span className="font-mono text-[12px] font-semibold text-violet-700 dark:text-violet-300">
                            {src.value}
                          </span>
                          <span className="text-[12px] text-slate-600 dark:text-slate-300 truncate">
                            {src.label}
                          </span>
                          <span className="font-mono text-[11px] text-slate-400">
                            {src.updatedAt.slice(5, 16)}
                          </span>
                        </div>
                        <div className="flex items-center gap-2 shrink-0">
                          <button
                            type="button"
                            onClick={() => beginEdit(src.id, src.value, src.label)}
                            className="inline-flex items-center gap-1 text-[11.5px] text-slate-600 hover:text-violet-600 dark:text-slate-300 dark:hover:text-violet-300 cursor-pointer"
                          >
                            <Pencil className="w-3 h-3" /> 编辑
                          </button>
                          <button
                            type="button"
                            onClick={() => removePublicAccessSource(src.id)}
                            className="inline-flex items-center gap-1 text-[11.5px] text-rose-600 hover:underline dark:text-rose-400 cursor-pointer"
                          >
                            <Trash2 className="w-3 h-3" /> 删除
                          </button>
                        </div>
                      </>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* 4. 范围与学习流水 */}
        {learningEvents.length > 0 && (
          <div className="space-y-1.5">
            <div className="text-[12px] font-semibold text-slate-700 dark:text-slate-200">
              近期范围与学习记录
            </div>
            <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.07] bg-slate-50/60 dark:bg-slate-900/40 divide-y divide-slate-200/60 dark:divide-white/[0.05] max-h-36 overflow-y-auto">
              {learningEvents.slice(0, 8).map((evt) => (
                <div key={evt.id} className="px-3 py-2 text-[11.5px] flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <span className="font-medium text-slate-800 dark:text-slate-100">
                      {evt.summary}
                    </span>
                    <p className="text-slate-500 dark:text-slate-400 mt-0.5">{evt.detail}</p>
                  </div>
                  <span className="font-mono text-[11px] text-slate-400 shrink-0 tabular-nums">
                    {evt.timestamp.slice(5, 16)}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </AegisModal>
  );
}
