import React, { useMemo, useState } from 'react';
import {
  Cpu,
  FlaskConical,
  RotateCcw,
  Search,
  SlidersHorizontal,
  Upload,
} from 'lucide-react';
import { useAuditLog } from '../../context/AuditLogContext';
import { useAegisToast } from '../aegis/AegisToast';
import { PageHeader } from '../common/SecurityPrimitives';
import {
  AegisButton,
  AegisEmptyState,
  AegisInput,
  AegisModal,
  AegisPagination,
  AegisSelect,
  AegisSwitch,
  AegisTable,
  AegisTableColumn,
  AegisUpload,
  AegisUploadFileItem,
} from '../ui';

interface DetectionModelRecord {
  id: string;
  name: string;
  category: string;
  version: string;
  runtimeMode: '本地推理引擎' | '私有化大模型服务';
  computeResource: string;
  threshold: number;
  batchSize: number;
  accuracy: string;
  avgLatencyMs: number;
  endpointOrPath: string;
  updatedAt: string;
  enabled: boolean;
}

const INITIAL_MODELS: DetectionModelRecord[] = [
  {
    id: 'MDL-001',
    name: 'NDR 异常流量基线模型',
    category: '时序聚类 · 东西向越权探测',
    version: 'v3.4.2',
    runtimeMode: '本地推理引擎',
    computeResource: 'CPU 4核 · 内存 1.8 GB',
    threshold: 0.85,
    batchSize: 128,
    accuracy: '97.4%',
    avgLatencyMs: 3.2,
    endpointOrPath: '/opt/aegis/models/ndr-baseline-v3.4.2.onnx',
    updatedAt: '2026-12-08 16:40:00',
    enabled: true,
  },
  {
    id: 'MDL-002',
    name: '加密恶意流量识别模型 (TLS/JA3)',
    category: '深度包指纹 · C2 隐蔽信道',
    version: 'v2.8.0',
    runtimeMode: '本地推理引擎',
    computeResource: 'CPU 2核 · 内存 960 MB',
    threshold: 0.9,
    batchSize: 64,
    accuracy: '98.1%',
    avgLatencyMs: 2.1,
    endpointOrPath: '/opt/aegis/models/tls-ja3-detector.onnx',
    updatedAt: '2026-12-06 11:15:20',
    enabled: true,
  },
  {
    id: 'MDL-003',
    name: 'Web 漏洞利用语义检测模型',
    category: '轻量化 Transformer · 载荷语义识别',
    version: 'v4.1.5',
    runtimeMode: '本地推理引擎',
    computeResource: 'CPU 4核 · 内存 2.2 GB',
    threshold: 0.82,
    batchSize: 64,
    accuracy: '96.8%',
    avgLatencyMs: 5.8,
    endpointOrPath: '/opt/aegis/models/web-exploit-nlp.onnx',
    updatedAt: '2026-12-07 09:30:12',
    enabled: true,
  },
  {
    id: 'MDL-004',
    name: '主机微隔离访问关系学习模型',
    category: '图神经网络 GNN · 策略收敛推荐',
    version: 'v1.9.3',
    runtimeMode: '本地推理引擎',
    computeResource: 'CPU 2核 · 内存 1.2 GB',
    threshold: 0.78,
    batchSize: 256,
    accuracy: '95.2%',
    avgLatencyMs: 8.4,
    endpointOrPath: '/opt/aegis/models/microseg-gnn.pt',
    updatedAt: '2026-12-03 18:05:44',
    enabled: true,
  },
  {
    id: 'MDL-005',
    name: '安全事件研判大模型 (SecLLM)',
    category: '攻击链归因与处置建议生成',
    version: 'v2.5.0',
    runtimeMode: '私有化大模型服务',
    computeResource: 'GPU 节点 · 10.10.20.30:8000',
    threshold: 0.72,
    batchSize: 16,
    accuracy: '94.6%',
    avgLatencyMs: 420,
    endpointOrPath: 'https://10.10.20.30:8000/v1/sec-reasoner',
    updatedAt: '2026-12-05 14:20:00',
    enabled: false,
  },
];

function nowTimeStr() {
  const d = new Date();
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(
    d.getMinutes()
  )}:${p(d.getSeconds())}`;
}

export function ModelManagementView() {
  const { pushToast } = useAegisToast();
  const { addLog } = useAuditLog();

  const [models, setModels] = useState<DetectionModelRecord[]>(INITIAL_MODELS);
  const [keyword, setKeyword] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'enabled' | 'disabled'>('all');
  const [modeFilter, setModeFilter] = useState<'all' | DetectionModelRecord['runtimeMode']>('all');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(10);

  // Config Modal
  const [editingModel, setEditingModel] = useState<DetectionModelRecord | null>(null);
  const [paramForm, setParamForm] = useState({
    threshold: '0.85',
    batchSize: '64',
    runtimeMode: '本地推理引擎' as DetectionModelRecord['runtimeMode'],
    endpointOrPath: '',
  });

  // Upload Modal
  const [uploadModalOpen, setUploadModalOpen] = useState(false);
  const [uploadTargetId, setUploadTargetId] = useState<string>('MDL-001');
  const [uploadVersion, setUploadVersion] = useState('v3.5.0');
  const [uploadFiles, setUploadFiles] = useState<AegisUploadFileItem[]>([]);

  const filteredModels = useMemo(() => {
    const q = keyword.trim().toLowerCase();
    return models.filter((m) => {
      if (statusFilter === 'enabled' && !m.enabled) return false;
      if (statusFilter === 'disabled' && m.enabled) return false;
      if (modeFilter !== 'all' && m.runtimeMode !== modeFilter) return false;
      if (!q) return true;
      return (
        m.name.toLowerCase().includes(q) ||
        m.category.toLowerCase().includes(q) ||
        m.version.toLowerCase().includes(q)
      );
    });
  }, [models, keyword, statusFilter, modeFilter]);

  const totalPages = Math.max(1, Math.ceil(filteredModels.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const pagedModels = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filteredModels.slice(start, start + pageSize);
  }, [filteredModels, safePage, pageSize]);

  const hasFilters = Boolean(keyword.trim()) || statusFilter !== 'all' || modeFilter !== 'all';

  const resetFilters = () => {
    setKeyword('');
    setStatusFilter('all');
    setModeFilter('all');
    setPage(1);
  };

  const handleToggleModel = (model: DetectionModelRecord, next: boolean) => {
    setModels((prev) =>
      prev.map((m) =>
        m.id === model.id ? { ...m, enabled: next, updatedAt: nowTimeStr() } : m
      )
    );
    addLog({
      module: '模型管理',
      action: next ? '启用检测模型' : '停用检测模型',
      target: `${model.name} (${model.version})`,
      highSensitivity: true,
      detail: `${next ? '上线启用' : '下线停用'}模型「${model.name}」`,
    });
    pushToast({
      tone: next ? 'success' : 'info',
      title: `已${next ? '启用' : '停用'} ${model.name}`,
    });
  };

  const openConfigModal = (m: DetectionModelRecord) => {
    setEditingModel(m);
    setParamForm({
      threshold: String(m.threshold),
      batchSize: String(m.batchSize),
      runtimeMode: m.runtimeMode,
      endpointOrPath: m.endpointOrPath,
    });
  };

  const handleSaveParams = () => {
    if (!editingModel) return;
    const nextThreshold = Math.max(0.1, Math.min(0.99, Number(paramForm.threshold) || 0.85));
    const nextBatch = Math.max(1, Math.min(1024, Number(paramForm.batchSize) || 64));

    setModels((prev) =>
      prev.map((m) =>
        m.id === editingModel.id
          ? {
              ...m,
              threshold: Number(nextThreshold.toFixed(2)),
              batchSize: nextBatch,
              runtimeMode: paramForm.runtimeMode,
              endpointOrPath: paramForm.endpointOrPath.trim() || m.endpointOrPath,
              updatedAt: nowTimeStr(),
            }
          : m
      )
    );

    addLog({
      module: '模型管理',
      action: '调整模型推理参数',
      target: `${editingModel.name} (${editingModel.version})`,
      detail: `调整置信度阈值与批处理规模`,
      diffs: [
        {
          field: '置信度阈值',
          before: String(editingModel.threshold),
          after: String(Number(nextThreshold.toFixed(2))),
        },
        {
          field: '批处理规模',
          before: String(editingModel.batchSize),
          after: String(nextBatch),
        },
      ],
    });

    pushToast({
      tone: 'success',
      title: `模型「${editingModel.name}」参数已保存`,
      description: `置信度阈值 ${nextThreshold.toFixed(2)} · Batch ${nextBatch}`,
    });
    setEditingModel(null);
  };

  const handleTestModel = (model: DetectionModelRecord) => {
    if (!model.enabled) {
      pushToast({
        tone: 'warning',
        title: `${model.name} 当前已停用`,
        description: '请先开启模型开关再执行推理测试',
      });
      return;
    }
    const latency =
      model.runtimeMode === '私有化大模型服务'
        ? Math.round(320 + Math.random() * 140)
        : Number((model.avgLatencyMs + (Math.random() - 0.5) * 0.8).toFixed(1));
    setModels((prev) =>
      prev.map((m) => (m.id === model.id ? { ...m, avgLatencyMs: latency } : m))
    );
    addLog({
      module: '模型管理',
      action: '模型推理连通测试',
      target: `${model.name} (${model.version})`,
      detail: `基准样本集测试通过，平均推理耗时 ${latency} ms，准确率 ${model.accuracy}`,
    });
    pushToast({
      tone: 'success',
      title: `${model.name} 推理测试通过`,
      description: `样本验证耗时 ${latency} ms · 阈值 ${model.threshold}`,
    });
  };

  const handleUploadModel = () => {
    const target = models.find((m) => m.id === uploadTargetId);
    if (!target) return;
    const ver = uploadVersion.trim() || target.version;
    setModels((prev) =>
      prev.map((m) =>
        m.id === target.id ? { ...m, version: ver, updatedAt: nowTimeStr() } : m
      )
    );
    addLog({
      module: '模型管理',
      action: '上传更新模型包',
      target: target.name,
      highSensitivity: true,
      detail: `将「${target.name}」权重版本更新至 ${ver}`,
      diffs: [{ field: '模型版本', before: target.version, after: ver }],
    });
    pushToast({
      tone: 'success',
      title: `模型版本已更新至 ${ver}`,
      description: `${target.name} 已完成校验并热加载`,
    });
    setUploadModalOpen(false);
    setUploadFiles([]);
  };

  const columns: AegisTableColumn<DetectionModelRecord>[] = [
    {
      key: 'name',
      header: '模型名称与能力域',
      render: (row) => (
        <div className="min-w-0 py-0.5">
          <div className="flex items-center gap-2">
            <Cpu className="w-3.5 h-3.5 text-violet-600 dark:text-violet-300 shrink-0" />
            <span className="text-[13px] font-semibold text-slate-900 dark:text-white truncate">
              {row.name}
            </span>
          </div>
          <div className="mt-0.5 text-[11.5px] text-slate-500 dark:text-slate-400 truncate">
            {row.category}
          </div>
        </div>
      ),
    },
    {
      key: 'version',
      header: '版本 / 模式',
      render: (row) => (
        <div className="space-y-0.5">
          <div className="font-mono text-[12.5px] font-medium tabular-nums text-slate-800 dark:text-slate-200">
            {row.version}
          </div>
          <div className="text-[11.5px] text-slate-400 dark:text-slate-500">
            {row.runtimeMode}
          </div>
        </div>
      ),
    },
    {
      key: 'performance',
      header: '准确率 / 延迟',
      render: (row) => (
        <div className="font-mono text-[12px] tabular-nums space-y-0.5">
          <div className="text-slate-800 dark:text-slate-200 font-medium">
            准确率 {row.accuracy}
          </div>
          <div className="text-[11px] text-slate-400 dark:text-slate-500">
            平均延迟 {row.avgLatencyMs} ms
          </div>
        </div>
      ),
    },
    {
      key: 'metrics',
      header: '阈值 / 批处理 / 算力',
      render: (row) => (
        <div className="font-mono text-[12px] tabular-nums space-y-0.5">
          <div className="text-slate-800 dark:text-slate-200">
            阈值 {row.threshold.toFixed(2)} · Batch {row.batchSize}
          </div>
          <div className="text-[11px] text-slate-400 dark:text-slate-500 truncate max-w-[200px]">
            {row.computeResource}
          </div>
        </div>
      ),
    },
    {
      key: 'updatedAt',
      header: '最近更新',
      render: (row) => (
        <span className="font-mono text-[12px] tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
          {row.updatedAt}
        </span>
      ),
    },
    {
      key: 'enabled',
      header: '运行状态',
      render: (row) => (
        <div
          className="inline-flex items-center gap-2"
          onClick={(e) => e.stopPropagation()}
        >
          <AegisSwitch
            size="sm"
            checked={row.enabled}
            onChange={(checked) => handleToggleModel(row, checked)}
          />
          <span
            className={`text-[12px] font-medium whitespace-nowrap ${
              row.enabled
                ? 'text-emerald-600 dark:text-emerald-400'
                : 'text-slate-400 dark:text-slate-500'
            }`}
          >
            {row.enabled ? '运行中' : '已停用'}
          </span>
        </div>
      ),
    },
  ];

  return (
    <div className="flex-1 min-h-0 flex flex-col gap-3">
      <PageHeader
        title="模型管理"
        subtitle="管理 NDR 流量基线、加密威胁指纹、Web 语义检测及研判大模型的版本与推理参数"
        actions={
          <AegisButton
            variant="primary"
            size="default"
            leftIcon={<Upload className="w-3.5 h-3.5" />}
            onClick={() => setUploadModalOpen(true)}
          >
            上传更新模型
          </AegisButton>
        }
      />

      {/* 磨砂过滤工具栏（无顶部概览卡片） */}
      <div className="shrink-0 rounded-2xl bg-white/86 dark:bg-[#172136]/80 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.08] shadow-[inset_0_1px_0_rgba(255,255,255,0.92),0_8px_24px_-16px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.08),0_10px_28px_-16px_rgba(0,0,0,0.55)] p-3 flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2 flex-1 min-w-[260px]">
          <div className="flex-1 min-w-[220px] max-w-sm">
            <AegisInput
              prefixIcon={<Search className="w-3.5 h-3.5" />}
              value={keyword}
              onChange={(e) => {
                setKeyword(e.target.value);
                setPage(1);
              }}
              placeholder="搜索模型名称、能力域或版本..."
            />
          </div>

          <div className="w-32 shrink-0">
            <AegisSelect
              variant="standard"
              active={statusFilter !== 'all'}
              value={statusFilter}
              onChange={(v) => {
                setStatusFilter(v as 'all' | 'enabled' | 'disabled');
                setPage(1);
              }}
              options={[
                { value: 'all', label: '状态：全部' },
                { value: 'enabled', label: '仅运行中' },
                { value: 'disabled', label: '已停用' },
              ]}
            />
          </div>

          <div className="w-40 shrink-0">
            <AegisSelect
              variant="standard"
              active={modeFilter !== 'all'}
              value={modeFilter}
              onChange={(v) => {
                setModeFilter(v as 'all' | DetectionModelRecord['runtimeMode']);
                setPage(1);
              }}
              options={[
                { value: 'all', label: '模式：全部' },
                { value: '本地推理引擎', label: '本地推理引擎' },
                { value: '私有化大模型服务', label: '私有化大模型服务' },
              ]}
            />
          </div>

          {hasFilters && (
            <button
              type="button"
              onClick={resetFilters}
              className="inline-flex items-center gap-1 h-[31px] px-2.5 text-[12px] font-medium text-violet-600 dark:text-violet-400 hover:underline whitespace-nowrap cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" />
              <span>重置</span>
            </button>
          )}
        </div>

        <span className="font-mono text-[12px] tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
          {hasFilters ? `命中 ${filteredModels.length} / ${models.length}` : `共 ${models.length} 个模型`}
        </span>
      </div>

      {/* 模型清单表 + 胶囊分页 */}
      <div className="flex-1 min-h-0 flex flex-col gap-3">
        {filteredModels.length === 0 ? (
          <div className="flex-1 min-h-0 flex flex-col justify-center">
            <AegisEmptyState
              variant="glass"
              title="暂无匹配的模型记录"
              description="当前筛选条件未命中任何检测模型，可重置筛选条件查看全部。"
              actionLabel={hasFilters ? '重置全部筛选' : undefined}
              onAction={hasFilters ? resetFilters : undefined}
            />
          </div>
        ) : (
          <>
            <div className="flex-1 min-h-0 flex flex-col">
              <AegisTable
                variant="glass"
                fillHeight
                rowLines={2}
                columns={columns}
                data={pagedModels}
                rowKey={(row) => row.id}
                rowActions={(row) => [
                  {
                    id: 'test',
                    label: '推理测试',
                    icon: <FlaskConical className="w-3 h-3" />,
                    onClick: () => handleTestModel(row),
                  },
                  {
                    id: 'config',
                    label: '参数配置',
                    icon: <SlidersHorizontal className="w-3 h-3" />,
                    onClick: () => openConfigModal(row),
                  },
                ]}
              />
            </div>

            <div className="shrink-0">
              <AegisPagination
                variant="capsule-bar"
                currentPage={safePage}
                totalPages={totalPages}
                totalItems={filteredModels.length}
                pageSize={pageSize}
                pageSizeOptions={[10, 20, 50]}
                onPageChange={setPage}
                onPageSizeChange={(size) => {
                  setPageSize(size);
                  setPage(1);
                }}
              />
            </div>
          </>
        )}
      </div>

      {/* 参数配置弹窗 */}
      <AegisModal
        open={Boolean(editingModel)}
        onClose={() => setEditingModel(null)}
        size="standard"
        title={editingModel ? `模型参数配置 · ${editingModel.name}` : '模型参数配置'}
        subtitle={editingModel?.category}
        footer={
          <>
            <AegisButton variant="default" onClick={() => setEditingModel(null)}>
              取消
            </AegisButton>
            <AegisButton variant="primary" onClick={handleSaveParams}>
              保存参数
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            <AegisInput
              label="置信度告警阈值 (0.10 - 0.99)"
              type="number"
              step="0.01"
              min={0.1}
              max={0.99}
              value={paramForm.threshold}
              onChange={(e) => setParamForm((prev) => ({ ...prev, threshold: e.target.value }))}
            />
            <AegisInput
              label="推理批处理规模 (Batch Size)"
              type="number"
              min={1}
              max={1024}
              value={paramForm.batchSize}
              onChange={(e) => setParamForm((prev) => ({ ...prev, batchSize: e.target.value }))}
            />
          </div>

          <AegisSelect
            label="部署运行模式"
            variant="standard"
            value={paramForm.runtimeMode}
            onChange={(v) =>
              setParamForm((prev) => ({
                ...prev,
                runtimeMode: v as DetectionModelRecord['runtimeMode'],
              }))
            }
            options={[
              { value: '本地推理引擎', label: '本地推理引擎 (ONNX / PyTorch)' },
              { value: '私有化大模型服务', label: '私有化大模型服务 (HTTP API)' },
            ]}
          />

          <AegisInput
            label="模型权重路径 / 推理服务接口"
            value={paramForm.endpointOrPath}
            onChange={(e) =>
              setParamForm((prev) => ({ ...prev, endpointOrPath: e.target.value }))
            }
          />
        </div>
      </AegisModal>

      {/* 上传更新模型弹窗 */}
      <AegisModal
        open={uploadModalOpen}
        onClose={() => setUploadModalOpen(false)}
        size="standard"
        title="上传更新检测模型"
        subtitle="支持 ONNX、PT 或平台签名模型包 (.aegismdl)"
        footer={
          <>
            <AegisButton variant="default" onClick={() => setUploadModalOpen(false)}>
              取消
            </AegisButton>
            <AegisButton
              variant="primary"
              leftIcon={<Upload className="w-3.5 h-3.5" />}
              onClick={handleUploadModel}
            >
              确认更新
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <AegisSelect
            label="目标更新模型"
            variant="standard"
            value={uploadTargetId}
            onChange={setUploadTargetId}
            options={models.map((m) => ({ value: m.id, label: `${m.name} (${m.version})` }))}
          />
          <AegisInput
            label="目标版本号"
            value={uploadVersion}
            onChange={(e) => setUploadVersion(e.target.value)}
            placeholder="例如 v3.5.0"
          />
          <AegisUpload
            accept=".onnx,.pt,.aegismdl,.bin"
            hint="拖拽或选择模型权重文件（自动校签名与兼容性）"
            files={uploadFiles}
            onAddFiles={(list) => {
              if (!list?.length) return;
              const f = list[0];
              setUploadFiles([
                {
                  id: `mdl-up-${Date.now()}`,
                  name: f.name,
                  size: `${Math.max(1, Math.round(f.size / 1024))} KB`,
                  progress: 100,
                  status: 'done',
                },
              ]);
            }}
            onRemoveFile={(id) =>
              setUploadFiles((prev) => prev.filter((item) => item.id !== id))
            }
          />
        </div>
      </AegisModal>
    </div>
  );
}
