/**
 * AegisXDR 基准间距与圆角设计规范（Single Source of Truth）
 *
 * 1. 基准网格：4px（Tailwind spacing 1 = 4px）
 * 2. 同心圆角公式：R_inner = max(R_outer - Padding, 4px)
 * 3. 严禁出现未在 6 级 Token 中定义的任意圆角值（如 10px / 14px / 18px / 24px）
 */

export const AEGIS_BASE_UNIT_PX = 4;

export interface AegisSpacingToken {
  id: string;
  px: number;
  rem: string;
  tailwind: string;
  role: string;
  scenarios: string;
}

export const AEGIS_SPACING_SCALE: readonly AegisSpacingToken[] = [
  {
    id: 'xs',
    px: 4,
    rem: '0.25rem',
    tailwind: 'p-1 / gap-1',
    role: '极紧凑内核',
    scenarios: '胶囊内页码间距、分段控制器内边距、标签与徽标间距',
  },
  {
    id: 'sm',
    px: 8,
    rem: '0.5rem',
    tailwind: 'p-2 / gap-2',
    role: '控件内微距',
    scenarios: '按钮图标与文字间距、表单 Label 与输入框间距（space-y-1.5 / 2）、同组按钮间距',
  },
  {
    id: 'md',
    px: 12,
    rem: '0.75rem',
    tailwind: 'p-3 / gap-3',
    role: '组件内部区块',
    scenarios: '悬浮抽屉视口留白（p-3）、卡片列表网格间距、工具栏元素间距',
  },
  {
    id: 'lg',
    px: 16,
    rem: '1rem',
    tailwind: 'p-4 / gap-4',
    role: '标准容器间距',
    scenarios: '紧凑卡片内边距、下拉菜单列表留白、表单字段行间距、多列布局标准间距',
  },
  {
    id: 'xl',
    px: 20,
    rem: '1.25rem',
    tailwind: 'p-5 / gap-5',
    role: '主卡片内边距',
    scenarios: '规范展示卡片内边距、抽屉内容区垂直留白（py-5）、双栏卡片间距',
  },
  {
    id: '2xl',
    px: 24,
    rem: '1.5rem',
    tailwind: 'p-6 / gap-6',
    role: '弹框与主区留白',
    scenarios: '弹框主体内边距（p-6）、主工作区左右安全边距（px-6）、大面板双栏间距',
  },
  {
    id: '3xl',
    px: 36,
    rem: '2.25rem',
    tailwind: 'space-y-9',
    role: '章节纵向节奏',
    scenarios: '页面一级内容章节之间的纵向分隔呼吸感',
  },
] as const;

export interface AegisRadiusToken {
  id: 'micro' | 'control-sm' | 'control-md' | 'surface' | 'shell' | 'pill';
  name: string;
  pxLabel: string;
  tailwind: string;
  role: string;
  usage: string;
}

export const AEGIS_RADIUS_TOKENS: readonly AegisRadiusToken[] = [
  {
    id: 'micro',
    name: 'Micro 微圆角',
    pxLabel: '5px–6px',
    tailwind: 'rounded-[5px] / rounded-md',
    role: '原子标记层',
    usage: '复选框（5px）、多选 Tag 徽标、快捷键 <kbd>、极小图标关闭按钮、品牌小方标',
  },
  {
    id: 'control-sm',
    name: 'Control-SM 小控件',
    pxLabel: '8px',
    tailwind: 'rounded-lg',
    role: '高密度操作层',
    usage: '小号按钮（sm）、表格行内平铺按钮、分段滑块高亮块、下拉内嵌搜索框、弹窗关闭按钮',
  },
  {
    id: 'control-md',
    name: 'Control-MD 标准控件',
    pxLabel: '12px',
    tailwind: 'rounded-xl',
    role: '表单与基础容器基准',
    usage: '中/大号按钮、标准输入框、文本域、下拉触发器、下拉选项行、单/多选卡片、紧凑/网格表格、浮雕行卡片、内嵌横幅',
  },
  {
    id: 'surface',
    name: 'Surface 浮层卡片',
    pxLabel: '16px',
    tailwind: 'rounded-2xl',
    role: '内容面板与浮层',
    usage: '悬浮磨砂表格、磨砂居中/高危确认弹框、所有悬浮下拉菜单、空状态/骨架屏、拖拽与队列上传、倒计时/撤销 Toast、区间导览分页',
  },
  {
    id: 'shell',
    name: 'Shell 空间骨架',
    pxLabel: '22px',
    tailwind: 'rounded-[22px]',
    role: '应用级大玻璃板',
    usage: '主工作区前景大玻璃板（rounded-l-[22px]）、悬浮圆角抽屉（rounded-[22px]）',
  },
  {
    id: 'pill',
    name: 'Pill 极光胶囊',
    pxLabel: '9999px',
    tailwind: 'rounded-full',
    role: '胶囊家族与开关',
    usage: '顶部胶囊导航、极光胶囊/长条分页及其内部按钮与条数选择、流光胶囊 Tab、开关滑块、胶囊 Toast',
  },
] as const;

export interface AegisComponentRadiusSpec {
  component: string;
  containerRadius: string;
  innerControlRadius: string;
  spacingRule: string;
  notes: string;
}

export const AEGIS_COMPONENT_RADIUS_MATRIX: readonly AegisComponentRadiusSpec[] = [
  {
    component: '分页（Pagination）',
    containerRadius: '胶囊/长条 rounded-full · 紧凑 rounded-xl · 卡片/加载 rounded-2xl',
    innerControlRadius: '页码/翻页/条数胶囊 rounded-full · 菜单项 rounded-xl · 紧凑输入 rounded-lg',
    spacingRule: '外框 py-1.5 pl-4 pr-1.5 · 内嵌胶囊 gap-1 p-1 · 控件统一高 38px',
    notes: 'Capsule Bar 内部控件与 Capsule 分页样式完全对齐',
  },
  {
    component: '表格（Table）',
    containerRadius: '磨砂/展开 rounded-2xl · 高密/网格 rounded-xl · 浮雕行 rounded-xl',
    innerControlRadius: '行操作按钮 rounded-lg · 收起菜单 rounded-2xl + 项 rounded-xl · 复选框 5px',
    spacingRule: '表头固定 40px · 单行 48px · 双行 64px · 单元格 px-4',
    notes: '操作 ≤ 3 项平铺，> 3 项收起至浮层菜单',
  },
  {
    component: '表单（Form）',
    containerRadius: '输入 / 多文本 / 下拉触发器 / 策略卡 rounded-xl · 下拉面板 rounded-2xl',
    innerControlRadius: '复选框 5px · 单选/开关 rounded-full · 下拉选项 rounded-xl · 多选Tag/清除 rounded-md',
    spacingRule: '单行统一 31px (h-[31px]) · Label 间距 6px (space-y-1.5) · 标签 12px / 值 13px / 提示 11px',
    notes: '覆盖输入框、多文本、下拉单选/多选、选择框、单选、多选 7 类控件，统一 default / error(红框+浅红底+警示标) / success / disabled 校验态',
  },
  {
    component: '弹框（Modal）',
    containerRadius: '磨砂居中 / 高危确认 rounded-2xl',
    innerControlRadius: '关闭图标 rounded-lg · 高危头部图标/摘要卡 rounded-xl',
    spacingRule: '宽 560/760/960px · 高 220px~85vh · z-index: 1000 · 头 px-6 py-4 · 体 p-6 · 尾 gap-2.5',
    notes: 'Portal 顶层挂载，打开前自动互斥关闭 Drawer；超长内容仅中间内容区滚动',
  },
  {
    component: '抽屉（Drawer）',
    containerRadius: '悬浮圆角 rounded-[22px]',
    innerControlRadius: '关闭图标 rounded-lg · 内部卡片/代码块 rounded-xl',
    spacingRule: '宽 460/540px · 视口留白 12px (p-3) · z-index: 800 · 头 px-6 py-4 · 体 p-6 · 尾 px-6 py-3.5',
    notes: '仅保留悬浮离边圆角形态；头部无图标、头尾固定仅内容区滚动，与 Modal (1000) 严格互斥',
  },
  {
    component: '按钮（Button）',
    containerRadius: '表格操作列 26px rounded-lg · 其余标准 32px rounded-xl · 按钮组/拆分按钮 rounded-xl',
    innerControlRadius: '拆分按钮下拉面板 rounded-2xl + 菜单项 rounded-xl',
    spacingRule: '双档高度：表格操作列 h-[26px] px-2.5 · 其余全部 h-8 (32px) px-3.5',
    notes: '涵盖主按钮、默认按钮、禁用按钮、危险按钮、加载按钮、文字按钮、带图标按钮、下拉拆分按钮 8 类',
  },
  {
    component: '选项卡（Tabs）',
    containerRadius: '流光胶囊/独立描边 rounded-full · 分段滑块 rounded-xl',
    innerControlRadius: '胶囊滑块 rounded-full · 分段滑块 rounded-lg · 底部指示条 rounded-full',
    spacingRule: '轨道 p-1 · 选项间距 gap-1 / gap-2 / gap-6 · 字号 14px (--fs-md)',
    notes: '仅保留 4 种核心形态；强制 whitespace-nowrap shrink-0 与箭头键切换',
  },
  {
    component: '上传 / 状态 / Toast',
    containerRadius: '微光双行卡 / 拖拽 / 空态 rounded-2xl · 极光宝石(单/双行)/极简微光胶囊 rounded-full',
    innerControlRadius: '语义高光圆标 rounded-full · 紧凑上传 rounded-xl · 行内确认 rounded-lg',
    spacingRule: '右上角固定 top-5 right-5 · z-[1100] · 堆叠间距 gap-2.5 · 自适应宽 max-w-[360px]',
    notes: '纯净中性磨砂外壳（无彩色底），单/双行宝石胶囊统一 rounded-full 与自适应最大宽 360px，仅保留成功/失败/警告/提示 4 语义',
  },
] as const;

export interface AegisFontSizeToken {
  varName: string;
  px: number;
  tailwind: string;
  lineHeight: string;
  usage: string;
  isHeading?: boolean;
}

export const AEGIS_FONT_SIZE_SCALE: readonly AegisFontSizeToken[] = [
  {
    varName: '--fs-xs',
    px: 11,
    tailwind: 'text-[11px]',
    lineHeight: '16px',
    usage: '辅助文字、弹窗副标题、时间戳',
  },
  {
    varName: '--fs-sm',
    px: 12,
    tailwind: 'text-xs',
    lineHeight: '18px',
    usage: '表头、徽章、筛选栏输入/下拉、分页',
  },
  {
    varName: '--fs-base',
    px: 13,
    tailwind: 'text-[13px]',
    lineHeight: '20px',
    usage: '表格正文、列表项、默认正文',
  },
  {
    varName: '--fs-md',
    px: 14,
    tailwind: 'text-sm',
    lineHeight: '20px',
    usage: 'Tab 标签页、常规按钮文字',
  },
  {
    varName: '--fs-lg',
    px: 15,
    tailwind: 'text-[15px]',
    lineHeight: '22px',
    usage: '弹窗标题、抽屉标题、小节标题',
    isHeading: true,
  },
  {
    varName: '--fs-xl',
    px: 16,
    tailwind: 'text-base',
    lineHeight: '24px',
    usage: '卡片标题',
    isHeading: true,
  },
  {
    varName: '--fs-2xl',
    px: 18,
    tailwind: 'text-lg',
    lineHeight: '26px',
    usage: '二级页面标题',
    isHeading: true,
  },
  {
    varName: '--fs-3xl',
    px: 20,
    tailwind: 'text-xl',
    lineHeight: '28px',
    usage: '区域大标题',
    isHeading: true,
  },
  {
    varName: '--fs-4xl',
    px: 24,
    tailwind: 'text-2xl',
    lineHeight: '32px',
    usage: '页面主标题',
    isHeading: true,
  },
] as const;

