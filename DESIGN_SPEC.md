# AegisXDR 基准间距与圆角设计规范

本规范基于 `src/components/ui/designTokens.ts` 提炼，所有新增页面、业务模块与基础组件均须严格遵循以下基准网格、圆角分级与同心嵌套法则，禁止随意引入未定义圆角（如 `10px`、`14px`、`18px`、`24px`）。

---

## 一、基准间距体系（4px Base Grid）

全局采用 **4px** 作为空间最小量化单元（Tailwind CSS `1 = 4px`），所有 `padding`、`margin`、`gap` 原则上落在 4px 步阶内（表单标签与紧凑嵌套允许 6px / `1.5` 微调）：

| 步阶 | 像素 / rem | Tailwind 常用类 | 角色定位 | 典型场景 |
| :--- | :--- | :--- | :--- | :--- |
| **XS** | `4px` / `0.25rem` | `p-1` / `gap-1` | 极紧凑内核 | 胶囊分页内页码间距、分段控制器轨道内边距、徽标微距 |
| **SM** | `8px` / `0.5rem` | `p-2` / `gap-2` | 控件内微距 | 按钮图标与文字间距、Label 与控件间距（`space-y-1.5` / `2`）、同组按钮间距 |
| **MD** | `12px` / `0.75rem` | `p-3` / `gap-3` | 组件内部区块 | 悬浮抽屉视口外边距（`p-3`）、卡片网格间距、长条分页元素间距 |
| **LG** | `16px` / `1rem` | `p-4` / `gap-4` | 标准容器间距 | 紧凑卡片内边距、下拉列表容器留白、表单行间距、多列栅格默认间距 |
| **XL** | `20px` / `1.25rem` | `p-5` / `gap-5` | 主卡片内边距 | 规范展示卡内边距、抽屉主体垂直留白（`py-5`）、双栏面板间距 |
| **2XL** | `24px` / `1.5rem` | `p-6` / `gap-6` | 弹框与主区留白 | 弹框主体（`p-6`）、主工作区左右安全边距（`px-6`）、宽幅双栏间距 |
| **3XL** | `36px` / `2.25rem` | `space-y-9` | 章节纵向节奏 | 页面一级板块之间的纵向视觉呼吸感 |

### 按钮比例与嵌套法则
- **按钮内边距黄金比**：水平内边距 $\approx 2 \times$ 垂直内边距（`sm`: `px-3 py-1.5`；`md`: `px-4 py-2`；`lg`: `px-5 py-2.5`）。
- **容器包络原则**：容器外边距 $\ge$ 内部子元素间距（主卡片最小内边距 `16px`）。

---

## 二、6 级标准化圆角体系（Border Radius Tokens）

项目所有视觉元素仅允许使用以下 **6 个标准圆角层级**，确保视觉语言高度统一：

| Token | 圆角值 | Tailwind 类 | 角色层级 | 适用范围 |
| :--- | :--- | :--- | :--- | :--- |
| **`micro`** | `5px–6px` | `rounded-[5px]` / `rounded-md` | 原子标记层 | 复选框（`5px`）、多选 Tag 徽标、快捷键 `<kbd>`、极小关闭图标、品牌小方标 |
| **`control-sm`** | `8px` | `rounded-lg` | 高密度操作层 | `sm` 小号按钮、表格行内操作按钮、分段滑块高亮块、下拉内嵌搜索框、弹窗关闭按钮 |
| **`control-md`** | `12px` | `rounded-xl` | 表单与基础容器基准 | `md`/`lg` 按钮、标准输入框、文本域、下拉触发器、下拉选项行、单/多选卡片、紧凑/网格表格、浮雕行卡片、内嵌横幅 |
| **`surface`** | `16px` | `rounded-2xl` | 内容面板与浮层 | 悬浮磨砂表格、磨砂居中/高危确认弹框、所有悬浮下拉菜单、空状态/骨架屏、拖拽与队列上传、倒计时/撤销 Toast、区间导览分页 |
| **`shell`** | `22px` | `rounded-[22px]` | 空间骨架容器 | 主工作区前景大玻璃板（`rounded-l-[22px]`）、悬浮圆角抽屉（`rounded-[22px]`） |
| **`pill`** | `9999px` | `rounded-full` | 极光胶囊家族与开关 | 顶部胶囊导航、极光胶囊/长条分页及其内部控件、流光胶囊 Tab、开关滑块、胶囊 Toast |

### 同心嵌套圆角公式
当一个圆角容器内部嵌套另一个带背景/边框的子元素时，必须满足同心圆弧视觉规则：

$$R_{\text{inner}} = \max(R_{\text{outer}} - \text{Padding},\ 4\text{px})$$

- **浮层菜单示例**：外框 `rounded-2xl`（`16px`）+ 内边距 `p-1.5`（`6px`） $\rightarrow$ 内部选项使用 `rounded-xl`（`12px`）或 `rounded-lg`（`8px`）。
- **分段控制器示例**：外框 `rounded-xl`（`12px`）+ 内边距 `p-1`（`4px`） $\rightarrow$ 内部高亮滑块使用 `rounded-lg`（`8px`）。
- **胶囊长条分页示例**：外层胶囊长条 `rounded-full` + `py-1.5 pr-1.5`（`6px`） $\rightarrow$ 内部每页条数选择胶囊与分页胶囊同样使用 `rounded-full`，保持同心圆弧。

---

## 三、全组件圆角对照矩阵

| 组件类别 | 容器外框圆角 | 内部子控件 / 浮层圆角 | 关键尺寸与间距约束 |
| :--- | :--- | :--- | :--- |
| **分页（Pagination）** | 胶囊 / 长条：`rounded-full`（移动端折行 `rounded-2xl`）<br>紧凑运维：`rounded-xl`<br>区间导览 / 流式加载：`rounded-2xl` | 页码 / 翻页 / 条数按钮：`rounded-full`<br>条数下拉菜单：`rounded-2xl` + 选项 `rounded-xl`<br>紧凑页码输入框：`rounded-lg` | 长条内条数选择器与分页胶囊等高 `38px`；内部按钮统一 `28px`（`w-7 h-7`） |
| **表格（Table）** | 磨砂 / 展开：`rounded-2xl`<br>高密 / 网格：`rounded-xl`<br>独立浮雕行：`rounded-xl` | 行内平铺按钮：`rounded-lg`<br>收起操作菜单：`rounded-2xl` + 项 `rounded-xl`<br>行复选框：`rounded-[5px]` | 表头固定 `40px`，单行 `48px`，双行 `64px`，单元格 `px-4` |
| **表单（Form）** | 输入 / 多文本 / 下拉触发器 / 单多选策略卡：`rounded-xl`<br>下拉面板：`rounded-2xl` | 复选框：`rounded-[5px]`<br>单选圆点 / 开关滑块：`rounded-full`<br>下拉选项：`rounded-xl`<br>多选 Tag / 清除：`rounded-md` | 单行高度统一 `31px`（`h-[31px]` / `min-h-[31px]`）；Label 与控件间距 `space-y-1.5`（`6px`）；字号 `12px` 标签 / `13px` 值 / `11px` 提示；全控件支持 `default` / `error`（红框+浅红底+警示图标） / `success` / `disabled` 校验态 |
| **弹框（Modal）** | 磨砂居中 / 高危确认：`rounded-2xl` | 关闭按钮：`rounded-lg`<br>高危头部图标 / 摘要卡：`rounded-xl` | 三档标准宽度 `560px / 760px / 960px`；高度限制 `min-height: 220px` / `max-height: 85vh`（头尾固定，仅内容区滚动）；层级 `z-index: 1000`（Portal），打开前自动互斥关闭 Drawer；头部 `px-6 py-4`；主体 `p-6`；底部 `px-6 py-3.5 gap-2.5` |
| **抽屉（Drawer）** | 悬浮圆角：`rounded-[22px]` | 关闭按钮：`rounded-lg`<br>内部卡片 / 代码块：`rounded-xl` | 双档宽度 `460px / 540px`；悬浮视口外留白 `12px`（`p-3`）；层级 `z-index: 800`（Portal），与 Modal 严格互斥；头部无图标 `px-6 py-4`；主体 `p-6`；底部 `px-6 py-3.5` |
| **按钮（Button）** | 表格操作列（`table`）：`rounded-lg`<br>其余标准（`default`）/ 图标 / 按钮组 / 下拉拆分：`rounded-xl` | 下拉拆分菜单：`rounded-2xl` + 项 `rounded-xl` | 双档高度：表格操作列 `26px`（`h-[26px] px-2.5`）；其余全场景 `32px`（`h-8 px-3.5`）；覆盖主、默认、禁用、危险、加载、文字、带图标、下拉拆分 8 类 |
| **选项卡（Tabs）** | 胶囊 / 独立描边：`rounded-full`<br>分段滑块：`rounded-xl` | 胶囊滑块：`rounded-full`<br>分段滑块：`rounded-lg`<br>底部指示线：`h-0.5 rounded-full` | 轨道内边距 `p-1`；全形态强制 `whitespace-nowrap shrink-0`、`14px` 字号与键盘左右切换 |
| **上传 / 状态 / Toast** | 微光双行卡 / 拖拽 / 空态：`rounded-2xl`<br>紧凑上传：`rounded-xl`<br>极光宝石（单/双行）/ 极简微光胶囊：`rounded-full` | 语义高光圆标：`rounded-full`<br>行内确认按钮：`rounded-lg` | Toast 固定右上角 `top-5 right-5`（`z-[1100]`），采用纯净中性磨砂外壳；单/双行宝石胶囊均使用 `rounded-full` 与自适应宽度（最大 `360px`），仅保留成功 / 失败 / 警告 / 提示 4 语义 |

---

## 四、字号阶梯与排版规范（`--fs-*`）

全局在 `src/index.css` 中声明 9 级 CSS 字号变量 `--fs-xs` 至 `--fs-4xl`（对应 `11px` ~ `24px`），所有正文、控件、表头与标题必须从以下阶梯取值，禁止出现 `10.5px`、`13.5px`、`17px`、`22px` 等任意字号：

| CSS 变量 | 字号 / 行高 | Tailwind 等效类 | 语义场景 |
| :--- | :--- | :--- | :--- |
| `--fs-xs` | `11px` / `16px` | `text-[11px]` | 辅助文字、弹窗副标题、时间戳 |
| `--fs-sm` | `12px` / `18px` | `text-xs` | 表头、徽章、筛选栏输入/下拉、分页 |
| `--fs-base` | `13px` / `20px` | `text-[13px]` | 表格正文、列表项、默认正文 |
| `--fs-md` | `14px` / `20px` | `text-sm` | Tab 标签页、常规按钮文字 |
| `--fs-lg` | `15px` / `22px` | `text-[15px]` | 弹窗标题、抽屉标题、小节标题 |
| `--fs-xl` | `16px` / `24px` | `text-base` | 卡片标题 |
| `--fs-2xl` | `18px` / `26px` | `text-lg` | 二级页面标题 |
| `--fs-3xl` | `20px` / `28px` | `text-xl` | 区域大标题 |
| `--fs-4xl` | `24px` / `32px` | `text-2xl` | 页面主标题 |

### 字体家族与数值对齐约束
- **标题字体（Display）**：`Plus Jakarta Sans` + `Noto Sans SC`（`.font-display`），字重 `600`（`font-semibold`）。
- **正文字体（Body）**：`DM Sans` + `Noto Sans SC`，默认正文 `13px`（`--fs-base`），常规控件与标签 `12px–14px`。
- **等宽与表格数字（Data & Telemetry）**：IP、端口、CVE、页码、统计计数与时间戳必须搭配 `font-mono tabular-nums`（`JetBrains Mono`），保证纵列对齐与翻页不抖动。

