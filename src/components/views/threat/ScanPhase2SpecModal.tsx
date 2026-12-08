import React, { useState } from 'react';
import { Check, Copy, FileText } from 'lucide-react';
import { AegisButton, AegisModal } from '../../ui';

interface ScanPhase2SpecModalProps {
  open: boolean;
  onClose: () => void;
}

const PHASE2_SPEC_MARKDOWN = `# 扫描探测（防扫描告警）二期需求确认文档（前后端对齐）

## 一、核心业务共识与页面分工
1. **聚合维度分工（已确认）**：
   - **扫描探测**：按 **源 IP（\`GROUP BY src_ip\`）** 实时聚合（无论水平扫描还是垂直扫描，处置对象都是扫描源 IP）。
   - **漏洞利用**：按 **「漏洞名称 + 源 IP」** 聚合，并显式展示 **命中次数（\`命中 N 次\`）**。
2. **引擎动作与执行结果（后端返回）**
   - 扫描行为检测【开启】+ 全局阻断【开启】：动作 = \`拒绝（BLOCK）\`，执行结果由后端返回 \`阻断成功\` 或 \`阻断失败\`。
   - 扫描行为检测【开启】+ 全局阻断【关闭】：日志照常产生，动作 = \`拒绝（BLOCK）\`，因未实际发送 RST 阻断包，执行结果固定为 \`目标未响应\`。
3. **人工处置状态（运营闭环，5 态）**
   - 状态筛选栏：\`全部 | 未处理 | 已封禁 | 已加白 | 已忽略\`。
   - 处置动作仅保留：**封禁源 IP**、**加入白名单**、**忽略**（扫描探测属于侦察阶段，**不提供「隔离受害主机」**）。
   - 状态优先级：\`已加白\` > \`已封禁\` > \`已忽略\` > \`未处理\`。
4. **页面结构精简**
   - 去掉原「历史审计溯源」Tab（统一由顶部时间范围 \`当天 / 24h / 7D / 30D\` 查询实时与历史记录）。
   - 去掉顶层「扫描监控 / 防扫描白名单」大 Tab，主布局对齐「漏洞利用」；「防扫描白名单 (N)」收口至状态栏最右侧按钮，点击抽屉管理增删查。
   - 保留顶部引擎配置状态栏（展示扫描检测开关、全局阻断、垂直/水平阈值，快捷跳转引擎配置）。

---

## 二、为什么「扫描探测」按源 IP 聚合（含真实数据举例）
> 典型真实场景：单个源 IP \`10.10.10.50\` 在 10 分钟内发起水平扫描，随机跳跃扫描了 \`236 个不同目的 IP\`（跨多个不同网段），产生 \`240 条\` 原始日志。

- **为什么不能按「目的 IP」聚合**：240 条日志对应 236 个不同目的 IP，按目的 IP 聚合后仍是 236 条，几乎无法压缩刷屏。
- **为什么不能按「/24 网段」强聚合**：水平扫描目标常跨网段随机跳跃，无法归入同一 /24 网段。
- **水平扫描 & 垂直扫描都按「源 IP」聚合的效果**：
  1. **已有该源 IP**：主列表只保留 **1 条**；每次新日志到来时，不新增行，直接刷新该源 IP 的**最新命中时间、最新目的 IP:端口、最新动作/执行结果**，并更新被扫目的 IP 数与端口数汇总。
  2. **新源 IP 首次命中（仅 1 条）**：后端返回相同结构（\`totalHits: 1, dstIpCount: 1\`），前端目标直接按单条展示 \`10.54.183.12:22\`。
  3. **点击「详情」**：传 \`srcIp + timeRange\` 按需分页查看该源 IP 扫过的全部目的 IP 列表与一条条原始日志明细。

---

## 三、同一源 IP 隔一段时间再次命中：处置状态流转规则（举例）
假设源 IP \`10.10.10.50\` 在 \`13:56\` 扫了一波，20 分钟后 \`14:16\` 又产生了一条新扫描日志：
1. **场景 A — 之前点了「忽略」**：
   - 13:56 管理员点了「忽略」（后端记录该源 IP \`ignoredAt = 13:56:55\`）。
   - 14:16 新日志到达（\`latestTime > ignoredAt\`）→ 主列表仍为同一条，但**处置状态自动重置为 \`未处理（pending）\`** 并置顶刷新，避免漏看复发。
2. **场景 B — 之前点了「封禁源 IP」或「加入白名单」**：
   - 封禁/加白为源 IP 级全局生效策略，保持 \`已封禁（banned）\` 或 \`已加白（whitelisted）\` 状态不变，不回退为未处理。

---

## 四、前端改造与交互备注（Frontend）
1. **主列表按源 IP 聚合展示**：
   - 卡片标题展示扫描类型（\`水平扫描行为\` / \`垂直扫描行为\` / \`垂直 + 水平扫描\`），右侧展示处置状态。
   - 目标自适应 3 种文案：
     - 仅 1 条（\`totalHits === 1 && dstIpCount === 1\`）：\`10.54.183.12:22\`
     - 单目标多端口（垂直扫，\`dstIpCount === 1 && totalHits > 1\`）：\`10.60.66.24 (4 个端口 · 4 条)\`
     - 多目标跳跃扫（水平扫，\`dstIpCount > 1\`）：\`172.16.40.18 等 236 个目的 IP (18 端口 · 240 条)\`
   - 检索支持告警名称、源 IP、目的 IP、目的端口四项；支持独立卡片（默认）与标准表格切换及无日志空状态。
2. **详情抽屉按需懒加载 + 双分页**：
   - 点击「详情 →」时传 \`srcIp + timeRange\` 请求子接口，主列表绝不携带明细数组。
   - Tab 1：**被扫目的 IP 汇总**（支持抽屉内搜目的 IP + 分页；点击某台目的 IP 联动带入 \`dstIp\` 查明细）。
   - Tab 2：**原始扫描日志明细**（时间倒序分页，每条含时间、目的 IP:端口、规则名、动作/执行结果）。
3. **防扫描白名单抽屉**：
   - 收口至状态栏最右侧按钮唤起，新增与移出均在抽屉内原地完成。

---

## 五、后端接口与查询聚合约定（Backend）
> 核心原则：**无需定时攒批等待，也无需按 /24 网段归类**。原始日志实时入库，主列表与详情列表均通过查询时实时 \`GROUP BY\` + 分页返回。

### 接口 1：主列表按「源 IP」聚合分页
- **Path**：\`GET /api/v2/scan-alerts/aggregated\`
- **Query 参数**：\`timeRange (today|24h|7d|30d)\` 或 \`startTime / endTime\`、\`status (all|pending|banned|whitelisted|ignored)\`、\`ruleName\`、\`srcIp\`、\`dstIp\`、\`dstPort\`、\`page\`、\`pageSize\`
- **查询逻辑**：按时间与过滤条件筛选原始日志后 \`GROUP BY src_ip ORDER BY MAX(timestamp) DESC\` 分页。
- **返回示例（多条聚合 vs 单条命中，结构完全一致）**：
\`\`\`json
[
  {
    "srcIp": "10.10.10.50",
    "ruleTypes": ["horizontal"],        // 同时命中垂直和水平时返回 ["horizontal", "vertical"]
    "latestRuleName": "水平扫描行为",
    "latestTime": "2026-11-26 14:16:08",
    "latestAction": "BLOCK",
    "latestBlockResult": "阻断成功",     // 阻断成功 | 阻断失败 | 目标未响应
    "dispositionStatus": "pending",     // 原已忽略但 latestTime > ignoredAt → 自动返回 pending
    "totalHits": 241,                   // 累计条数 COUNT(*)
    "dstIpCount": 236,                  // COUNT(DISTINCT dst_ip)
    "dstPortCount": 18,                 // COUNT(DISTINCT dst_port)
    "sampleDstIp": "10.254.239.50",     // 最新一条的目的 IP
    "sampleDstPort": 161                // 最新一条的目的端口
  },
  {
    "srcIp": "172.16.88.73",
    "ruleTypes": ["vertical"],
    "latestRuleName": "垂直扫描行为",
    "latestTime": "2026-11-26 13:45:02",
    "latestAction": "BLOCK",
    "latestBlockResult": "目标未响应",   // 全局阻断关闭时的返回值
    "dispositionStatus": "pending",
    "totalHits": 1,
    "dstIpCount": 1,
    "dstPortCount": 1,
    "sampleDstIp": "10.54.183.12",
    "sampleDstPort": 22
  }
]
\`\`\`

### 接口 2：详情抽屉 - 被扫目的 IP 汇总分页
- **Path**：\`GET /api/v2/scan-alerts/targets\`
- **Query 参数**：\`srcIp\`（必填）、\`timeRange / startTime / endTime\`、\`dstIpKeyword\`（可选）、\`page\`、\`pageSize\`
- **查询逻辑**：\`WHERE src_ip = ? AND timestamp BETWEEN ? AND ? GROUP BY dst_ip ORDER BY hit_count DESC\`
- **返回单条结构**：\`{ dstIp, hitCount, portCount, samplePorts: [22, 80, 443], latestTime, latestBlockResult }\`

### 接口 3：详情抽屉 - 原始扫描日志明细分页
- **Path**：\`GET /api/v2/scan-alerts/logs\`
- **Query 参数**：\`srcIp\`（必填）、\`dstIp\`（可选，用于从目的汇总下钻）、\`timeRange / startTime / endTime\`、\`page\`、\`pageSize\`
- **查询逻辑**：\`WHERE src_ip = ? [AND dst_ip = ?] ORDER BY timestamp DESC LIMIT pageSize OFFSET ...\`
- **返回单条结构**：\`{ id, timestamp, srcIp, srcPort, dstIp, dstPort, ruleType, ruleName, action, blockResult, packets }\`

### 接口 4：处置与白名单联动
- **封禁源 IP**：\`POST /api/v2/scan-alerts/ban-src-ip\` → 下发 Drop 自定义策略（\`ban_src_ip\`），该源 IP 全局处置态为 \`banned\`（全局阻断关闭时提示）。
- **加入白名单**：\`POST /api/v2/scan-whitelist\` → 写入全局白名单，停止该源 IP 后续检测与阻断，处置态为 \`whitelisted\`。
- **忽略告警**：\`POST /api/v2/scan-alerts/ignore\` → 按 \`src_ip\` 记录 \`ignoredAt = NOW()\`，若后续出现 \`timestamp > ignoredAt\` 的新扫描日志，查询时自动重新判定为 \`pending\`。

---

## 六、找研发评审时可直接核对的 4 个确认点
1. **聚合查询性能**：在 7D / 30D 时间范围内对扫描日志表执行 \`GROUP BY src_ip\` + \`COUNT(DISTINCT dst_ip)\` 分页，当前存储引擎（ES / ClickHouse / MySQL）是否可直接支撑？
2. **忽略后复发重置**：忽略按 \`src_ip\` 记录 \`ignoredAt\` 时间戳，查询时满足 \`MAX(timestamp) > ignoredAt\` 自动恢复为 \`未处理（pending）\`，后端实现是否确认采用该方案？
3. **阻断结果字段**：全局阻断开启时返回 \`阻断成功 / 阻断失败\`，关闭时日志照常落库且返回 \`目标未响应\`，与引擎实际回传是否一致？
4. **详情双子接口**：详情抽屉的「被扫目的 IP 汇总分页（\`/targets\`）」与「原始日志明细分页（\`/logs\`）」是否可同步排入二期？
`;

export function ScanPhase2SpecModal({ open, onClose }: ScanPhase2SpecModalProps) {
  const [copied, setCopied] = useState(false);
  const [activeSection, setActiveSection] = useState<'all' | 'frontend' | 'backend'>('all');

  const handleCopyMarkdown = () => {
    navigator.clipboard?.writeText(PHASE2_SPEC_MARKDOWN).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <AegisModal
      open={open}
      onClose={onClose}
      variant="glass"
      size="wide"
      title="扫描探测 · 二期需求确认（前后端备注）"
      subtitle="按源 IP 实时聚合、忽略复发重置规则、阻断结果语义与双层分页接口约定"
      icon={<FileText className="w-5 h-5 text-violet-600 dark:text-violet-400" />}
      footerLeft={
        <span className="text-xs text-slate-500 dark:text-slate-400">
          可直接复制 Markdown 发给研发评审对齐（含真实场景举例与 4 个待确认点）
        </span>
      }
      footer={
        <>
          <AegisButton
            variant="default"
            leftIcon={
              copied ? (
                <Check className="w-3.5 h-3.5 text-emerald-600" />
              ) : (
                <Copy className="w-3.5 h-3.5" />
              )
            }
            onClick={handleCopyMarkdown}
          >
            {copied ? '已复制完整文档' : '复制 Markdown 文档'}
          </AegisButton>
          <AegisButton variant="primary" onClick={onClose}>
            确认关闭
          </AegisButton>
        </>
      }
    >
      <div className="space-y-4 text-[13px] text-slate-700 dark:text-slate-300">
        {/* 视角快捷过滤 */}
        <div className="flex items-center justify-between gap-3 pb-2 border-b border-slate-200/80 dark:border-white/[0.08]">
          <div className="inline-flex items-center gap-1 p-0.5 rounded-lg bg-slate-100/90 dark:bg-white/[0.05] border border-slate-200/75 dark:border-white/[0.08]">
            {(
              [
                { id: 'all', label: '全部说明' },
                { id: 'frontend', label: '仅看前端备注' },
                { id: 'backend', label: '仅看后端备注' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveSection(tab.id)}
                className={`px-2.5 py-1 rounded-md text-xs transition-colors ${
                  activeSection === tab.id
                    ? 'bg-white dark:bg-slate-800 text-slate-900 dark:text-white font-medium shadow-xs'
                    : 'text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
          <span className="text-[11px] font-mono text-slate-400">状态：二期待研发评审确认</span>
        </div>

        {/* 一、业务共识 + 为什么按源 IP 聚合 */}
        {activeSection === 'all' && (
          <section className="space-y-2.5">
            <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white">
              一、聚合规则与状态流转举例（可直接拿去和开发对齐）
            </h3>
            <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] bg-slate-50/70 dark:bg-white/[0.02] p-3.5 space-y-2.5 text-xs leading-relaxed">
              <p>
                <strong className="text-slate-900 dark:text-slate-100">
                  1. 为什么「扫描探测」按源 IP 聚合？（与「漏洞利用」分工清晰）
                </strong>
                <br />
                举例：源 IP <span className="font-mono font-medium text-slate-900 dark:text-white">10.10.10.50</span> 在 10 分钟内发起水平扫描，跳跃扫描了 <span className="font-mono font-medium text-slate-900 dark:text-white">236 个不同目的 IP</span>，共产生 <span className="font-mono font-medium">240 条</span>日志。按目的 IP 聚合仍有 236 条（压不住），按 /24 网段无法覆盖跳跃 IP；无论水平还是垂直扫描，处置对象都是扫描源，因此<strong>按源 IP 聚合</strong>压成<strong>主列表 1 条</strong>（最新目的展示 <span className="font-mono">10.254.239.50 等 236 个目的 IP</span>）。而「漏洞利用」页面则按「漏洞名称 + 源 IP」聚合并显式显示命中次数。
              </p>

              <p>
                <strong className="text-slate-900 dark:text-slate-100">
                  2. 新日志进来怎么更新？（已有该源 IP 则刷新合并，没有则新增）
                </strong>
                <br />
                • <strong>已有该源 IP</strong>：不新增第 2 行，直接把该源 IP 的「最新时间、最新目的 IP:端口、最新动作/结果」更新成最新一条，同时累加被扫目的 IP 数与总条数。
                <br />
                • <strong>新源 IP 首次命中 / 仅 1 条</strong>：新增一条排到最前；当 <span className="font-mono">totalHits = 1 且 dstIpCount = 1</span> 时，目标直接显示 <span className="font-mono">10.54.183.12:22</span>。
              </p>

              <p>
                <strong className="text-slate-900 dark:text-slate-100">
                  3. 同一源 IP 20 分钟后再次触发，处置状态怎么变？
                </strong>
                <br />
                • <strong>原状态 = 已忽略</strong>：例如 13:56 点了「忽略」（后端按 <span className="font-mono">src_ip</span> 记 <span className="font-mono">ignoredAt = 13:56:55</span>），14:16 又扫了一条（<span className="font-mono">latestTime &gt; ignoredAt</span>）→ 该条<strong>自动重置回「未处理」</strong>并置顶，避免漏看复发。
                <br />
                • <strong>原状态 = 已封禁 / 已加白</strong>：封禁和加白为源 IP 级全局生效策略，保持「已封禁 / 已加白」不变。
              </p>

              <p>
                <strong className="text-slate-900 dark:text-slate-100">
                  4. 动作与阻断结果语义 + 处置动作边界：
                </strong>
                <br />
                • 全局阻断开启：动作 <code className="font-mono text-rose-600 dark:text-rose-400">拒绝</code>，后端返回 <code className="font-mono text-emerald-600 dark:text-emerald-400">阻断成功</code> 或 <code className="font-mono text-rose-600 dark:text-rose-400">阻断失败</code>；全局阻断关闭：日志照常产生，结果固定为 <code className="font-mono text-amber-600 dark:text-amber-400">目标未响应</code>。
                <br />
                • 状态栏固定 5 态 <span className="font-mono">全部 | 未处理 | 已封禁 | 已加白 | 已忽略</span>；扫描属侦察阶段，仅保留<strong>封禁源 IP / 加入白名单 / 忽略</strong>（不加隔离受害主机）。
              </p>
            </div>
          </section>
        )}

        {/* 二、前端备注 */}
        {(activeSection === 'all' || activeSection === 'frontend') && (
          <section className="space-y-2">
            <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white">
              二、前端实现备注（Frontend）
            </h3>
            <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] p-3.5 space-y-2 text-xs leading-relaxed">
              <p>
                <strong className="text-slate-900 dark:text-slate-100">• 主列表按源 IP 聚合与自适应目标文案：</strong>
                主列表不按 /24 强聚合，目标文案按 3 种情况自适应：仅 1 条（<span className="font-mono">10.54.183.12:22</span>）、单目的多端口（<span className="font-mono">10.60.66.24 (4 个端口 · 4 条)</span>）、多目的跳跃扫（<span className="font-mono">172.16.40.18 等 236 个目的 IP (18 端口 · 240 条)</span>）。
              </p>
              <p>
                <strong className="text-slate-900 dark:text-slate-100">• 筛选与布局对齐「漏洞利用」：</strong>
                去掉顶层「扫描监控 / 防扫描白名单」与「历史审计溯源」大 Tab，保留顶部引擎配置状态栏；检索支持告警名称、源 IP、目的 IP、目的端口四项；支持独立卡片（默认）与标准表格切换及无日志空状态。
              </p>
              <p>
                <strong className="text-slate-900 dark:text-slate-100">• 详情抽屉按需懒加载 + 双分页：</strong>
                点击「详情 →」时传 <span className="font-mono">srcIp + timeRange</span> 请求子接口，抽屉内分「被扫目的 IP 汇总（支持搜 IP 与点击下钻）」与「原始扫描日志明细（按时间倒序分页）」两个页签。
              </p>
              <p>
                <strong className="text-slate-900 dark:text-slate-100">• 防扫描白名单抽屉：</strong>
                收口至状态栏最右侧按钮唤起，新增与移出均在抽屉内原地完成。
              </p>
            </div>
          </section>
        )}

        {/* 三、后端备注 */}
        {(activeSection === 'all' || activeSection === 'backend') && (
          <section className="space-y-2.5">
            <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white">
              三、后端接口与聚合查询备注（Backend）
            </h3>
            <div className="rounded-xl border border-slate-200/85 dark:border-white/[0.08] p-3.5 space-y-3 text-xs leading-relaxed">
              <p className="text-slate-600 dark:text-slate-300">
                <strong className="text-slate-900 dark:text-slate-100">核心原则：</strong>
                原始日志正常实时写入（无攒批等待），前端展示的聚合全部由接口在查询时段内<strong>实时 GROUP BY src_ip + 分页</strong>计算返回，主列表不携带明细数组。
              </p>

              <div className="space-y-2">
                <div className="rounded-lg bg-slate-50/90 dark:bg-white/[0.03] border border-slate-200/75 dark:border-white/[0.07] p-2.5 space-y-1">
                  <p className="font-mono font-semibold text-violet-700 dark:text-violet-300">
                    1) GET /api/v2/scan-alerts/aggregated（按源 IP 聚合分页）
                  </p>
                  <p className="text-slate-600 dark:text-slate-400">
                    入参：<span className="font-mono">timeRange, status, ruleName, srcIp, dstIp, dstPort, page, pageSize</span>
                  </p>
                  <p className="text-slate-600 dark:text-slate-400">
                    聚合 SQL：<span className="font-mono">GROUP BY src_ip ORDER BY MAX(timestamp) DESC</span>；单条与多条返回完全相同的 JSON 结构：
                  </p>
                  <pre className="mt-1.5 p-2.5 rounded-lg bg-slate-950 text-slate-200 font-mono text-[11px] overflow-x-auto leading-relaxed">
{`// 例 1：多条聚合（10.10.10.50 水平扫描 236 个跳跃目的 IP，20 分钟后又命中 1 次）
{
  "srcIp": "10.10.10.50",
  "ruleTypes": ["horizontal"],
  "latestRuleName": "水平扫描行为",
  "latestTime": "2026-11-26 14:16:08",
  "latestAction": "BLOCK",
  "latestBlockResult": "阻断成功",     // 阻断成功 | 阻断失败 | 目标未响应
  "dispositionStatus": "pending",     // 原已忽略但 latestTime > ignoredAt → 自动变 pending
  "totalHits": 241,                   // 累计条数 COUNT(*)
  "dstIpCount": 236,                  // COUNT(DISTINCT dst_ip)
  "dstPortCount": 18,                 // COUNT(DISTINCT dst_port)
  "sampleDstIp": "10.254.239.50",     // 最新一条的目的 IP
  "sampleDstPort": 161                // 最新一条的目的端口
}

// 例 2：仅命中 1 次（前端直接展示 10.54.183.12:22）
{
  "srcIp": "172.16.88.73",
  "ruleTypes": ["vertical"],
  "latestRuleName": "垂直扫描行为",
  "latestTime": "2026-11-26 13:45:02",
  "latestAction": "BLOCK",
  "latestBlockResult": "目标未响应",   // 全局阻断关闭时的返回值
  "dispositionStatus": "pending",
  "totalHits": 1,
  "dstIpCount": 1,
  "dstPortCount": 1,
  "sampleDstIp": "10.54.183.12",
  "sampleDstPort": 22
}`}
                  </pre>
                </div>

                <div className="rounded-lg bg-slate-50/90 dark:bg-white/[0.03] border border-slate-200/75 dark:border-white/[0.07] p-2.5 space-y-1">
                  <p className="font-mono font-semibold text-violet-700 dark:text-violet-300">
                    2) GET /api/v2/scan-alerts/targets（详情 - 被扫目的 IP 汇总分页）
                  </p>
                  <p className="text-slate-600 dark:text-slate-400">
                    入参：<span className="font-mono">srcIp, timeRange, dstIpKeyword, page, pageSize</span>
                  </p>
                  <p className="text-slate-600 dark:text-slate-400">
                    逻辑：<span className="font-mono">WHERE src_ip = ? GROUP BY dst_ip ORDER BY hit_count DESC</span>；返回每台目的 IP 的命中次数、去重端口数、代表端口列表与最近命中时间。
                  </p>
                </div>

                <div className="rounded-lg bg-slate-50/90 dark:bg-white/[0.03] border border-slate-200/75 dark:border-white/[0.07] p-2.5 space-y-1">
                  <p className="font-mono font-semibold text-violet-700 dark:text-violet-300">
                    3) GET /api/v2/scan-alerts/logs（详情 - 原始扫描日志明细分页）
                  </p>
                  <p className="text-slate-600 dark:text-slate-400">
                    入参：<span className="font-mono">srcIp, dstIp(可选), timeRange, page, pageSize</span>
                  </p>
                  <p className="text-slate-600 dark:text-slate-400">
                    逻辑：<span className="font-mono">WHERE src_ip = ? [AND dst_ip = ?] ORDER BY timestamp DESC</span>；逐条返回时间、源端口、目的 IP:端口、规则名、动作及执行结果。
                  </p>
                </div>

                <div className="rounded-lg bg-slate-50/90 dark:bg-white/[0.03] border border-slate-200/75 dark:border-white/[0.07] p-2.5 space-y-1">
                  <p className="font-mono font-semibold text-violet-700 dark:text-violet-300">
                    4) 处置与忽略复发实现建议
                  </p>
                  <p className="text-slate-600 dark:text-slate-400">
                    • 封禁源 IP：同步写入自定义规则（<span className="font-mono">ban_src_ip</span>），该源 IP 全局状态为 <span className="font-mono">banned</span>；
                    <br />• 加入白名单：写入全局白名单，停止后续检测与阻断，全局状态为 <span className="font-mono">whitelisted</span>；
                    <br />• 忽略告警：按 <span className="font-mono">src_ip</span> 记录 <span className="font-mono">ignoredAt = NOW()</span>，查询时只要 <span className="font-mono">MAX(timestamp) &gt; ignoredAt</span> 即自动判定为 <span className="font-mono">pending</span>。
                  </p>
                </div>
              </div>
            </div>
          </section>
        )}

        {/* 四、找开发确认的 4 个问题清单 */}
        {activeSection === 'all' && (
          <section className="space-y-2">
            <h3 className="text-[13px] font-semibold text-slate-900 dark:text-white">
              四、研发评审待确认清单（可直接逐条向开发核对）
            </h3>
            <div className="rounded-xl border border-violet-200/80 dark:border-violet-500/25 bg-violet-50/40 dark:bg-violet-500/[0.06] p-3.5 space-y-1.5 text-xs leading-relaxed">
              <p>
                <strong>Q1 聚合查询性能：</strong>7D / 30D 内按 <span className="font-mono">GROUP BY src_ip</span> + <span className="font-mono">COUNT(DISTINCT dst_ip)</span> 分页，当前数据库（ES / ClickHouse / MySQL）能否直接支持？
              </p>
              <p>
                <strong>Q2 忽略复发判定：</strong>忽略按 <span className="font-mono">src_ip</span> 记录 <span className="font-mono">ignoredAt</span> 时间戳，新日志时间戳大于 <span className="font-mono">ignoredAt</span> 自动恢复「未处理」，开发是否认可该实现？
              </p>
              <p>
                <strong>Q3 阻断结果取值：</strong>全局阻断关闭时日志照常写入且 <span className="font-mono">blockResult</span> 返回「目标未响应」，开启时返回「阻断成功 / 阻断失败」，与底层引擎回传是否一致？
              </p>
              <p>
                <strong>Q4 详情双分页接口：</strong>详情抽屉所需的 <span className="font-mono">/targets</span>（按目的 IP 汇总分页）与 <span className="font-mono">/logs</span>（原始日志明细分页）是否同步排入二期？
              </p>
            </div>
          </section>
        )}
      </div>
    </AegisModal>
  );
}
