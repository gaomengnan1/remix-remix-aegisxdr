import React from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Crosshair,
  Database,
  Filter,
  Layers,
  Play,
  Radar,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { AegisButton } from '../../aegis/AegisButton';
import { AegisDrawer } from '../../aegis/AegisDrawer';

export interface SpecManualDrawerProps {
  open: boolean;
  onClose: () => void;
}

export function SpecManualDrawer({ open, onClose }: SpecManualDrawerProps) {
  return (
    <AegisDrawer
      open={open}
      onClose={onClose}
      size="lg"
      title="漏洞情报排查 · 全量功能手册与二期实现口径"
      subtitle="全链路业务流程图 + 两大模块完整功能点清单 + 三方边界 + 前后端状态与接口口径"
      footer={
        <AegisButton variant="primary" size="sm" onClick={onClose}>
          我知道了
        </AegisButton>
      }
    >
      <div className="space-y-5 text-[12.5px] text-[var(--c-text-secondary)] leading-relaxed">
        {/* 快捷锚点目录 */}
        <div className="sticky top-0 z-10 -mx-1 px-1 py-1.5 bg-[var(--c-bg-elevated)]/95 backdrop-blur-sm border-b border-[var(--c-border-light)]">
          <div className="flex flex-wrap items-center gap-1.5">
            {[
              { id: 'spec-flow', label: '一、业务流程图' },
              { id: 'spec-features', label: '二、功能点清单' },
              { id: 'spec-boundary', label: '三、三方边界' },
              { id: 'spec-status', label: '四、状态与结论' },
              { id: 'spec-tabs', label: '五、双 Tab 口径' },
              { id: 'spec-frontend', label: '六、前端状态' },
              { id: 'spec-backend', label: '七、后端清单' },
            ].map((nav) => (
              <button
                key={nav.id}
                type="button"
                onClick={() => {
                  document
                    .getElementById(nav.id)
                    ?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                }}
                className="px-2.5 py-1 rounded-[7px] text-[11.5px] font-medium border border-[var(--c-border)] bg-[var(--c-bg-card)] text-[var(--c-text-secondary)] hover:text-[var(--c-primary-light)] hover:border-[var(--c-primary)]/40 hover:bg-[var(--c-primary-bg)]/30 transition-colors cursor-pointer"
              >
                {nav.label}
              </button>
            ))}
          </div>
        </div>

        {/* 一、全链路业务流程图 */}
        <section
          id="spec-flow"
          className="scroll-mt-14 p-4 rounded-[12px] border border-[var(--c-border)] bg-[var(--c-bg-card)] space-y-3"
        >
          <div className="flex items-center justify-between gap-2">
            <div className="text-[13px] font-semibold text-[var(--c-text)]">
              一、全链路业务流程图（情报同步 → 排查比对 → 双 Tab 处置 → 跨模块沉淀）
            </div>
            <span className="text-[11px] text-[var(--c-text-muted)] shrink-0">端到端闭环总览</span>
          </div>

          <div className="space-y-2 text-[11.5px]">
            <div className="p-3 rounded-[10px] border border-[var(--c-primary)]/30 bg-[var(--c-primary-bg)]/15">
              <div className="flex items-center justify-between gap-2 mb-1">
                <span className="inline-flex items-center gap-1.5 font-semibold text-[var(--c-text)]">
                  <Database className="w-3.5 h-3.5 text-[var(--c-primary-light)]" />
                  阶段 1 · 漏洞情报库（情报源头）
                </span>
                <span className="text-[10.5px] font-mono text-[var(--c-text-muted)]">
                  增量游标同步 / 离线包导入
                </span>
              </div>
              <div className="text-[var(--c-text-secondary)]">
                云端定时 / 手动拉取最新情报与离线包导入，沉淀「有效情报」与「已下线」状态；支持三视图浏览、详情核查与误报/偏差云端反馈。
              </div>
            </div>

            <div className="flex justify-center">
              <ChevronDown className="w-4 h-4 text-[var(--c-text-muted)]" />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <div className="p-2.5 rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-elevated)] space-y-1">
                <div className="font-semibold text-[var(--c-text)] flex items-center gap-1.5">
                  <Play className="w-3.5 h-3.5 text-[var(--c-primary-light)]" />
                  入口 A · 自动入队（后台串行全量跑完）
                </div>
                <div className="text-[11px] text-[var(--c-text-muted)]">
                  授权生效 + 开启「自动排查」→ 新同步有效情报自动进入待排查队列，后端按入队顺序直接在后台依次全部自动跑完。
                </div>
              </div>
              <div className="p-2.5 rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-elevated)] space-y-1">
                <div className="font-semibold text-[var(--c-text)] flex items-center gap-1.5">
                  <Filter className="w-3.5 h-3.5 text-[var(--c-primary-light)]" />
                  入口 B · 手动触发（按需补查 / 插队）
                </div>
                <div className="text-[11px] text-[var(--c-text-muted)]">
                  情报库单条排查、勾选批量入队，或通过「基于条件的排查」按等级 / POC / 组件组合筛选批量下发。
                </div>
              </div>
            </div>

            <div className="flex justify-center">
              <ChevronDown className="w-4 h-4 text-[var(--c-text-muted)]" />
            </div>

            <div className="p-3 rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-elevated)] space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-semibold text-[var(--c-text)]">
                  <Layers className="w-3.5 h-3.5 text-[var(--c-primary-light)]" />
                  阶段 2 · 待排查列表（4 态确定性比对流水线）
                </span>
                <span className="text-[10.5px] text-[var(--c-text-muted)]">
                  状态看板 / 表格双视图同步
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
                <span className="px-2 py-0.5 rounded-[6px] border border-[var(--c-border)] bg-[var(--c-bg-card)] text-[var(--c-text-secondary)]">
                  1. 待排查（按入队排队）
                </span>
                <ChevronRight className="w-3.5 h-3.5 text-[var(--c-text-muted)] shrink-0" />
                <span className="px-2 py-0.5 rounded-[6px] border border-[var(--c-primary)]/35 bg-[var(--c-primary-bg)]/25 text-[var(--c-primary-light)] font-medium">
                  2. 排查中（指纹匹配 → 未命中 Agent 覆盖统计）
                </span>
                <ChevronRight className="w-3.5 h-3.5 text-[var(--c-text-muted)] shrink-0" />
                <span className="px-2 py-0.5 rounded-[6px] border border-[var(--c-success)]/35 bg-[var(--c-success-bg)] text-[var(--c-success)] font-medium">
                  3. 已完成（进入下方 3 路结论）
                </span>
              </div>
              <div className="flex items-center gap-2 pt-1 border-t border-dashed border-[var(--c-border-light)] text-[11px] text-[var(--c-warn)]">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                <span>
                  <strong>异常旁路 · 排查异常</strong>：接口失败 / 连接中断 / 用户中止 → 绝不补估算数字，保留友好原因说明，支持一键重试。
                </span>
              </div>
            </div>

            <div className="flex justify-center">
              <ChevronDown className="w-4 h-4 text-[var(--c-text-muted)]" />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
              <div className="p-2.5 rounded-[10px] border border-[var(--c-danger)]/35 bg-[var(--c-danger-bg)]/35 space-y-1.5">
                <div className="inline-flex items-center gap-1 font-semibold text-[var(--c-danger)]">
                  <ShieldAlert className="w-3.5 h-3.5" />
                  分支 1 · 发现受影响资产
                </div>
                <div className="text-[11px] text-[var(--c-text-secondary)] space-y-1">
                  <div>
                    → 默认开 <strong>Tab 1 疑似命中</strong>
                  </div>
                  <div>
                    ① 可选<strong>定向 POC 验证</strong>（仅返结果，不写库）
                  </div>
                  <div>
                    ② 存在漏洞 → 手动<strong>「确认入库」</strong>（标未修复）；无 POC 可直接入库（标待验证）
                  </div>
                  <div>
                    ③ 未检出 → <strong>「忽略误报 / 一键排除」</strong>，踢出待入库分母完成闭环
                  </div>
                </div>
              </div>

              <div className="p-2.5 rounded-[10px] border border-[var(--c-warn)]/35 bg-[var(--c-warn-bg)]/45 space-y-1.5">
                <div className="inline-flex items-center gap-1 font-semibold text-[var(--c-warn)]">
                  <AlertTriangle className="w-3.5 h-3.5" />
                  分支 2 · 存在未确认盲区
                </div>
                <div className="text-[11px] text-[var(--c-text-secondary)] space-y-1">
                  <div>
                    → 默认开 <strong>Tab 2 未确认盲区</strong>
                  </div>
                  <div>
                    ① 按 <code className="font-mono">/24</code> 分组勾选<strong>未扫描精准 IP</strong>（超 50 台自动拆批，绝不扩扫整段）
                  </div>
                  <div>
                    ② 推至<strong>「漏洞扫描」</strong>异步补扫
                  </div>
                  <div>
                    ③ 检出 → <strong>自动入库 + 回流 Tab 1 + 扣减盲区重算占比 + 升级受影响</strong>；未检出标「建议补装 Agent」
                  </div>
                </div>
              </div>

              <div className="p-2.5 rounded-[10px] border border-[var(--c-success)]/35 bg-[var(--c-success-bg)]/45 space-y-1.5">
                <div className="inline-flex items-center gap-1 font-semibold text-[var(--c-success)]">
                  <ShieldCheck className="w-3.5 h-3.5" />
                  分支 3 · 确认不受影响
                </div>
                <div className="text-[11px] text-[var(--c-text-secondary)] space-y-1">
                  <div>→ 命中为 0 且盲区为 0</div>
                  <div>① 全量未命中资产 100% 已安装 Agent</div>
                  <div>② 无需人工入库或补扫，直接确认安全归档</div>
                  <div>③ 随时可点开详情复核或重新排查</div>
                </div>
              </div>
            </div>

            <div className="flex justify-center">
              <ChevronDown className="w-4 h-4 text-[var(--c-text-muted)]" />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <div className="p-2.5 rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-elevated)] space-y-1">
                <div className="font-semibold text-[var(--c-text)] flex items-center gap-1.5">
                  <Server className="w-3.5 h-3.5 text-[var(--c-success)]" />
                  沉淀 1 · 资产 → 漏洞列表
                </div>
                <div className="text-[11px] text-[var(--c-text-muted)]">
                  Tab 1 手动确认入库与 Tab 2 扫描自动入库统一汇聚；按{' '}
                  <code className="font-mono">CVE + IP + 端口</code> 幂等去重，重跑任务自动回填已入库态。
                </div>
              </div>
              <div className="p-2.5 rounded-[10px] border border-[var(--c-border)] bg-[var(--c-bg-elevated)] space-y-1">
                <div className="font-semibold text-[var(--c-text)] flex items-center gap-1.5">
                  <Radar className="w-3.5 h-3.5 text-[var(--c-warn)]" />
                  沉淀 2 · 风险发现 → 扫描任务
                </div>
                <div className="text-[11px] text-[var(--c-text-muted)]">
                  盲区精准 IP 分批补扫生成关联扫描任务，详情抽屉可实时查看批次进度、检出主机数并一键跳转扫描结果。
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* 二、两大模块完整功能点清单 */}
        <section
          id="spec-features"
          className="scroll-mt-14 p-4 rounded-[12px] border border-[var(--c-border)] bg-[var(--c-bg-card)] space-y-3"
        >
          <div className="flex items-center justify-between gap-2">
            <div className="text-[13px] font-semibold text-[var(--c-text)]">
              二、两大模块完整功能点清单（便于后续快速回顾）
            </div>
            <span className="text-[11px] text-[var(--c-text-muted)] shrink-0">共 13 项已落地功能</span>
          </div>

          <div className="grid grid-cols-1 gap-3 text-[11.5px]">
            <div className="p-3 rounded-[10px] border border-[var(--c-border-light)] bg-[var(--c-bg-elevated)] space-y-2">
              <div className="flex items-center justify-between gap-2 pb-1.5 border-b border-[var(--c-border-light)]">
                <span className="font-semibold text-[12.5px] text-[var(--c-text)] inline-flex items-center gap-1.5">
                  <Database className="w-3.5 h-3.5 text-[var(--c-primary-light)]" />
                  模块 A · 漏洞情报库（6 项）
                </span>
                <span className="text-[10.5px] text-[var(--c-text-muted)]">
                  情报获取 · 检索 · 下发入口
                </span>
              </div>
              <ol className="list-decimal pl-4 space-y-1.5">
                <li>
                  <strong className="text-[var(--c-text)]">顶部概览指标与待入库快捷聚焦</strong>：实时汇总情报总量、有效情报、已覆盖排查与「待确认入库」任务数；点击「待确认入库」直接跳转待排查列表并定位需人工处置任务。
                </li>
                <li>
                  <strong className="text-[var(--c-text)]">三视图切换 + 多维筛选分页</strong>：支持「卡片 / 等级分组 / 表格」三种视图，配套关键词（名称 / CVE / 组件 / 指纹）、漏洞等级、有效/已下线状态、POC 支持情况与排查状态筛选及分页。
                </li>
                <li>
                  <strong className="text-[var(--c-text)]">云端增量同步设置与离线包抽屉</strong>：展示上次同步时间、增量游标与授权有效期；支持手动触发云端拉取、调整定时同步周期、查看历史同步日志及导入离线情报包。
                </li>
                <li>
                  <strong className="text-[var(--c-text)]">基于条件的排查弹窗</strong>：按关键词、等级、POC 可用性、仅有效情报组合条件实时预览命中条数，一键将符合条件的情报批量推入待排查队列。
                </li>
                <li>
                  <strong className="text-[var(--c-text)]">单条 / 批量发起排查与情报详情抽屉</strong>：支持单条快速入队或勾选多条批量入队（已下线自动提示拦截）；点击条目打开详情抽屉查看受影响版本范围、POC 能力、修复建议及关联排查进度。
                </li>
                <li>
                  <strong className="text-[var(--c-text)]">情报反馈与云端上报</strong>：针对指纹不准、信息滞后或误判情报支持提交反馈类型与补充说明，记录反馈状态。
                </li>
              </ol>
            </div>

            <div className="p-3 rounded-[10px] border border-[var(--c-border-light)] bg-[var(--c-bg-elevated)] space-y-2">
              <div className="flex items-center justify-between gap-2 pb-1.5 border-b border-[var(--c-border-light)]">
                <span className="font-semibold text-[12.5px] text-[var(--c-text)] inline-flex items-center gap-1.5">
                  <Crosshair className="w-3.5 h-3.5 text-[var(--c-primary-light)]" />
                  模块 B · 待排查列表（7 项）
                </span>
                <span className="text-[10.5px] text-[var(--c-text-muted)]">
                  队列调度 · 看板/表格 · 双 Tab 闭环处置
                </span>
              </div>
              <ol className="list-decimal pl-4 space-y-1.5">
                <li>
                  <strong className="text-[var(--c-text)]">自动排查总开关与后台串行消费</strong>：授权生效且开启开关后，新同步的有效情报自动入队并由后端按顺序直接在后台依次全部跑完；前端「立即排查 / 重试 / 中止」用于手动插队与异常干预。
                </li>
                <li>
                  <strong className="text-[var(--c-text)]">统一筛选栏与看板 / 表格双向联动</strong>：单行工具栏提供搜索、主状态、结论、入队来源筛选及「收起空列」；看板「已完成」列内结论快筛（全部 / 受影响 / 盲区 / 安全）切换至表格时自动同步全局结论筛选，反之亦然。
                </li>
                <li>
                  <strong className="text-[var(--c-text)]">4 列可折叠状态看板与 4 层卡片</strong>：按待排查 / 排查中 / 已完成 / 排查异常分列，支持收起空列（46px 退后底槽）、≤2 列展开时自动切多列网格、新任务入列自动展开；已完成卡片严格 4 层结构（单行顶栏 → 漏洞名称主体 → 3 指标条 → 底部入库进度与精简按钮），受影响自动置顶。
                </li>
                <li>
                  <strong className="text-[var(--c-text)]">宽主列表格、单行比对结果悬浮框与四类语义样式</strong>：表格主列加宽展示漏洞名称与 CVE，「比对结果」单行不换行 + Portal 悬浮框展示完整数据；跨视图统一「带框等级 Tag / 圆点主状态 / 无边框柔底胶囊结论 / 虚线琥珀异常框」。
                </li>
                <li>
                  <strong className="text-[var(--c-text)]">精简首屏双 Tab 任务详情抽屉</strong>：顶部单行 3 指标概览条，首屏直达双 Tab 资产处置区（有命中默认开 Tab 1，纯盲区默认开 Tab 2），底部附权威情报影响与修复参考，全面隐藏内部接口路径与会话日志。
                </li>
                <li>
                  <strong className="text-[var(--c-text)]">Tab 1 定向 POC 验证、确认入库、误报排除与重跑保护</strong>：勾选命中主机可先跑定向 POC 验证（不自动写库），证实后一键确认入库（标未修复），无 POC 可直接入库（标待验证）；未检出支持单行「忽略误报」与「一键排除误报」（剔除分母可随时恢复）；已有处置历史时点「重新排查」弹二次确认，重跑后已入库资产自动回填。
                </li>
                <li>
                  <strong className="text-[var(--c-text)]">Tab 2 盲区 /24 分组精准分批补扫与自动回流对账</strong>：按 <code className="font-mono">/24</code> 网段折叠分组，「全选未扫描」及网段复选默认仅勾未扫主机防重复扫描（已扫未检出可显式复扫）；超 50 台自动拆批且严格传精准 IP；扫出漏洞直接自动入库、回流 Tab 1、扣减盲区重算占比并升级受影响，全部扫完后外部按钮自动退回「详情」。
                </li>
              </ol>
            </div>
          </div>
        </section>

        {/* 三、三方职责边界 */}
        <section
          id="spec-boundary"
          className="scroll-mt-14 p-4 rounded-[12px] border border-[var(--c-border)] bg-[var(--c-bg-card)] space-y-2.5"
        >
          <div className="text-[13px] font-semibold text-[var(--c-text)]">
            三、三方职责边界（情报排查 × 定向验证 × 漏洞扫描）
          </div>
          <div className="rounded-[10px] border border-[var(--c-border-light)] overflow-x-auto">
            <table className="w-full text-left border-collapse text-[11.5px]">
              <thead>
                <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[var(--c-text-muted)]">
                  <th className="px-3 py-2 whitespace-nowrap">业务环节</th>
                  <th className="px-3 py-2">底层能力与目标范围</th>
                  <th className="px-3 py-2">是否自动入漏洞库</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--c-border-light)]">
                <tr>
                  <td className="px-3 py-2 font-semibold text-[var(--c-text)] whitespace-nowrap">
                    1. 漏洞情报自动/条件排查
                  </td>
                  <td className="px-3 py-2">
                    基于资产库端口指纹匹配 + 版本范围筛选，并统计未命中资产的 Agent 覆盖率，产出三项结构化指标（命中 / 安全占比 / 盲区）与两张资产清单。详情页<strong>不暴露</strong>内部工具 API 路径与多轮聊天记录。
                  </td>
                  <td className="px-3 py-2 text-[var(--c-text-muted)] whitespace-nowrap">
                    不自动入库（仅静态命中）
                  </td>
                </tr>
                <tr>
                  <td className="px-3 py-2 font-semibold text-[var(--c-text)] whitespace-nowrap">
                    2. 疑似命中 → 定向 POC 验证
                  </td>
                  <td className="px-3 py-2">
                    在详情 Tab 1 针对少量指纹命中主机调用轻量 POC 验证接口（指定少量 IP + 指定 CVE），仅核实是否存在漏洞以去误报。
                  </td>
                  <td className="px-3 py-2 text-[var(--c-warn)] font-medium whitespace-nowrap">
                    仅返结果，不自动入库（需手动「确认入库」）
                  </td>
                </tr>
                <tr>
                  <td className="px-3 py-2 font-semibold text-[var(--c-text)] whitespace-nowrap">
                    3. 未确认盲区 → 漏洞扫描补扫
                  </td>
                  <td className="px-3 py-2">
                    在详情 Tab 2 按 <code className="font-mono">/24</code> 网段分组勾选未装 Agent 主机，严格传<strong>精准 IP 清单</strong>（超 50 台自动拆批，<strong>绝不扩扫整段</strong>）推至「风险发现 → 漏洞扫描」异步执行。
                  </td>
                  <td className="px-3 py-2 text-[var(--c-success)] font-medium whitespace-nowrap">
                    扫描检出直接自动入库（免二次验证）
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        {/* 四、任务主状态与结论子状态规则 */}
        <section
          id="spec-status"
          className="scroll-mt-14 p-4 rounded-[12px] border border-[var(--c-border)] bg-[var(--c-bg-card)] space-y-2.5"
        >
          <div className="text-[13px] font-semibold text-[var(--c-text)]">
            四、任务主状态（4 态）与结论 / 异常子状态规则
          </div>
          <div className="rounded-[10px] border border-[var(--c-border-light)] overflow-x-auto">
            <table className="w-full text-left border-collapse text-[11.5px]">
              <thead>
                <tr className="border-b border-[var(--c-border)] bg-[var(--c-table-head)] text-[var(--c-text-muted)]">
                  <th className="px-3 py-2">判定条件（后端确定性计算）</th>
                  <th className="px-3 py-2 whitespace-nowrap">主状态</th>
                  <th className="px-3 py-2">结论 / 异常子状态与视觉色阶</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--c-border-light)]">
                <tr>
                  <td className="px-3 py-2 font-mono">已入队待调度</td>
                  <td className="px-3 py-2 whitespace-nowrap">待排查 (pending)</td>
                  <td className="px-3 py-2 text-[var(--c-text-muted)]">中性灰 · 按入队时间排序</td>
                </tr>
                <tr>
                  <td className="px-3 py-2 font-mono">指纹匹配 / 覆盖率统计执行中</td>
                  <td className="px-3 py-2 text-[var(--c-primary-light)] font-medium whitespace-nowrap">
                    排查中 (running)
                  </td>
                  <td className="px-3 py-2">品牌紫 · 支持手动中止</td>
                </tr>
                <tr>
                  <td className="px-3 py-2 font-mono">接口失败 / 连接中断 / 用户中止</td>
                  <td className="px-3 py-2 text-[var(--c-warn)] font-medium whitespace-nowrap">
                    排查异常 (error)
                  </td>
                  <td className="px-3 py-2">
                    <span className="text-[var(--c-warn)] font-medium">统一琥珀警示色</span>（不与受影响红色冲突）：接口失败 / 连接中断 / 用户中止，绝不补估算数字
                  </td>
                </tr>
                <tr>
                  <td className="px-3 py-2 font-mono">比对成功 &amp;&amp; matched_count &gt; 0</td>
                  <td className="px-3 py-2 text-[var(--c-success)] font-medium whitespace-nowrap">
                    已完成 (completed)
                  </td>
                  <td className="px-3 py-2">
                    <span className="text-[var(--c-danger)] font-medium">发现受影响资产 (affected)</span>：看板内置顶；若同时有未装 Agent 主机仍保留 Tab 2 盲区入口
                  </td>
                </tr>
                <tr>
                  <td className="px-3 py-2 font-mono">比对成功 &amp;&amp; matched == 0 &amp;&amp; unconfirmed &gt; 0</td>
                  <td className="px-3 py-2 text-[var(--c-success)] font-medium whitespace-nowrap">
                    已完成 (completed)
                  </td>
                  <td className="px-3 py-2">
                    <span className="text-[var(--c-warn)] font-medium">存在未确认盲区 (blind_spot)</span>：含全量未装 Agent；若盲区补扫检出 ≥1 台漏洞，结论自动升级为 <code className="font-mono">affected</code>
                  </td>
                </tr>
                <tr>
                  <td className="px-3 py-2 font-mono">比对成功 &amp;&amp; matched == 0 &amp;&amp; unconfirmed == 0</td>
                  <td className="px-3 py-2 text-[var(--c-success)] font-medium whitespace-nowrap">
                    已完成 (completed)
                  </td>
                  <td className="px-3 py-2">
                    <span className="text-[var(--c-success)] font-medium">确认不受影响 (unaffected)</span>：未命中资产 100% 已安装 Agent
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        {/* 五、详情抽屉双 Tab 处置与入库回流口径 */}
        <section
          id="spec-tabs"
          className="scroll-mt-14 p-4 rounded-[12px] border border-[var(--c-border)] bg-[var(--c-bg-card)] space-y-2.5"
        >
          <div className="text-[13px] font-semibold text-[var(--c-text)]">
            五、详情抽屉双 Tab 处置与入库回流口径
          </div>
          <ul className="list-disc pl-5 space-y-1.5">
            <li>
              <strong className="text-[var(--c-text)]">默认聚焦 Tab</strong>：有疑似命中资产时默认打开「疑似命中资产」；纯盲区任务（命中为 0 且存在未装 Agent 主机）默认打开「未确认盲区」。
            </li>
            <li>
              <strong className="text-[var(--c-text)]">Tab 1（疑似命中资产 + 误报闭环）</strong>：支持勾选后先走「定向 POC 验证」（仅返回「存在漏洞 / 不存在」，不自动写库），验证存在后自动保持勾选并高亮「确认入库」；若返回「不存在」，支持单行「忽略误报」或顶部「一键排除误报」，排除后从「待确认入库」分母中剔除（可随时恢复），确保任务正常闭环；若情报无 POC 或生产机禁扫，也可直接勾选「确认入库」（写入后标为「待验证 · 仅指纹命中」）。
            </li>
            <li>
              <strong className="text-[var(--c-text)]">Tab 2（未确认盲区 + 防重复扫描）</strong>：按 <code className="font-mono">/24</code> 网段折叠分组，仅用于方便筛选与勾选；下发至「漏洞扫描」时<strong>严禁扩扫整段</strong>，只传选中的精准 IP 清单，超过单批上限（默认 50 台）自动拆批排队。「全选未扫描」及网段复选框<strong>默认仅勾选未扫描过的盲区主机</strong>（已扫未检出主机需显式勾选才复扫）；若全部盲区均已补扫未检出，外部卡片与表格按钮自动退回「详情」，避免重复补扫。
            </li>
            <li>
              <strong className="text-[var(--c-text)]">扫描自动入库、数字对账与口径隔离</strong>：盲区扫描检出的主机由扫描模块直接自动写入「资产 → 漏洞列表」（按 <code className="font-mono">CVE + IP + 端口</code> 幂等去重），同步回流至 Tab 1 标注「扫描自动入库」（复选框锁定，免二次验证）；同时<strong>从「无法确认」盲区数扣减已检出主机数，并按剩余未命中分母同步重算「不受影响占比」</strong>，保证三项指标加总自洽。<strong>远程 POC 未检出主机仍保留在盲区并标注「远程 POC 未检出（仍建议补装 Agent）」，绝不计入已装 Agent 安全占比</strong>。
            </li>
            <li>
              <strong className="text-[var(--c-text)]">重新排查保护与已入库回填</strong>：若任务已存在 POC 验证、误报排除或盲区补扫历史，点击「重新排查」先弹二次确认框；重跑完成后，之前已写入「资产 → 漏洞列表」的主机自动按 <code className="font-mono">CVE + IP + 端口</code> 回填为「已确认入库」，不产生重复入库。
            </li>
          </ul>
        </section>

        {/* 六、前端实现架构与全量状态清单 */}
        <section
          id="spec-frontend"
          className="scroll-mt-14 p-4 rounded-[12px] border border-[var(--c-primary)]/30 bg-[var(--c-primary-bg)]/15 space-y-3"
        >
          <div className="text-[13px] font-semibold text-[var(--c-text)]">
            六、前端实现架构与全量状态清单（防遗忘备忘）
          </div>

          <div className="space-y-2.5 text-[12px]">
            <div className="p-3 rounded-[10px] border border-[var(--c-border-light)] bg-[var(--c-bg-card)] space-y-1">
              <div className="font-semibold text-[var(--c-text)]">
                1. 全局主题、工具栏、视图统一与互斥浮层
              </div>
              <ul className="list-disc pl-4 space-y-1 text-[11.5px]">
                <li>
                  <strong>默认浅色主题</strong>：首屏默认 <code className="font-mono">&lt;html data-theme=&quot;light&quot;&gt;</code>（<code className="font-mono">isDark = false</code>），支持左下角/页脚/⌘K 实时切暗色。
                </li>
                <li>
                  <strong>三类语义视觉差异化（看板 / 表格 / 详情抽屉全量统一）</strong>：等级用原生带框 Tag（<code className="font-mono">AegisSeverityBadge</code>），主状态用圆点/加载图标 + 纯文字（<code className="font-mono">MainStatusIndicator</code>），已完成结论用带图标无边框柔底圆角胶囊（<code className="font-mono">ConclusionBadge</code>，看板顶栏用短词不折行），异常原因用虚线琥珀框（<code className="font-mono">ExceptionBadge</code>）；异常提示文案严格面向运营，不暴露内部接口路径与技术协议名。
                </li>
                <li>
                  <strong>表格与看板联动</strong>：表格「漏洞名称 / CVE」为主弹性宽列，「比对结果」定宽且严格单行不换行，通过 Portal 挂载的 <code className="font-mono">CellHoverTooltip</code> 展示完整明细防 overflow 裁切；看板「已完成」列内结论快筛切到表格时自动同步至全局结论筛选。
                </li>
                <li>
                  <strong>浮层严格互斥</strong>：<code className="font-mono">detailIntelId / detailTaskId / syncDrawerOpen / specDrawerOpen / condModalOpen / feedbackTarget / rerunConfirmTask</code> 打开任一浮层自动关闭其他浮层。
                </li>
              </ul>
            </div>

            <div className="p-3 rounded-[10px] border border-[var(--c-border-light)] bg-[var(--c-bg-card)] space-y-1">
              <div className="font-semibold text-[var(--c-text)]">
                2. 状态看板 4 列折叠与自适应网格状态（<code className="font-mono text-[11px]">collapsedCols</code>）
              </div>
              <ul className="list-disc pl-4 space-y-1 text-[11.5px]">
                <li>
                  <strong>状态结构</strong>：<code className="font-mono">{'{ pending, running, completed, error }: Record<TriageMainStatus, boolean>'}</code>；已完成卡片采用 4 层结构（单行顶栏 → 漏洞名称主体 → 3 项指标条 → 底部入库进度与精简操作按钮）。
                </li>
                <li>
                  <strong>收起态样式</strong>：宽 46px 浅灰退后底槽、内容靠上与展开列表头对齐，悬停浮起；「已完成」总数中性色 + 受影响右上红点提醒。
                </li>
                <li>
                  <strong>防呆与联动规则</strong>：① 始终至少保留 1 列展开；② 展开列 ≤2 列时卡片切换为 <code className="font-mono">grid-cols-[repeat(auto-fill,minmax(268px,1fr))]</code> 多列网格；③ 任意已收起列有新任务进入时自动展开。
                </li>
              </ul>
            </div>

            <div className="p-3 rounded-[10px] border border-[var(--c-border-light)] bg-[var(--c-bg-card)] space-y-1">
              <div className="font-semibold text-[var(--c-text)]">
                3. 任务详情抽屉与双 Tab 细粒度状态
              </div>
              <ul className="list-disc pl-4 space-y-1 text-[11.5px]">
                <li>
                  <strong>抽屉内容结构</strong>：紧凑单行 3 指标概览条 → 双 Tab 资产处置区（<code className="font-mono">detailAssetTab: &apos;matched&apos; | &apos;blind_spot&apos;</code>）→ 底部权威情报参考与修复建议（无内部工具调用日志与会话聊天）。
                </li>
                <li>
                  <strong>Tab 1 单机状态</strong>：<code className="font-mono">pocStatus</code> 4 态（<code className="font-mono">unverified / scanning / confirmed / not_detected</code>）+ <code className="font-mono">dismissedAsFalsePositive</code>（排除误报，自动从 <code className="font-mono">getTaskIngestStats</code> 分母剔除）；<code className="font-mono">discoverySource</code> 区分指纹命中与盲区扫描回流；入库态按 <code className="font-mono">CVE|IP|Port</code> 与全局漏洞列表实时联动去重。
                </li>
                <li>
                  <strong>Tab 2 盲区状态</strong>：<code className="font-mono">selectedBlindSpotIds</code>、<code className="font-mono">expandedBlindSubnets</code>、<code className="font-mono">blindSpotSearch</code>；单机 <code className="font-mono">scanStatus</code> 4 态（<code className="font-mono">unscanned / scanning / vuln_found / not_detected</code>）；默认全选/网段勾选仅选中 <code className="font-mono">unscanned</code> 主机防重复扫描；<code className="font-mono">linkedBlindSpotScans[]</code> 展示批次进度与跳转入口。
                </li>
              </ul>
            </div>
          </div>
        </section>

        {/* 七、后端 / 算法二期改造清单 */}
        <section
          id="spec-backend"
          className="scroll-mt-14 p-4 rounded-[12px] border border-[var(--c-border)] bg-[var(--c-bg-card)] space-y-2.5"
        >
          <div className="text-[13px] font-semibold text-[var(--c-text)]">
            七、后端 / 算法二期必补接口与落库清单（6 项）
          </div>
          <ol className="list-decimal pl-5 space-y-2">
            <li>
              <strong className="text-[var(--c-text)]">结构化排查结果与盲区 IP 清单落库</strong>：排查完成后落库结构化字段（<code className="font-mono text-[11.5px]">main_status / conclusion / error_code / matched_assets[] / unaffected_count / unaffected_ratio / unconfirmed_count</code>），并面向前端返回清洗后的业务异常描述；提供按网段查询未装 Agent 盲区清单（含 <code className="font-mono text-[11.5px]">ip / subnet / asset_name / business_unit / scan_status</code>）接口。
            </li>
            <li>
              <strong className="text-[var(--c-text)]">开启「自动排查」后的后端串行自动消费队列</strong>：授权生效且「自动排查」开启时，新同步入队的全部待排查任务由<strong>后端调度器按入队顺序直接在后台依次全部自动跑完</strong>（无需人工逐条点击启动，前端断线/关闭页面不受影响）；前端「立即排查 / 重试」仅用于手动插队或异常重跑。
            </li>
            <li>
              <strong className="text-[var(--c-text)]">对齐「确认不受影响占比」分母口径</strong>：前后端确认初始分母采用「未命中资产总数」（当前原型口径）还是「全部授权资产总数」，并在盲区扫出新命中资产时同步扣减盲区数与重算分母。
            </li>
            <li>
              <strong className="text-[var(--c-text)]">轻量「定向 POC 验证」与「排除误报」接口</strong>：定向验证接口接收 <code className="font-mono text-[11.5px]">(cve_id, targets[])</code>，仅返回 <code className="font-mono text-[11.5px]">exists / not_detected</code> 并更新单机状态（<strong>不自动写入漏洞表</strong>）；提供单机/批量「标记排除误报 / 恢复」接口持久化 <code className="font-mono text-[11.5px]">dismissed_as_false_positive</code>。
            </li>
            <li>
              <strong className="text-[var(--c-text)]">「确认入库」幂等写入与重跑自动回填</strong>：供运营手动提交疑似资产，按 <code className="font-mono text-[11.5px]">cve_id + asset_ip + port</code> 幂等去重写入「资产 → 漏洞列表」（POC 证实置为「未修复」，仅指纹命中置为「待验证」）；任务重新排查时自动比对漏洞表回填已入库标记。
            </li>
            <li>
              <strong className="text-[var(--c-text)]">「盲区精准 IP 分批推至漏洞扫描」与回调自动入库</strong>：接收精准 IP 数组（POST JSON + 扫描任务表使用 <code className="font-mono text-[11.5px]">TEXT/JSON</code> 或关联明细表，超单批上限自动拆子任务，<strong>严禁扩扫整 /24 网段</strong>）；扫描检出后由扫描模块<strong>直接自动入库</strong>，并回调更新情报任务的 <code className="font-mono text-[11.5px]">matched_assets</code>、<code className="font-mono text-[11.5px]">unconfirmed_count</code>、<code className="font-mono text-[11.5px]">unaffected_ratio</code> 与 <code className="font-mono text-[11.5px]">conclusion</code>（盲区升级为受影响），同时持久化每台盲区主机的 <code className="font-mono text-[11.5px]">scan_status</code> 防重复扫描。
            </li>
          </ol>
        </section>
      </div>
    </AegisDrawer>
  );
}
