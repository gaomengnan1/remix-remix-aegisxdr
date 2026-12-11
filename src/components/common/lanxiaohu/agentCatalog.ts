export type SecurityAgentId =
  | 'auto'
  | 'ops-qa'
  | 'risk-analysis'
  | 'risk-governance'
  | 'vuln-verify'
  | 'vuln-intel';

export type ConcreteAgentId = Exclude<SecurityAgentId, 'auto'>;

export interface ToolCallRecord {
  id: string;
  name: string;
  label: string;
  status: 'running' | 'done' | 'error';
  paramsPreview: string;
  paramsDetail: string;
  resultDetail: string;
  durationMs?: number;
}

export interface FollowUpSuggestion {
  label: string;
  prompt: string;
}

export interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  isError?: boolean;
  isStreaming?: boolean;
  activeToolLabel?: string;
  agentId?: ConcreteAgentId;
  agentName?: string;
  toolCalls?: ToolCallRecord[];
  suggestions?: FollowUpSuggestion[];
  supportsHtmlReport?: boolean;
  createdAt?: number;
}

export interface ChatSession {
  id: string;
  title: string;
  updatedAt: number;
  agentId?: ConcreteAgentId;
  messages: ChatMessage[];
}

export interface WelcomeScenarioCard {
  id: string;
  title: string;
  subtitle: string;
  examplePrompt: string;
  category: ConcreteAgentId;
  accent: 'violet' | 'amber' | 'emerald' | 'rose' | 'sky';
}

export const MASCOT_IDLE_SRC =
  '/assets/aistudio/ChatGPT_GIF_2026_12_10__17_09_34_3d19fcb2.gif';
export const MASCOT_GREET_SRC = '/assets/aistudio/___________5045555c.gif';

export const WELCOME_SCENARIOS: WelcomeScenarioCard[] = [
  {
    id: 'assets-overview',
    title: '资产概况与覆盖统计',
    subtitle: '汇总纳管率、安全域分布、来源渠道与 Agent 覆盖情况',
    examplePrompt: '请统计当前平台资产概况，包含来源分布、安全域与 Agent 覆盖情况。',
    category: 'ops-qa',
    accent: 'violet',
  },
  {
    id: 'ip-risk-report',
    title: '按 IP 分析攻击面风险',
    subtitle: '关联暴露端口、异常外连、告警链并输出处置建议',
    examplePrompt: '请按 IP 10.24.18.14 做攻击面风险分析并输出风险报告。',
    category: 'risk-analysis',
    accent: 'amber',
  },
  {
    id: 'governance-plan',
    title: '两高一弱治理方案与报告',
    subtitle: '整合高危端口、弱口令与关键漏洞，生成可导出 HTML 报告',
    examplePrompt: '请根据已有的高危端口、弱口令和关键漏洞数据，生成分阶段治理方案和 HTML 报告。',
    category: 'risk-governance',
    accent: 'emerald',
  },
  {
    id: 'vuln-playbook',
    title: '漏洞排查与只读核验命令',
    subtitle: '匹配漏洞核验剧本，输出无损只读排查指令与判定标准',
    examplePrompt: '请按剧本排查 CVE-2026-21409，给出目标机只读核验命令与缓解措施。',
    category: 'vuln-verify',
    accent: 'rose',
  },
];

export interface SimulatedResponsePlan {
  category: ConcreteAgentId;
  supportsHtmlReport?: boolean;
  toolCalls: Omit<ToolCallRecord, 'id' | 'status'>[];
  content: string;
  suggestions: FollowUpSuggestion[];
}

export function inferCategoryFromText(text: string): ConcreteAgentId {
  const lower = text.toLowerCase();
  if (
    lower.includes('情报') ||
    lower.includes('指纹') ||
    lower.includes('受影响分析') ||
    lower.includes('log4j') ||
    lower.includes('minio') ||
    lower.includes('未装') ||
    lower.includes('未安装') ||
    lower.includes('安装计划')
  ) {
    return 'vuln-intel';
  }
  if (
    lower.includes('剧本') ||
    lower.includes('只读') ||
    lower.includes('排查') ||
    lower.includes('核验') ||
    lower.includes('命令') ||
    /cve-\d{4}-\d+/i.test(text)
  ) {
    return 'vuln-verify';
  }
  if (
    lower.includes('治理') ||
    lower.includes('html') ||
    lower.includes('高危端口') ||
    lower.includes('弱口令') ||
    lower.includes('两高一弱') ||
    lower.includes('收敛') ||
    lower.includes('整改') ||
    lower.includes('排期')
  ) {
    return 'risk-governance';
  }
  if (
    lower.includes('攻击面') ||
    lower.includes('外连') ||
    lower.includes('风险分析') ||
    lower.includes('高风险') ||
    lower.includes('隧道') ||
    lower.includes('横向') ||
    /\b\d{1,3}(?:\.\d{1,3}){3}\b/.test(text)
  ) {
    return 'risk-analysis';
  }
  return 'ops-qa';
}

export function buildSimulatedResponsePlan(
  userText: string,
  contextLabel: string
): SimulatedResponsePlan {
  const ipMatch = userText.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
  const cveMatch = userText.match(/CVE-\d{4}-\d+/i);
  const lower = userText.toLowerCase();
  const category = inferCategoryFromText(userText);

  // 1. Unmanaged assets / Agent installation plan
  if (
    lower.includes('未纳管') ||
    lower.includes('安装计划') ||
    lower.includes('补装') ||
    lower.includes('完善资产')
  ) {
    return {
      category: 'ops-qa',
      toolCalls: [
        {
          name: 'xgre_rag_retriever',
          label: '检索资产纳管与 Agent 部署规范',
          paramsPreview: '{ "input": "未纳管资产排查与 Agent 覆盖提升方案" }',
          paramsDetail: JSON.stringify(
            { input: '未纳管资产排查与 Agent 覆盖提升方案', top_k: 4 },
            null,
            2
          ),
          resultDetail: JSON.stringify(
            { matched_docs: 3, policy: '核心业务区优先部署探针，DMZ 节点需开启旁路流量镜像兜底' },
            null,
            2
          ),
          durationMs: 320,
        },
        {
          name: 'sql_exec',
          label: '统计未纳管与未安装 Agent 主机分布',
          paramsPreview:
            '{ "sql": "SELECT sec_domain, COUNT(*) AS cnt FROM assets WHERE agent_status = \'uninstalled\' GROUP BY sec_domain" }',
          paramsDetail: JSON.stringify(
            {
              sql: "SELECT sec_domain, asset_form, COUNT(*) AS cnt\nFROM aegis_assets\nWHERE agent_status = 'uninstalled'\nGROUP BY sec_domain, asset_form\nORDER BY cnt DESC;",
            },
            null,
            2
          ),
          resultDetail: JSON.stringify(
            {
              rows: [
                { sec_domain: '办公网', asset_form: '虚拟机 / 终端', cnt: 285 },
                { sec_domain: '核心业务区', asset_form: 'Linux 服务器', cnt: 142 },
                { sec_domain: 'DMZ 边界区', asset_form: '网关 / 代理节点', cnt: 64 },
                { sec_domain: '未标注安全域', asset_form: '待核实资产', cnt: 129 },
              ],
              total_uninstalled: 620,
            },
            null,
            2
          ),
          durationMs: 460,
        },
        {
          name: 'sql_exec',
          label: '筛选高暴露且未装 Agent 的优先主机',
          paramsPreview:
            '{ "sql": "SELECT ip, hostname, open_ports, risk_level FROM assets WHERE agent_status = \'uninstalled\' AND risk_level = \'high\' LIMIT 10" }',
          paramsDetail: JSON.stringify(
            {
              sql: "SELECT ip, hostname, open_ports, risk_level\nFROM aegis_assets\nWHERE agent_status = 'uninstalled' AND risk_level IN ('critical', 'high')\nORDER BY open_port_count DESC\nLIMIT 5;",
            },
            null,
            2
          ),
          resultDetail: JSON.stringify(
            {
              priority_hosts: [
                { ip: '10.24.92.15', hostname: 'redis-standby-02', open_ports: '22, 6379', risk_level: 'critical' },
                { ip: '10.24.18.29', hostname: 'edge-proxy-04', open_ports: '22, 80, 443, 8080', risk_level: 'high' },
                { ip: '10.20.4.60', hostname: 'log-collector-01', open_ports: '22, 5044, 9200', risk_level: 'high' },
              ],
            },
            null,
            2
          ),
          durationMs: 390,
        },
      ],
      content: `### 未纳管资产与 Agent 安装推进计划

基于当前台账核查，平台共发现 **620 台未安装 Agent 资产**，建议按「公网暴露与高风险优先、核心业务其次、办公网批量推进」的节奏分三批完成纳管。

| 批次 | 目标范围 | 资产数量 | 覆盖重点 | 建议周期 |
| :--- | :--- | :---: | :--- | :---: |
| **第一批（P0）** | 高风险 / 公网暴露主机 | 64 台 | 含 \`10.24.92.15\`、\`10.24.18.29\` 等高危端口节点 | 48 小时内 |
| **第二批（P1）** | 核心业务区 Linux 服务器 | 142 台 | 优先覆盖数据库、缓存、API 网关节点 | 7 天内 |
| **第三批（P2）** | 办公网与未标注资产 | 414 台 | 同步补全安全域、责任人与业务归属字段 | 14 天内 |

#### 关键推进建议
1. **先补盲区再收敛**：对 \`10.24.92.15\`（开放 6379）等核心盲区资产优先下发轻量探针，补齐进程与东西向流量采集。
2. **完善资产元数据**：目前仍有 **129 台资产未标注安全域**，建议通过网段映射规则自动回填安全域与资产形态。
3. **验证心跳上线**：每批部署完成后自动校验 Agent 在线状态，避免出现“已安装但心跳离线”的假纳管情况。`,
      suggestions: [
        { label: '查看高风险未装 Agent 详情', prompt: '请按 IP 10.24.92.15 做攻击面风险分析并输出风险报告。' },
        { label: '生成两高一弱治理方案', prompt: '请根据已有的高危端口、弱口令和关键漏洞数据，生成分阶段治理方案和 HTML 报告。' },
        { label: '重新统计全网资产概况', prompt: '请统计当前平台资产概况，包含来源分布、安全域与 Agent 覆盖情况。' },
      ],
    };
  }

  // 2. Risk Analysis by IP
  if (category === 'risk-analysis') {
    const targetIp = ipMatch?.[1] ?? '10.24.18.14';
    const hostName = targetIp === '10.24.92.15' ? 'redis-standby-02' : 'prod-api-gw-02';
    return {
      category: 'risk-analysis',
      supportsHtmlReport: true,
      toolCalls: [
        {
          name: 'xgre_rag_retriever',
          label: '加载攻击面风险评估模型与研判规则',
          paramsPreview: `{ "input": "${targetIp} 攻击面风险分析" }`,
          paramsDetail: JSON.stringify(
            { input: `${targetIp} 攻击面风险分析`, module: contextLabel },
            null,
            2
          ),
          resultDetail: JSON.stringify(
            { rubric: '暴露端口权重 35% + 异常外连 40% + 高危漏洞 25%' },
            null,
            2
          ),
          durationMs: 290,
        },
        {
          name: 'sql_exec',
          label: `查询 ${targetIp} 资产画像与开放端口`,
          paramsPreview: `{ "sql": "SELECT ip, hostname, sec_domain, open_ports, agent_status FROM assets WHERE ip = '${targetIp}'" }`,
          paramsDetail: JSON.stringify(
            {
              sql: `SELECT ip, hostname, sec_domain, open_ports, agent_status, vuln_count\nFROM aegis_assets\nWHERE ip = '${targetIp}';`,
            },
            null,
            2
          ),
          resultDetail: JSON.stringify(
            {
              ip: targetIp,
              hostname: hostName,
              sec_domain: 'DMZ 边界区',
              open_ports: ['22/SSH', '443/HTTPS', '8220/API'],
              agent_status: 'online',
              vuln_count: 3,
            },
            null,
            2
          ),
          durationMs: 410,
        },
        {
          name: 'traffic_relation_query',
          label: `关联 ${targetIp} 近 24h 入站与异常外连关系`,
          paramsPreview: `{ "ip": "${targetIp}", "window": "24h", "include_external": true }`,
          paramsDetail: JSON.stringify(
            { ip: targetIp, window: '24h', include_external: true, direction: 'both' },
            null,
            2
          ),
          resultDetail: JSON.stringify(
            {
              inbound_sources: 18,
              suspicious_egress: [
                { dst: '185.220.101.47:2244', proto: 'TCP', sessions: 142, tag: '疑似反向 SSH 隧道' },
              ],
              scanner_sources: [
                { src: '198.51.100.23', target_ports: [22, 443, 8220], attempts: 1840 },
              ],
            },
            null,
            2
          ),
          durationMs: 520,
        },
        {
          name: 'alert_chain_correlate',
          label: '关联威胁告警与应急事件链',
          paramsPreview: `{ "ip": "${targetIp}", "correlate_incidents": true }`,
          paramsDetail: JSON.stringify(
            { ip: targetIp, correlate_incidents: true, severity: ['critical', 'high'] },
            null,
            2
          ),
          resultDetail: JSON.stringify(
            {
              incident_id: 'INC-2026-089',
              stage: '凭证窃取 -> 持久化外连',
              confidence: '高',
            },
            null,
            2
          ),
          durationMs: 360,
        },
      ],
      content: `### 攻击面风险分析报告 · \`${targetIp}\`

已完成对 **\`${targetIp}\` (\`${hostName}\`)** 的暴露端口、真实访问关系与关联告警链排查，综合风险评级为 **严重（需立即遏制）**。

| 评估维度 | 当前状态 | 风险明细 |
| :--- | :---: | :--- |
| 资产定位 | 核心入口网关 | 所属安全域：DMZ 边界区 · Agent 在线 |
| 暴露端口 | 3 个高关注端口 | \`TCP/22 (SSH)\`、\`TCP/443 (HTTPS)\`、\`TCP/8220 (API)\` |
| 异常外连 | 发现高危外控 | 持续向 \`185.220.101.47:2244\` 建立加密长连接（142 次） |
| 外部扫描 | 高频探测命中 | 来源 \`198.51.100.23\` 发起 1,840 次目录与协议探测 |
| 关联事件 | \`INC-2026-089\` | 疑似 SSRF 读取元数据并尝试建立反向 SSH 隧道 |

#### 关键风险提示
1. **优先阻断外连隧道**：立即在出向策略中封禁目标 \`185.220.101.47:2244\`，切断潜在控制通道。
2. **收敛管理端口暴露**：将 \`TCP/22\` 从公网访问收敛至堡垒机白名单源 IP，并补充 \`ALL\` 兜底拒绝策略。
3. **现场取证与凭证轮换**：对 \`${hostName}\` 执行只读进程/网络连接核验，同步轮换主机关联的云元数据临时凭证。

> 如需向安全负责人汇报，可点击下方 **「预览 / 导出 HTML 报告」** 一键生成独立报告文件。`,
      suggestions: [
        { label: `生成 ${targetIp} 只读排查命令`, prompt: `请给出 ${targetIp} 排查 185.220.101.47:2244 异常外连的 Linux 只读排查命令。` },
        { label: '输出微隔离端口收敛方案', prompt: `请针对 ${targetIp} 的 22、443、8220 端口生成微隔离最小权限收敛方案。` },
        { label: '查看全网两高一弱治理方案', prompt: '请根据已有的高危端口、弱口令和关键漏洞数据，生成分阶段治理方案和 HTML 报告。' },
      ],
    };
  }

  // 3. Risk Governance + HTML Report
  if (category === 'risk-governance') {
    return {
      category: 'risk-governance',
      supportsHtmlReport: true,
      toolCalls: [
        {
          name: 'xgre_rag_retriever',
          label: '匹配两高一弱治理最佳实践框架',
          paramsPreview: '{ "input": "两高一弱 高危端口 弱口令 关键漏洞 分阶段治理" }',
          paramsDetail: JSON.stringify(
            { input: '两高一弱 高危端口 弱口令 关键漏洞 分阶段治理', top_k: 5 },
            null,
            2
          ),
          resultDetail: JSON.stringify(
            { framework: 'P0 紧急阻断(24h) -> P1 重点修复(72h) -> P2 东西向收敛(7d)' },
            null,
            2
          ),
          durationMs: 310,
        },
        {
          name: 'sql_exec',
          label: '汇总关键漏洞与防护规则覆盖状态',
          paramsPreview: '{ "sql": "SELECT protection_status, COUNT(*) FROM critical_vulns GROUP BY protection_status" }',
          paramsDetail: JSON.stringify(
            {
              sql: 'SELECT protection_status, COUNT(*) AS cnt\nFROM risk_critical_vulns\nWHERE fixed = 0\nGROUP BY protection_status;',
            },
            null,
            2
          ),
          resultDetail: JSON.stringify(
            { total: 91, unprotected: 57, alert_only: 26, blocked: 8 },
            null,
            2
          ),
          durationMs: 420,
        },
        {
          name: 'sql_exec',
          label: '统计高危端口公网暴露与弱口令待处置量',
          paramsPreview: '{ "sql": "SELECT risk_type, exposure_scope, COUNT(*) FROM risk_governance_ledger GROUP BY 1, 2" }',
          paramsDetail: JSON.stringify(
            {
              sql: 'SELECT risk_type, exposure_scope, COUNT(*) AS cnt\nFROM risk_governance_ledger\nWHERE status != \'closed\'\nGROUP BY risk_type, exposure_scope;',
            },
            null,
            2
          ),
          resultDetail: JSON.stringify(
            {
              high_risk_ports: { internet_exposed: 201, lateral_risk: 83, total: 284 },
              weak_passwords: { unnotified: 57, notified: 21, total: 78 },
            },
            null,
            2
          ),
          durationMs: 440,
        },
        {
          name: 'html_report_composer',
          label: '组装结构化 HTML 治理报告数据',
          paramsPreview: '{ "template": "two_high_one_weak_v2", "include_schedule": true }',
          paramsDetail: JSON.stringify(
            { template: 'two_high_one_weak_v2', include_schedule: true, include_kpis: true },
            null,
            2
          ),
          resultDetail: JSON.stringify(
            { status: 'ready', sections: ['态势摘要', '分阶段闭环路线', '重点资产清单'] },
            null,
            2
          ),
          durationMs: 300,
        },
      ],
      content: `### 「两高一弱」专项风险治理方案

已实时聚合当前风险台账：**关键漏洞 91 条**（暂无规则 57 条）、**高危端口 284 个**（互联网暴露 201 个）、**弱口令 78 条**（未通知 57 条）。

#### 一、分阶段闭环排期

| 优先级 | 治理对象 | 当前存量 | 关键治理动作 | 目标周期 |
| :---: | :--- | :---: | :--- | :---: |
| **P0** | 互联网暴露高危端口（22 / 3389 / 6379） | 201 个 | 配置微隔离源 IP 白名单 + ALL 兜底拦截，无 Agent 节点走边界封禁 | 24 小时内 |
| **P0** | 暂无规则的关键漏洞 | 57 条 | 优先为 \`CVE-2022-0543\`、\`CVE-2026-21409\` 下发虚拟补丁阻断规则 | 48 小时内 |
| **P1** | 未通知弱口令账号 | 57 条 | 批量下发限期改密工单，开启口令复杂度与 5 次失败锁定 | 72 小时内 |
| **P2** | 横向暴露高危端口 | 83 个 | 基于真实访问关系图谱收敛东西向最小权限策略 | 7 天内 |

#### 二、关键风险提示
1. **首优处置对象**：\`10.24.92.11:6379\` (\`redis-cache-prod-03\`) 同时存在 \`CVE-2022-0543\` 且暂无防护规则，建议立即阻断公网访问并下发规则。
2. **报告直接导出**：本方案已生成标准 HTML 报告模板，点击下方 **「预览 / 导出 HTML 报告」** 即可查看并下载汇报文档。`,
      suggestions: [
        { label: '排查 CVE-2026-21409 核验命令', prompt: '请按剧本排查 CVE-2026-21409，给出目标机只读核验命令与缓解措施。' },
        { label: '分析核心网关 10.24.18.14 风险', prompt: '请按 IP 10.24.18.14 做攻击面风险分析并输出风险报告。' },
        { label: '查看未纳管资产与补装计划', prompt: '请查看未纳管资产列表并制定 Agent 安装计划。' },
      ],
    };
  }

  // 4. Vulnerability Verification Playbook
  if (category === 'vuln-verify') {
    const cveId = cveMatch?.[0]?.toUpperCase() ?? 'CVE-2026-21409';
    return {
      category: 'vuln-verify',
      toolCalls: [
        {
          name: 'playbook_retriever',
          label: `检索 ${cveId} 标准只读排查剧本`,
          paramsPreview: `{ "cve_id": "${cveId}", "readonly_only": true }`,
          paramsDetail: JSON.stringify(
            { cve_id: cveId, readonly_only: true, target_os: 'linux/k8s' },
            null,
            2
          ),
          resultDetail: JSON.stringify(
            {
              playbook_id: `PB-${cveId}`,
              component: 'Ingress-NGINX Controller / 主机网络栈',
              cvss: 9.8,
              safety_level: 'read-only-verified',
            },
            null,
            2
          ),
          durationMs: 360,
        },
        {
          name: 'sql_exec',
          label: `查询命中 ${cveId} 的受影响资产清单`,
          paramsPreview: `{ "sql": "SELECT ip, hostname, version FROM vuln_hits WHERE cve_id = '${cveId}' LIMIT 10" }`,
          paramsDetail: JSON.stringify(
            {
              sql: `SELECT ip, hostname, component_version, agent_status\nFROM vuln_asset_hits\nWHERE cve_id = '${cveId}'\nLIMIT 10;`,
            },
            null,
            2
          ),
          resultDetail: JSON.stringify(
            {
              affected_count: 4,
              samples: [
                { ip: '10.24.18.14', hostname: 'prod-api-gw-02', component_version: '1.11.2', agent_status: 'online' },
                { ip: '10.24.18.21', hostname: 'ingress-edge-01', component_version: '1.11.3', agent_status: 'online' },
              ],
            },
            null,
            2
          ),
          durationMs: 430,
        },
      ],
      content: `### \`${cveId}\` 只读排查剧本与核验命令

已匹配标准核验剧本 **\`PB-${cveId}\`**，当前平台命中 **4 台疑似受影响节点**。以下所有命令均为 **无损只读操作**，可直接用于现场复核：

#### 步骤 1：核验组件版本与运行实例
\`\`\`bash
kubectl get pods -A -l app.kubernetes.io/name=ingress-nginx \\
  -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name}{"\\t"}{.spec.containers[0].image}{"\\n"}{end}'
\`\`\`

#### 步骤 2：核验高危配置与监听连接
\`\`\`bash
kubectl get validatingwebhookconfigurations -o wide | grep -i ingress
kubectl get ingress -A -o yaml | grep -E "configuration-snippet|server-snippet|auth-url"
ss -tunap | grep -E "8443|2244"
\`\`\`

#### 判定标准与零停服缓解
1. **命中判定**：若控制器版本低于 \`1.11.5\` / \`1.12.1\`，且 Admission Webhook 端口 \`8443\` 可被非控制面节点访问，则确认为高危受影响。
2. **临时缓解**：在升级窗口到来前，通过 NetworkPolicy 限制 \`8443\` 仅允许 \`kube-apiserver\` 入站，并禁用高危注解。`,
      suggestions: [
        { label: '匹配同源组件受影响指纹', prompt: '请做漏洞情报受影响分析，区分已确认受影响与未装 Agent 资产。' },
        { label: '生成两高一弱治理方案', prompt: '请根据已有的高危端口、弱口令和关键漏洞数据，生成分阶段治理方案和 HTML 报告。' },
        { label: '分析 10.24.18.14 攻击面', prompt: '请按 IP 10.24.18.14 做攻击面风险分析并输出风险报告。' },
      ],
    };
  }

  // 5. Vulnerability Intel Fingerprint Match
  if (category === 'vuln-intel') {
    return {
      category: 'vuln-intel',
      toolCalls: [
        {
          name: 'vuln_intel_lookup',
          label: '拉取最新漏洞情报受影响版本区间',
          paramsPreview: '{ "components": ["Redis", "Log4j2", "MinIO"] }',
          paramsDetail: JSON.stringify(
            { components: ['Redis', 'Log4j2', 'MinIO'], only_active_exp: true },
            null,
            2
          ),
          resultDetail: JSON.stringify(
            { intel_items: 3, matched_signatures: 12 },
            null,
            2
          ),
          durationMs: 340,
        },
        {
          name: 'sql_exec',
          label: '按指纹匹配资产并区分 Agent 安装状态',
          paramsPreview: '{ "sql": "SELECT component, agent_status, COUNT(*) FROM asset_fingerprints GROUP BY 1, 2" }',
          paramsDetail: JSON.stringify(
            {
              sql: 'SELECT component, agent_status, COUNT(*) AS host_cnt\nFROM asset_component_fingerprints\nWHERE matches_vuln_range = 1\nGROUP BY component, agent_status;',
            },
            null,
            2
          ),
          resultDetail: JSON.stringify(
            {
              confirmed_with_agent: 6,
              unverified_without_agent: 6,
            },
            null,
            2
          ),
          durationMs: 470,
        },
      ],
      content: `### 漏洞情报受影响资产匹配结果

已按最新受影响组件指纹区间完成全网扫描比对，并按 **是否安装 Agent** 拆分如下：

| 漏洞情报 / CVE | 受影响版本区间 | 已确认受影响（有 Agent） | 待核查盲区（无 Agent） | 推荐动作 |
| :--- | :--- | :---: | :---: | :--- |
| Redis Lua 逃逸 (\`CVE-2022-0543\`) | \`6.2.0 ~ 6.2.6\` | 3 台（含 \`10.24.92.11\`） | 2 台（仅 Banner 命中） | 下发阻断规则并升级 \`>= 7.0.15\` |
| Log4j2 远程代码执行 | \`2.0 ~ 2.14.1\` | 2 台（日志中台） | 3 台（Java 服务） | 升级至 \`2.17.1+\` 并清理旧包 |
| MinIO 环境变量泄露 | \`< 2023-03-20\` | 1 台（对象存储） | 1 台（外部备份） | 收敛 9000/9001 并轮换 AK/SK |

#### 关键风险提示
1. **优先复核无 Agent 盲区**：上述 6 台无 Agent 主机仅通过远程 Banner 命中，建议优先发起无损只读版本核验。
2. **闭环验证**：修复完成后可再次触发指纹重扫，自动核销情报风险条目。`,
      suggestions: [
        { label: '制定无 Agent 资产安装计划', prompt: '请查看未纳管资产列表并制定 Agent 安装计划。' },
        { label: '生成 CVE-2026-21409 核验命令', prompt: '请按剧本排查 CVE-2026-21409，给出目标机只读核验命令与缓解措施。' },
        { label: '汇总两高一弱治理方案', prompt: '请根据已有的高危端口、弱口令和关键漏洞数据，生成分阶段治理方案和 HTML 报告。' },
      ],
    };
  }

  // 6. Default: Platform Asset Overview (matching user's real screenshots 4 & 5!)
  return {
    category: 'ops-qa',
    toolCalls: [
      {
        name: 'xgre_rag_retriever',
        label: '检索资产统计口径与表结构定义',
        paramsPreview: '{ "input": "当前资产概况统计" }',
        paramsDetail: JSON.stringify(
          { input: userText.slice(0, 48) || '当前资产概况统计', context: contextLabel },
          null,
          2
        ),
        resultDetail: JSON.stringify(
          { tables: ['aegis_assets', 'asset_agent_heartbeat'], metrics: ['total', 'source', 'sec_domain', 'agent_coverage'] },
          null,
          2
        ),
        durationMs: 310,
      },
      {
        name: 'sql_exec',
        label: '统计资产总量、纳管状态与 Agent 覆盖率',
        paramsPreview: '{ "sql": "SELECT COUNT(*) as total_assets, SUM(managed) as managed_cnt..." }',
        paramsDetail: JSON.stringify(
          {
            sql: 'SELECT COUNT(*) AS total_assets,\n  SUM(CASE WHEN managed = 1 THEN 1 ELSE 0 END) AS managed_cnt,\n  SUM(CASE WHEN agent_installed = 1 THEN 1 ELSE 0 END) AS agent_cnt\nFROM aegis_assets;',
          },
          null,
          2
        ),
        resultDetail: JSON.stringify(
          { total_assets: 622, managed_cnt: 49, agent_cnt: 36, agent_online: 30 },
          null,
          2
        ),
        durationMs: 420,
      },
      {
        name: 'sql_exec',
        label: '按资产来源统计数量分布',
        paramsPreview: '{ "sql": "SELECT asset_source, COUNT(*) as cnt FROM aegis_assets GROUP BY asset_source" }',
        paramsDetail: JSON.stringify(
          {
            sql: 'SELECT asset_source, COUNT(*) AS cnt\nFROM aegis_assets\nGROUP BY asset_source\nORDER BY cnt DESC;',
          },
          null,
          2
        ),
        resultDetail: JSON.stringify(
          {
            rows: [
              { asset_source: '资产导入', cnt: 319 },
              { asset_source: '资产发现', cnt: 244 },
              { asset_source: '主动扫描', cnt: 57 },
              { asset_source: '漏洞扫描', cnt: 1 },
              { asset_source: '主动添加', cnt: 1 },
            ],
          },
          null,
          2
        ),
        durationMs: 380,
      },
      {
        name: 'sql_exec',
        label: '按安全域统计已标注资产分布',
        paramsPreview: '{ "sql": "SELECT sec_domain, COUNT(*) as cnt FROM aegis_assets GROUP BY sec_domain" }',
        paramsDetail: JSON.stringify(
          {
            sql: 'SELECT COALESCE(sec_domain, \'未标注\') AS sec_domain, COUNT(*) AS cnt\nFROM aegis_assets\nGROUP BY sec_domain\nORDER BY cnt DESC;',
          },
          null,
          2
        ),
        resultDetail: JSON.stringify(
          {
            rows: [
              { sec_domain: '办公网', cnt: 287 },
              { sec_domain: '核心业务区', cnt: 142 },
              { sec_domain: 'DMZ 边界区', cnt: 64 },
              { sec_domain: '未标注安全域', cnt: 129 },
            ],
          },
          null,
          2
        ),
        durationMs: 350,
      },
    ],
    content: `### 当前平台资产概况统计

截至本次实时查询，AegisXDR 共采集发现 **622 台资产**，其中已纳管重点资产 **49 台**、Agent 在线 **30 台**，其余资产来源与安全域分布如下：

#### 资产来源分布

| 资产来源 | 资产数量 | 占比 |
| :--- | :---: | :---: |
| 资产导入 | 319 | 51.3% |
| 资产发现 | 244 | 39.2% |
| 主动扫描 | 57 | 9.2% |
| 漏洞扫描 | 1 | 0.2% |
| 主动添加 | 1 | 0.2% |

#### 安全域分布
- **办公网**：287 台（已标注资产占比最高）
- **核心业务区**：142 台（含 \`prod-api-gw-02\`、\`redis-cache-prod-03\` 等关键节点）
- **DMZ 边界区**：64 台（公网暴露风险集中区域）
- **未标注安全域**：129 台（建议补充归属信息）

#### 关键风险提示
1. **纳管率偏低**：当前大部分发现资产尚未完成纳管，建议优先纳管核心业务区与 DMZ 节点。
2. **Agent 覆盖率待提升**：目前仅 36 台已安装探针（在线 30 台、离线 6 台），高风险主机存在监控盲区。
3. **资产信息不完整**：129 台资产的安全域与责任人字段缺失，建议通过网段策略批量补全。

如需进一步查看特定资产的详细风险或生成治理方案，随时告诉我！`,
    suggestions: [
      { label: '查看未纳管资产列表', prompt: '请查看未纳管资产列表，并按安全域统计优先级。' },
      { label: '制定 Agent 安装计划', prompt: '请根据当前资产分布制定分批次 Agent 安装计划。' },
      { label: '分析高风险资产', prompt: '请按 IP 10.24.18.14 做攻击面风险分析并输出风险报告。' },
      { label: '生成两高一弱治理方案', prompt: '请根据已有的高危端口、弱口令和关键漏洞数据，生成分阶段治理方案和 HTML 报告。' },
    ],
  };
}

export function createSeedSessions(now: number): ChatSession[] {
  const assetsPlan = buildSimulatedResponsePlan('请统计当前资产概况', '资产 · 资产列表');
  const govPlan = buildSimulatedResponsePlan('两高一弱治理方案与 HTML 报告', '风险治理 · 两高一弱');
  const verifyPlan = buildSimulatedResponsePlan('CVE-2026-21409 漏洞排查只读命令', '风险发现 · 漏洞列表');
  const riskIpPlan = buildSimulatedResponsePlan('请按 IP 10.24.18.14 做攻击面风险分析', '资产 · 访问关系');

  const toDoneTools = (
    prefix: string,
    items: Omit<ToolCallRecord, 'id' | 'status'>[]
  ): ToolCallRecord[] =>
    items.map((item, idx) => ({
      ...item,
      id: `${prefix}-t-${idx}`,
      status: 'done',
    }));

  return [
    {
      id: 'seed-assets',
      title: '请统计当前资产概况',
      updatedAt: now - 35 * 60 * 1000,
      agentId: 'ops-qa',
      messages: [
        {
          id: 'seed-assets-u',
          role: 'user',
          content: '请统计当前平台资产概况，包含来源分布、安全域与 Agent 覆盖情况。',
          createdAt: now - 36 * 60 * 1000,
        },
        {
          id: 'seed-assets-a',
          role: 'assistant',
          agentId: 'ops-qa',
          content: assetsPlan.content,
          toolCalls: toDoneTools('seed-assets', assetsPlan.toolCalls),
          suggestions: assetsPlan.suggestions,
          createdAt: now - 35 * 60 * 1000,
        },
      ],
    },
    {
      id: 'seed-governance',
      title: '两高一弱风险治理方案与 HTML 报告',
      updatedAt: now - 3 * 60 * 60 * 1000,
      agentId: 'risk-governance',
      messages: [
        {
          id: 'seed-gov-u',
          role: 'user',
          content: '请根据已有的高危端口、弱口令和关键漏洞数据，生成分阶段治理方案和 HTML 报告。',
          createdAt: now - 3 * 60 * 60 * 1000 - 30000,
        },
        {
          id: 'seed-gov-a',
          role: 'assistant',
          agentId: 'risk-governance',
          supportsHtmlReport: true,
          content: govPlan.content,
          toolCalls: toDoneTools('seed-gov', govPlan.toolCalls),
          suggestions: govPlan.suggestions,
          createdAt: now - 3 * 60 * 60 * 1000,
        },
      ],
    },
    {
      id: 'seed-verify',
      title: 'CVE-2026-21409 漏洞剧本只读核验',
      updatedAt: now - 22 * 60 * 60 * 1000,
      agentId: 'vuln-verify',
      messages: [
        {
          id: 'seed-verify-u',
          role: 'user',
          content: '请按剧本排查 CVE-2026-21409，给出目标机只读核验命令与缓解措施。',
          createdAt: now - 22 * 60 * 60 * 1000 - 20000,
        },
        {
          id: 'seed-verify-a',
          role: 'assistant',
          agentId: 'vuln-verify',
          content: verifyPlan.content,
          toolCalls: toDoneTools('seed-verify', verifyPlan.toolCalls),
          suggestions: verifyPlan.suggestions,
          createdAt: now - 22 * 60 * 60 * 1000,
        },
      ],
    },
    {
      id: 'seed-risk-ip',
      title: '10.24.18.14 攻击面风险分析报告',
      updatedAt: now - 9 * 24 * 60 * 60 * 1000,
      agentId: 'risk-analysis',
      messages: [
        {
          id: 'seed-risk-ip-u',
          role: 'user',
          content: '请按 IP 10.24.18.14 做攻击面风险分析并输出风险报告。',
          createdAt: now - 9 * 24 * 60 * 60 * 1000 - 20000,
        },
        {
          id: 'seed-risk-ip-a',
          role: 'assistant',
          agentId: 'risk-analysis',
          supportsHtmlReport: true,
          content: riskIpPlan.content,
          toolCalls: toDoneTools('seed-risk-ip', riskIpPlan.toolCalls),
          suggestions: riskIpPlan.suggestions,
          createdAt: now - 9 * 24 * 60 * 60 * 1000,
        },
      ],
    },
  ];
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatInlineHtml(text: string): string {
  const escaped = escapeHtml(text);
  return escaped
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
}

export function buildStandaloneHtmlReport(params: {
  title: string;
  markdown: string;
  generatedAt?: number;
}): string {
  const lines = params.markdown.replace(/\r\n/g, '\n').split('\n');
  const htmlParts: string[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    if (line.trim().startsWith('```')) {
      const codeLines: string[] = [];
      i += 1;
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        codeLines.push(lines[i]);
        i += 1;
      }
      htmlParts.push(`<pre><code>${escapeHtml(codeLines.join('\n'))}</code></pre>`);
      i += 1;
      continue;
    }

    if (
      line.includes('|') &&
      i + 1 < lines.length &&
      /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1])
    ) {
      const parseRow = (row: string) =>
        row
          .trim()
          .replace(/^\|/, '')
          .replace(/\|$/, '')
          .split('|')
          .map((c) => c.trim());
      const headers = parseRow(line);
      i += 2;
      const bodyRows: string[][] = [];
      while (i < lines.length && lines[i].includes('|') && lines[i].trim() !== '') {
        bodyRows.push(parseRow(lines[i]));
        i += 1;
      }
      htmlParts.push(
        `<table><thead><tr>${headers
          .map((h) => `<th>${formatInlineHtml(h)}</th>`)
          .join('')}</tr></thead><tbody>${bodyRows
          .map(
            (r) =>
              `<tr>${r.map((c) => `<td>${formatInlineHtml(c)}</td>`).join('')}</tr>`
          )
          .join('')}</tbody></table>`
      );
      continue;
    }

    const trimmed = line.trim();
    if (!trimmed) {
      i += 1;
      continue;
    }
    if (trimmed.startsWith('#### ')) {
      htmlParts.push(`<h4>${formatInlineHtml(trimmed.slice(5))}</h4>`);
    } else if (trimmed.startsWith('### ')) {
      htmlParts.push(`<h3>${formatInlineHtml(trimmed.slice(4))}</h3>`);
    } else if (trimmed.startsWith('## ')) {
      htmlParts.push(`<h2>${formatInlineHtml(trimmed.slice(3))}</h2>`);
    } else if (trimmed.startsWith('# ')) {
      htmlParts.push(`<h1>${formatInlineHtml(trimmed.slice(2))}</h1>`);
    } else if (trimmed.startsWith('> ')) {
      htmlParts.push(`<blockquote>${formatInlineHtml(trimmed.slice(2))}</blockquote>`);
    } else if (/^[-*•]\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^[-*•]\s+/.test(lines[i].trim())) {
        items.push(`<li>${formatInlineHtml(lines[i].trim().replace(/^[-*•]\s+/, ''))}</li>`);
        i += 1;
      }
      htmlParts.push(`<ul>${items.join('')}</ul>`);
      continue;
    } else if (/^\d+\.\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
        items.push(`<li>${formatInlineHtml(lines[i].trim().replace(/^\d+\.\s+/, ''))}</li>`);
        i += 1;
      }
      htmlParts.push(`<ol>${items.join('')}</ol>`);
      continue;
    } else {
      htmlParts.push(`<p>${formatInlineHtml(trimmed)}</p>`);
    }
    i += 1;
  }

  const timestamp = new Date(params.generatedAt ?? Date.now()).toLocaleString('zh-CN', {
    hour12: false,
  });

  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${escapeHtml(params.title)} - AegisXDR 安全分析报告</title>
  <style>
    :root { color-scheme: light; }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 32px 24px;
      font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", sans-serif;
      background: #f4f7fb;
      color: #0f172a;
      line-height: 1.7;
    }
    .sheet {
      max-width: 920px;
      margin: 0 auto;
      background: #ffffff;
      border: 1px solid #e2e8f0;
      border-radius: 16px;
      overflow: hidden;
      box-shadow: 0 12px 32px -12px rgba(15, 23, 42, 0.12);
    }
    .hero {
      padding: 28px 32px;
      background: linear-gradient(135deg, #1e1b4b 0%, #312e81 55%, #5b21b6 100%);
      color: #ffffff;
    }
    .hero .kicker { font-size: 12px; opacity: 0.85; margin-bottom: 8px; }
    .hero h1 { margin: 0; font-size: 22px; font-weight: 700; line-height: 1.35; }
    .hero .meta { margin-top: 12px; font-size: 12.5px; opacity: 0.85; display: flex; gap: 20px; flex-wrap: wrap; }
    .content { padding: 28px 32px 36px; }
    h2, h3, h4 { color: #0f172a; margin: 22px 0 10px; line-height: 1.4; }
    h3 { font-size: 17px; }
    h4 { font-size: 15px; }
    p { margin: 8px 0 12px; font-size: 14px; color: #334155; }
    ul, ol { margin: 8px 0 14px; padding-left: 22px; font-size: 14px; color: #334155; }
    li { margin: 6px 0; }
    code {
      font-family: "JetBrains Mono", Menlo, Consolas, monospace;
      font-size: 12.5px;
      background: #f1f5f9;
      color: #6d28d9;
      padding: 2px 6px;
      border-radius: 6px;
    }
    pre {
      background: #0f172a;
      color: #e2e8f0;
      padding: 14px 16px;
      border-radius: 10px;
      overflow-x: auto;
      font-size: 12.5px;
      line-height: 1.6;
    }
    pre code { background: transparent; color: inherit; padding: 0; }
    table { width: 100%; border-collapse: collapse; margin: 14px 0 18px; font-size: 13px; }
    th, td { border: 1px solid #e2e8f0; padding: 9px 12px; text-align: left; }
    th { background: #f8fafc; font-weight: 600; color: #1e293b; }
    blockquote {
      margin: 14px 0;
      padding: 12px 16px;
      background: #f5f3ff;
      border: 1px solid #ddd6fe;
      border-radius: 10px;
      color: #3b0764;
      font-size: 13.5px;
    }
    .footer {
      padding: 14px 32px;
      background: #f8fafc;
      border-top: 1px solid #e2e8f0;
      font-size: 12px;
      color: #64748b;
      display: flex;
      justify-content: space-between;
    }
  </style>
</head>
<body>
  <article class="sheet">
    <header class="hero">
      <div class="kicker">AegisXDR · 澜小弧安全助手</div>
      <h1>${escapeHtml(params.title)}</h1>
      <div class="meta">
        <span>生成时间：${escapeHtml(timestamp)}</span>
      </div>
    </header>
    <main class="content">
      ${htmlParts.join('\n')}
    </main>
    <footer class="footer">
      <span>由 AegisXDR 澜小弧安全助手自动生成</span>
      <span>内部安全运营文档 · 请按分级权限流转</span>
    </footer>
  </article>
</body>
</html>`;
}
