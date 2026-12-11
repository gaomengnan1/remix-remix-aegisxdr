import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;

app.use(express.json({ limit: '1mb' }));

import {
  evaluateBackendDispositionRule,
  type DispositionAdviceContext,
} from './src/utils/dispositionRules.ts';
import { buildAttackPathByIp } from './src/utils/attackPathBuilder.ts';

app.get('/api/attackGovern/queryAttackPathByIp', (req, res) => {
  const rawDstIp = req.query.dstip;
  const dstip = typeof rawDstIp === 'string' ? rawDstIp.trim() : '';
  if (!dstip) {
    res.status(400).json({ error: '缺少必填查询参数 dstip（目的资产 IP）。' });
    return;
  }
  const graph = buildAttackPathByIp(dstip);
  res.json({
    code: 0,
    data: graph,
  });
});

app.post('/api/disposition/rule-advice', (req, res) => {
  const ctx = req.body as DispositionAdviceContext;
  if (!ctx || !ctx.scenario || !ctx.srcIp) {
    res.status(400).json({ error: '缺少必要的告警或阻断上下文参数（scenario / srcIp）。' });
    return;
  }
  const advice = evaluateBackendDispositionRule(ctx);
  res.json({ advice });
});

app.post('/api/disposition/ai-advice', async (req, res) => {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    res.status(500).json({
      error: '未检测到 GEMINI_API_KEY 环境变量，请在 Settings > Secrets 面板配置后使用 AI 分析建议。',
    });
    return;
  }

  const ctx = req.body as DispositionAdviceContext;
  if (!ctx || !ctx.scenario || !ctx.srcIp) {
    res.status(400).json({ error: '缺少必要的告警或阻断上下文参数。' });
    return;
  }

  const ruleAdvice = evaluateBackendDispositionRule(ctx);

  const allowedActionsByScenario: Record<DispositionAdviceContext['scenario'], string> = {
    exploit:
      ctx.srcHasAgent
        ? 'agent_microseg（Agent 端口收敛，针对单个源 IP+源端口）、bypass_ban_src（封禁源 IP）、bypass_isolate_dst（隔离受害主机）、ignore_alert（忽略告警，仅确认误报或授权测试时使用）'
        : 'bypass_ban_src（封禁源 IP）、bypass_isolate_dst（隔离受害主机）、ignore_alert（忽略告警，仅确认误报或授权测试时使用）（注：源主机未安装 Agent，不可推荐 agent_microseg）',
    scan: 'ban_src_ip（封禁源 IP）、whitelist_src（加入白名单）、ignore_scan（忽略告警，仅确认临时测试或低风险噪音时使用）（注：扫描探测按源 IP 聚合且涉及多端口，不使用单端口 Agent 端口收敛）',
    block_log: 'keep_block（维持阻断并溯源）、review_whitelist（核验后加入白名单）',
  };

  try {
    const ai = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    });

    const systemInstruction = [
      '你是 AegisXDR 安全运营中心的资深威胁研判与联动响应专家。',
      '请结合传入的告警/阻断日志上下文与后端预置规则结果，给出精准、简洁、可直接落地的中文 AI 分析处置建议。',
      '注意：Agent 端口收敛仅适用于漏洞利用场景下已安装 Agent 的单个「攻击源 IP + 源端口」，扫描探测按源 IP 聚合不适用 Agent 端口收敛。',
      '输出必须严格遵守给定的 JSON Schema，每条文案精炼清晰，避免空话套话。',
    ].join('\n');

    const prompt = [
      `场景类型：${ctx.scenario === 'exploit' ? '漏洞利用联动处置' : ctx.scenario === 'scan' ? '扫描探测联动处置' : '策略阻断日志外联分析'}`,
      `攻击源：${ctx.srcIp}${ctx.srcPort ? `:${ctx.srcPort}` : ''}（主机：${ctx.srcHost || '未知'}，源 Agent 状态：${ctx.srcHasAgent ? '已安装在线' : '未安装'}）`,
      ctx.dstIp ? `受访目的：${ctx.dstIp}${ctx.dstPort ? `:${ctx.dstPort}` : ''}${ctx.dstHost ? `（${ctx.dstHost}）` : ''}` : '',
      ctx.vulnName ? `漏洞名称：${ctx.vulnName}（${ctx.cve || '无 CVE'}，等级：${ctx.severity || '高危'}）` : '',
      ctx.ruleName ? `命中规则：${ctx.ruleName}${ctx.ruleId ? ` (${ctx.ruleId})` : ''}` : '',
      ctx.ruleAction || ctx.blockResult ? `规则动作 / 结果：${ctx.ruleAction || '-'} / ${ctx.blockResult || '-'}` : '',
      ctx.payloadSnippet ? `原始载荷摘要：${ctx.payloadSnippet}` : '',
      ctx.policyName ? `命中策略：${ctx.policyName}，动作：${ctx.blockAction || '-'}，探针：${ctx.sensor || '-'}，原因：${ctx.blockReason || '-'}` : '',
      ctx.destinationsPreview?.length
        ? `关联出站目的（共 ${ctx.destinationsCount ?? ctx.destinationsPreview.length} 个）：${ctx.destinationsPreview.slice(0, 8).join('、')}`
        : '',
      ctx.hitCount ? `累计命中次数：${ctx.hitCount}` : '',
      ctx.whitelisted ? '当前状态：源 IP 已在白名单中' : '',
      `后端预置规则命中：${ruleAdvice.ruleId}「${ruleAdvice.ruleName}」，建议动作：${ruleAdvice.recommendedActionLabel}（${ruleAdvice.recommendedActionId}）`,
      `当前允许推荐的 actionId 枚举：${allowedActionsByScenario[ctx.scenario]}`,
    ]
      .filter(Boolean)
      .join('\n');

    const response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: prompt,
      config: {
        systemInstruction,
        thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            riskJudgment: {
              type: Type.STRING,
              description: '一句话核心风险研判结论（40字以内）',
            },
            falsePositiveRisk: {
              type: Type.STRING,
              description: '误报可能性：低、中、高 三选一',
            },
            recommendedActionId: {
              type: Type.STRING,
              description: '从允许枚举中选择的推荐动作 ID',
            },
            recommendedActionLabel: {
              type: Type.STRING,
              description: '推荐动作的简洁中文名称',
            },
            confidence: {
              type: Type.STRING,
              description: '研判置信度：高、中、低 三选一',
            },
            analysisPoints: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
              description: '2到3条结合具体IP、端口、载荷或外联特征的技术分析理由',
            },
            remediationSteps: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
              description: '2到3条具体的补充排查与处置加固步骤',
            },
            businessImpactNote: {
              type: Type.STRING,
              description: '一句话执行后的业务影响与注意事项提示',
            },
          },
          required: [
            'riskJudgment',
            'falsePositiveRisk',
            'recommendedActionId',
            'recommendedActionLabel',
            'confidence',
            'analysisPoints',
            'remediationSteps',
            'businessImpactNote',
          ],
        },
      },
    });

    const rawText = response.text?.trim();
    if (!rawText) {
      res.status(502).json({ error: 'AI 模型未返回有效研判内容，请稍后重试。' });
      return;
    }

    const parsed = JSON.parse(rawText);
    res.json({ advice: parsed });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : '未知服务异常';
    console.error('AI disposition advice error:', message);
    res.status(500).json({ error: `AI 分析建议生成失败：${message}` });
  }
});

type ConcreteSecurityAgentId =
  | 'ops-qa'
  | 'risk-analysis'
  | 'risk-governance'
  | 'vuln-verify'
  | 'vuln-intel';

const AGENT_META: Record<
  ConcreteSecurityAgentId,
  { name: string; instruction: string; traceSteps: string[] }
> = {
  'ops-qa': {
    name: '运营问答',
    instruction:
      '你当前以【运营问答 Agent】身份执行，专注资产统计、安全域分布、规则库查询与平台运营态势问答。请尽量使用简洁清晰的 Markdown 表格汇总关键数字（参考平台台账：纳管资产 49 台、核心资产 14 台、高风险 11 台、Agent 在线 30 台、离线 6 台、未安装 13 台；两高一弱待处置：关键漏洞 91 条/暂无规则 57 条、高危端口 284 个/公网 201 个、弱口令 78 条/未通知 57 条），并在末尾给出 1-2 条可执行的运营优先建议。',
    traceSteps: [
      '调度 运营问答 Agent · 识别平台数据与统计查询意图',
      '聚合 AegisXDR 资产台账、探针状态与待处置风险指标',
      '输出结构化统计表与运营优先行动建议',
    ],
  },
  'risk-analysis': {
    name: '风险分析',
    instruction:
      '你当前以【风险分析 Agent】身份执行，负责按 IP 查攻击面并输出结构化风险分析报告。如果用户尚未提供目标 IP 且对话上下文也没有明确 IP，请礼貌简明地先向用户确认要分析的资产 IP（可举例 `10.24.18.14`）。若已有 IP，请输出包含资产概况、综合风险评级、暴露端口与访问关系发现、关联事件/外连风险及分阶段遏制建议的 Markdown 报告。',
    traceSteps: [
      '调度 风险分析 Agent · 解析目标 IP 与当前业务上下文',
      '关联攻击面端口暴露、访问关系拓扑与告警事件链',
      '生成攻击面风险评级与分阶段遏制报告',
    ],
  },
  'risk-governance': {
    name: '风险治理',
    instruction:
      '你当前以【风险治理 Agent】身份执行，负责根据已有高危端口、弱口令和关键漏洞数据生成分阶段治理方案（该回复将被前端直接用于预览与导出独立 HTML 治理报告）。请使用规整的 Markdown 标题、P0/P1/P2 优先级表格（含治理对象、存量、核心动作、目标时限）和落地建议，确保排版清晰、适合直接导出为管理层与运维共享的 HTML 报告。',
    traceSteps: [
      '调度 风险治理 Agent · 读取两高一弱待处置台账',
      '结合公网暴露面与业务核心度编排 P0/P1/P2 治理优先级',
      '生成标准化治理方案（已就绪 HTML 报告导出格式）',
    ],
  },
  'vuln-verify': {
    name: '漏洞排查',
    instruction:
      '你当前以【漏洞排查 Agent】身份执行，负责先匹配漏洞核验剧本，再按步骤对目标机输出严格【只读、无损、不修改系统配置】的 Linux / Kubernetes 核验命令（使用带语言标记的 ```bash 代码块），并明确给出命中判定标准与临时缓解建议。',
    traceSteps: [
      '调度 漏洞排查 Agent · 检索标准漏洞排查剧本',
      '编排目标机无损只读核验命令与版本判定逻辑',
      '输出分步只读命令与零停服临时缓解建议',
    ],
  },
  'vuln-intel': {
    name: '漏洞情报',
    instruction:
      '你当前以【漏洞情报 Agent】身份执行，负责按受影响组件指纹与版本区间匹配平台资产，并明确区分【已确认受影响（已装 Agent）】与【待核查盲区（未装 Agent）】。如果用户未提供受影响组件指纹或版本号且未指定具体情报，请先简洁确认受影响组件/版本，同时可先列出当前平台重点关注的 Log4j2、Redis Lua (CVE-2022-0543)、MinIO 等典型情报参考表。',
    traceSteps: [
      '调度 漏洞情报 Agent · 解析受影响组件指纹与版本特征',
      '比对全网资产指纹库，区分已确认命中与未装 Agent 盲区',
      '输出受影响资产分级矩阵与核查处置建议',
    ],
  },
};

function classifySecurityAgent(text: string): ConcreteSecurityAgentId {
  const lower = text.toLowerCase();
  if (
    lower.includes('情报') ||
    lower.includes('指纹') ||
    lower.includes('未装 agent') ||
    lower.includes('未安装 agent') ||
    lower.includes('受影响分析') ||
    lower.includes('log4j') ||
    lower.includes('minio')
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
    lower.includes('收敛')
  ) {
    return 'risk-governance';
  }
  if (
    lower.includes('攻击面') ||
    lower.includes('外连') ||
    lower.includes('风险分析') ||
    lower.includes('隧道') ||
    /\b\d{1,3}(?:\.\d{1,3}){3}\b/.test(text)
  ) {
    return 'risk-analysis';
  }
  return 'ops-qa';
}

app.post('/api/ai-assistant', async (req, res) => {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    res.status(500).json({
      error: '未检测到 GEMINI_API_KEY 环境变量，请在 Settings > Secrets 面板中配置后重试。',
    });
    return;
  }

  const { messages, context, agentId } = req.body as {
    messages?: { role: 'user' | 'assistant'; content: string }[];
    context?: { activeModule?: string; activeSubModule?: string };
    agentId?: 'auto' | ConcreteSecurityAgentId;
  };

  if (!Array.isArray(messages) || messages.length === 0) {
    res.status(400).json({ error: '请输入需要咨询的安全问题或指令。' });
    return;
  }

  try {
    const ai = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    });

    const latestUserMessage = messages[messages.length - 1]?.content || '';
    const resolvedAgentId: ConcreteSecurityAgentId =
      agentId && agentId !== 'auto' && agentId in AGENT_META
        ? agentId
        : classifySecurityAgent(latestUserMessage);
    const agentMeta = AGENT_META[resolvedAgentId];

    const historyTranscript = messages
      .slice(0, -1)
      .slice(-6)
      .map((m) => `${m.role === 'user' ? '分析师' : '澜小弧'}: ${m.content}`)
      .join('\n');

    const systemInstruction = [
      '你是「澜小弧」，AegisXDR 安全运营中心内置的智能安全运营多 Agent 协同助手。',
      agentMeta.instruction,
      '平台模块：工作台、风险治理（两高一弱、攻击面、暴露面、威胁告警、阻断日志）、风险发现、资产、对象、事件管理。',
      '平台实时上下文参考：核心严重事件 INC-2026-089（prod-api-gw-02 / 10.24.18.14 疑似 SSRF 读取元数据 169.254.169.254 并建立 185.220.101.47:2244 反向 SSH 隧道，外部扫描源 198.51.100.23）；缓存节点 redis-cache-prod-03 / 10.24.92.11:6379 存在 CVE-2022-0543 (CVSS 10.0)；高危漏洞 CVE-2026-21409 (Ingress-NGINX, CVSS 9.8) 与 CVE-2025-26465 (OpenSSH)。',
      context?.activeModule
        ? `用户当前所在页面：${context.activeModule}${context.activeSubModule ? ` / ${context.activeSubModule}` : ''}。`
        : '',
      '请使用专业、精炼、结构清晰的中文 Markdown 输出（善用标题、列表、表格与代码块），避免冗长寒暄。',
    ]
      .filter(Boolean)
      .join('\n');

    const prompt = historyTranscript
      ? `历史对话：\n${historyTranscript}\n\n当前提问：${latestUserMessage}`
      : latestUserMessage;

    const response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: prompt,
      config: {
        systemInstruction,
      },
    });

    const reply = response.text?.trim();
    if (!reply) {
      res.status(502).json({ error: '模型未返回有效文本内容，请稍后重试。' });
      return;
    }

    res.json({
      reply,
      agentId: resolvedAgentId,
      agentName: agentMeta.name,
      traceSteps: agentMeta.traceSteps,
    });
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : '未知服务异常';
    console.error('AI assistant error:', message);
    res.status(500).json({ error: `AI 服务请求失败：${message}` });
  }
});

// Ensure unmatched /api/* routes and API middleware errors always return JSON instead of HTML
app.all('/api/*', (_req, res) => {
  res.status(404).json({ error: '请求的后端 API 接口不存在。' });
});

app.use(
  '/api',
  (
    err: unknown,
    _req: express.Request,
    res: express.Response,
    _next: express.NextFunction
  ) => {
    const message = err instanceof Error ? err.message : '后端接口处理异常';
    res.status(500).json({ error: message });
  }
);

async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexHtml = path.join(distDir, 'index.html');
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(404).send('Build artifacts not found');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`AegisXDR server running at http://0.0.0.0:${PORT}`);
  });
}

startServer();
