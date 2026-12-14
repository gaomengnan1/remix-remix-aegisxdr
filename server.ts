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
  if (!ctx || !ctx.scenario || (!ctx.srcIp && !ctx.dstIp)) {
    res.status(400).json({ error: '缺少必要的告警、阻断或收敛上下文参数。' });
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
  if (!ctx || !ctx.scenario || (!ctx.srcIp && !ctx.dstIp)) {
    res.status(400).json({ error: '缺少必要的告警、阻断或收敛上下文参数。' });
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
    microseg_convergence:
      'select_high_freq_only（仅放行高频稳定业务源并兜底拒绝）、select_business_peers（放行高频稳定与低频业务源并拦截异常来源）、strict_deny_all（清空放行白名单，严格兜底拒绝全部入站）',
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
      '你是 AegisXDR 安全运营中心的资深威胁研判与微隔离收敛专家。',
      '请结合传入的告警/阻断日志或 Agent 微隔离访问关系上下文与后端预置规则结果，给出精准、简洁、可直接落地的中文 AI 分析处置建议。',
      '注意：Agent 端口收敛仅适用于漏洞利用场景下已安装 Agent 的单个「攻击源 IP + 源端口」，扫描探测按源 IP 聚合不适用 Agent 端口收敛；微隔离收敛场景则聚焦于入站白名单最小化放行与默认 all 黑名单兜底拒绝。',
      '输出必须严格遵守给定的 JSON Schema，每条文案精炼清晰，避免空话套话。',
    ].join('\n');

    const scenarioLabel =
      ctx.scenario === 'exploit'
        ? '漏洞利用联动处置'
        : ctx.scenario === 'scan'
        ? '扫描探测联动处置'
        : ctx.scenario === 'microseg_convergence'
        ? 'Agent 微隔离入站收敛配置'
        : '策略阻断日志外联分析';

    const prompt = [
      `场景类型：${scenarioLabel}`,
      ctx.scenario === 'microseg_convergence'
        ? `收敛目标资产：${ctx.dstIp || ctx.srcIp}:${ctx.dstPort ?? '-'}（主机：${ctx.dstHost || '未知'}，协议/类型：${ctx.protocol || 'TCP'} / ${ctx.portType || '服务端口'}，互联网暴露：${ctx.isPublicExposed ? '是' : '否'}，Agent 在线）`
        : `攻击源：${ctx.srcIp}${ctx.srcPort ? `:${ctx.srcPort}` : ''}（主机：${ctx.srcHost || '未知'}，源 Agent 状态：${ctx.srcHasAgent ? '已安装在线' : '未安装'}）`,
      ctx.scenario !== 'microseg_convergence' && ctx.dstIp
        ? `受访目的：${ctx.dstIp}${ctx.dstPort ? `:${ctx.dstPort}` : ''}${ctx.dstHost ? `（${ctx.dstHost}）` : ''}`
        : '',
      ctx.scenario === 'microseg_convergence'
        ? `近 24h 入站源分布：共 ${ctx.totalPeersCount ?? 0} 个源 IP（高频稳定 ${ctx.highFreqCount ?? 0} 个、低频业务 ${ctx.mediumFreqCount ?? 0} 个、异常来源 ${ctx.anomalousCount ?? 0} 个）`
        : '',
      ctx.highFreqIpsPreview?.length
        ? `高频稳定业务源示例：${ctx.highFreqIpsPreview.slice(0, 6).join('、')}`
        : '',
      ctx.anomalousIpsPreview?.length
        ? `异常探测来源示例：${ctx.anomalousIpsPreview.slice(0, 6).join('、')}`
        : '',
      ctx.linkedVulnsCount
        ? `关联待收敛漏洞：共 ${ctx.linkedVulnsCount} 项（其中关键漏洞 ${ctx.criticalVulnsCount ?? 0} 项）`
        : '',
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

app.post('/api/ai-assistant', async (req, res) => {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    res.status(500).json({
      error: '未检测到 GEMINI_API_KEY 环境变量，请在 Settings > Secrets 面板中配置后重试。',
    });
    return;
  }

  const { messages, context } = req.body as {
    messages?: { role: 'user' | 'assistant'; content: string }[];
    context?: { activeModule?: string; activeSubModule?: string };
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
    const historyTranscript = messages
      .slice(0, -1)
      .slice(-6)
      .map((m) => `${m.role === 'user' ? '分析师' : '澜小弧'}: ${m.content}`)
      .join('\n');

    const systemInstruction = [
      '你是「澜小弧」，AegisXDR 安全运营中心内置的智能安全分析助手。',
      '平台包含以下业务模块：工作台、风险治理、风险发现、资产、对象（网段/域名/端口/分类/负责人/检测规则库）、日志（威胁告警、阻断日志）、事件管理；设置入口在顶栏右侧。',
      '当前内置上下文参考：核心严重事件 INC-2026-089（prod-api-gw-02 疑似 SSRF 读取元数据 169.254.169.254 并拉起 185.220.101.47:2244 反向 SSH 隧道），高危漏洞 CVE-2026-21409 (Ingress-NGINX, CVSS 9.8) 与 CVE-2025-26465 (OpenSSH)。',
      context?.activeModule
        ? `用户当前所在页面：${context.activeModule}${context.activeSubModule ? ` / ${context.activeSubModule}` : ''}。`
        : '',
      '请使用专业、友好、精炼、可落地的中文安全运营语言回答，条理清晰（必要时给出排查命令或处置步骤）。',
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

    res.json({ reply });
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
