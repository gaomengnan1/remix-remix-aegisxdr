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

interface DispositionRequestContext {
  scenario: 'exploit' | 'scan' | 'block_log';
  srcIp: string;
  srcPort?: number;
  srcHost?: string;
  srcHasAgent?: boolean;
  dstIp?: string;
  dstPort?: number;
  dstHost?: string;
  vulnName?: string;
  cve?: string;
  severity?: string;
  ruleId?: string;
  ruleName?: string;
  ruleAction?: string;
  blockResult?: string;
  hitCount?: number;
  payloadSnippet?: string;
  targetSummary?: string;
  scanMode?: string;
  policyName?: string;
  blockAction?: string;
  blockReason?: string;
  sensor?: string;
  destinationsCount?: number;
  destinationsPreview?: string[];
  whitelisted?: boolean;
}

interface BackendRuleAdvice {
  ruleId: string;
  ruleName: string;
  priority: 'P0 紧急' | 'P1 高优' | 'P2 常规';
  recommendedActionId: string;
  recommendedActionLabel: string;
  matchedConditions: string[];
  steps: string[];
  autoPolicyPreview: string;
}

function isPrivateIp(ip: string): boolean {
  return (
    ip.startsWith('10.') ||
    ip.startsWith('192.168.') ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(ip)
  );
}

function evaluateBackendDispositionRule(ctx: DispositionRequestContext): BackendRuleAdvice {
  const internalSrc = isPrivateIp(ctx.srcIp || '');

  if (ctx.scenario === 'exploit') {
    if (ctx.srcHasAgent) {
      return {
        ruleId: 'PLAYBOOK-EXP-01',
        ruleName: '内网已装 Agent 源漏洞利用精准收敛规则',
        priority: ctx.severity === 'critical' ? 'P0 紧急' : 'P1 高优',
        recommendedActionId: 'agent_microseg',
        recommendedActionLabel: 'Agent 端口收敛',
        matchedConditions: [
          `源主机 ${ctx.srcIp}（${ctx.srcHost || '内网主机'}）已部署在线 Agent`,
          `命中漏洞利用特征：${ctx.cve || ctx.vulnName || '高危利用行为'}`,
          `攻击源端口 :${ctx.srcPort ?? '-'} 指向目的 ${ctx.dstIp ?? '-'}:${ctx.dstPort ?? '-'}`,
        ],
        steps: [
          `优先对源主机 ${ctx.srcIp}:${ctx.srcPort ?? '-'} 下发 Agent 微隔离收敛策略，精准阻断外联利用通道且不影响源主机正常管理端口`,
          `同步核查源主机（${ctx.srcHost || ctx.srcIp}）对应进程与发起账号，排查是否已失陷或被横向利用`,
          `确认受害资产 ${ctx.dstHost || ctx.dstIp || '-'} 是否存在异常落盘文件或反弹 Shell`,
        ],
        autoPolicyPreview: `AGENT_MICROSEG DENY SRC=${ctx.srcIp}:${ctx.srcPort ?? 'any'} -> DST=${ctx.dstIp ?? 'any'}:${ctx.dstPort ?? 'any'}`,
      };
    }

    if (ctx.blockResult === '仅告警' || ctx.blockResult === '阻断失败') {
      return {
        ruleId: 'PLAYBOOK-EXP-02',
        ruleName: '外网未阻断高危漏洞利用旁路封禁规则',
        priority: 'P0 紧急',
        recommendedActionId: 'bypass_ban_src',
        recommendedActionLabel: '封禁源 IP',
        matchedConditions: [
          `攻击源 ${ctx.srcIp} 为${internalSrc ? '未装 Agent 内网节点' : '外部公网源'}，无法执行源侧 Agent 收敛`,
          `当前规则动作「${ctx.ruleAction || 'ALERT'}」执行结果为「${ctx.blockResult}」，攻击流量尚未拦截`,
          `目标资产 ${ctx.dstIp ?? '-'}:${ctx.dstPort ?? '-'} 存在被持续利用风险`,
        ],
        steps: [
          `立即通过旁路设备下发「封禁源 IP」策略（Drop ${ctx.srcIp}），并自动写入自定义规则台账`,
          `若核实目标 ${ctx.dstHost || ctx.dstIp || '-'} 已有异常外联或后门进程，追加执行「隔离受害主机」`,
          `在 WAF/IPS 侧将检测规则 ${ctx.ruleId || ''} 动作升级为阻断，并安排漏洞补丁修复`,
        ],
        autoPolicyPreview: `BYPASS_CUSTOM_RULE ACTION=BLOCK SRC=${ctx.srcIp} -> DST=any (关联 ${ctx.cve || ctx.ruleId || 'EXP'})`,
      };
    }

    return {
      ruleId: 'PLAYBOOK-EXP-03',
      ruleName: '高危漏洞利用源封禁与受害主机复核规则',
      priority: 'P1 高优',
      recommendedActionId: 'bypass_ban_src',
      recommendedActionLabel: '封禁源 IP',
      matchedConditions: [
        `攻击源 ${ctx.srcIp} 未安装 Agent，旁路检测已触发 ${ctx.cve || ctx.vulnName || '漏洞利用'}`,
        `当前拦截结果：${ctx.blockResult || '阻断成功'}，建议固化长效封禁策略防绕过重试`,
      ],
      steps: [
        `执行「封禁源 IP」写入自定义封禁规则，彻底切断 ${ctx.srcIp} 的后续探测与二次利用`,
        `核查受害目的主机 ${ctx.dstHost || ctx.dstIp || '-'} 业务日志，确认无历史成功利用痕迹`,
        `如发现异常横向行为，可补充触发「隔离受害主机」进行全量断网遏制`,
      ],
      autoPolicyPreview: `BYPASS_CUSTOM_RULE ACTION=BLOCK SRC=${ctx.srcIp} -> DST=any`,
    };
  }

  if (ctx.scenario === 'scan') {
    if (ctx.srcHasAgent) {
      return {
        ruleId: 'PLAYBOOK-SCAN-01',
        ruleName: '内网已装 Agent 主机异常扫描源端口收敛规则',
        priority: 'P1 高优',
        recommendedActionId: 'agent_converge',
        recommendedActionLabel: 'Agent 端口收敛',
        matchedConditions: [
          `扫描源 ${ctx.srcIp}（${ctx.srcHost || '内网主机'}）已安装在线 Agent`,
          `探测特征：${ctx.scanMode || ctx.ruleName || '端口扫描'}，累计命中 ${ctx.hitCount ?? 1} 次`,
          `若为非授权扫描，优先通过源侧端口收敛阻断内网横向扩散`,
        ],
        steps: [
          `勾选关联源端口执行「Agent 端口收敛」，在不中断主机运维连接的前提下遏制扫描外联`,
          `若核实 ${ctx.srcIp} 属于内部合法漏扫器/CMDB 拨测节点，可改选「加入白名单」避免误报`,
          `上机核查发起扫描的 PID 与计划任务，确认非恶意工具驻留`,
        ],
        autoPolicyPreview: `AGENT_MICROSEG CONVERGE SRC=${ctx.srcIp}:${ctx.srcPort ?? 'selected'} ACTION=DENY_SCAN`,
      };
    }

    if (internalSrc && (ctx.srcHost?.includes('scanner') || ctx.srcHost?.includes('audit'))) {
      return {
        ruleId: 'PLAYBOOK-SCAN-03',
        ruleName: '内网疑似安全巡检/漏扫源加白核验规则',
        priority: 'P2 常规',
        recommendedActionId: 'whitelist_src',
        recommendedActionLabel: '加入白名单',
        matchedConditions: [
          `扫描源 ${ctx.srcIp} 属于内网地址且主机标识为 ${ctx.srcHost}`,
          `源主机未部署 Agent，疑似授权安全扫描或资产巡检节点`,
        ],
        steps: [
          `向安全运维/资产负责人确认 ${ctx.srcIp} 是否在变更窗口或授权扫描清单内`,
          `确认可信后选择「加入白名单」并填写白名单备注，消除重复扫描告警`,
          `若未经授权，立即切换为「封禁源 IP」阻断内网探测流量`,
        ],
        autoPolicyPreview: `SCAN_WHITELIST ADD SRC=${ctx.srcIp} NOTE="内网授权扫描核验"`,
      };
    }

    return {
      ruleId: 'PLAYBOOK-SCAN-02',
      ruleName: '外部/未管扫描源旁路 Drop 封禁规则',
      priority: (ctx.hitCount ?? 0) >= 5 ? 'P1 高优' : 'P2 常规',
      recommendedActionId: 'ban_src_ip',
      recommendedActionLabel: '封禁源 IP',
      matchedConditions: [
        `扫描源 ${ctx.srcIp} 未安装 Agent，不支持源侧 Agent 端口收敛`,
        `已触发「${ctx.ruleName || '扫描探测'}」（累计 ${ctx.hitCount ?? 1} 次，波及 ${ctx.targetSummary || '多个端口'}）`,
      ],
      steps: [
        `执行「封禁源 IP」下发旁路 Drop 自定义规则，快速阻断持续资产测绘与端口嗅探`,
        `核查被扫高危端口是否已通过微隔离收敛，避免后续针对性漏洞利用`,
      ],
      autoPolicyPreview: `BYPASS_CUSTOM_RULE ACTION=BLOCK SRC=${ctx.srcIp} -> DST=any (防扫描封禁)`,
    };
  }

  // scenario === 'block_log'
  if (ctx.whitelisted) {
    return {
      ruleId: 'PLAYBOOK-BLK-03',
      ruleName: '已加白源策略阻断复核规则',
      priority: 'P2 常规',
      recommendedActionId: 'keep_block',
      recommendedActionLabel: '核查策略优先级',
      matchedConditions: [
        `源 IP ${ctx.srcIp} 已在防扫描白名单中，但仍命中策略「${ctx.policyName || '阻断策略'}」`,
        `执行动作：${ctx.blockAction || '阻断'} · 探针：${ctx.sensor || 'NDR'}`,
      ],
      steps: [
        `核对上方 2.5D 出站访问关系图谱，确认访问目的 ${ctx.dstIp ?? '-'}:${ctx.dstPort ?? '-'} 是否属于授权业务端口`,
        `若属业务误拦，前往「策略列表」微调策略顺序或补充精细五元组放行规则`,
      ],
      autoPolicyPreview: `POLICY_AUDIT SRC=${ctx.srcIp} POLICY="${ctx.policyName || '-'}" STATUS=WHITELISTED`,
    };
  }

  if (ctx.blockAction === '隔离' || (ctx.destinationsCount ?? 0) >= 4) {
    return {
      ruleId: 'PLAYBOOK-BLK-01',
      ruleName: '高频外联/隔离级阻断维持拦截规则',
      priority: 'P0 紧急',
      recommendedActionId: 'keep_block',
      recommendedActionLabel: '维持阻断并溯源',
      matchedConditions: [
        `触发高危动作「${ctx.blockAction || '阻断'}」，原因：${ctx.blockReason || '策略命中'}`,
        `该源 ${ctx.srcIp} 近期关联 ${ctx.destinationsCount ?? 1} 个出站目的，疑似异常外联或横向渗透`,
        `不建议直接加白，须先排查源主机进程`,
      ],
      steps: [
        `保持当前策略阻断/隔离状态，严禁在未核实前对 ${ctx.srcIp} 执行加白放行`,
        `结合访问关系图谱逐一核查全部 ${ctx.destinationsCount ?? 1} 个外联目的 IP 与端口的业务归属`,
        `登录 ${ctx.sensor === 'AGENT' ? '主机 Agent 终端' : '源主机'} 排查异常连接进程并转入事件处置`,
      ],
      autoPolicyPreview: `ENFORCE_KEEP_BLOCK SRC=${ctx.srcIp} DST=${ctx.dstIp ?? '-'}:${ctx.dstPort ?? '-'}`,
    };
  }

  return {
    ruleId: 'PLAYBOOK-BLK-02',
    ruleName: '常规策略阻断外联核验与按需加白规则',
    priority: 'P2 常规',
    recommendedActionId: 'review_whitelist',
    recommendedActionLabel: '核验后按需加白',
    matchedConditions: [
      `源 IP ${ctx.srcIp} 命中策略「${ctx.policyName || '访问控制策略'}」（${ctx.sensor || 'AGENT'}）`,
      `出站目的数量较少（${ctx.destinationsCount ?? 1} 个），需结合目的业务属性判别误报或越权访问`,
    ],
    steps: [
      `核查上方 2.5D 出站访问关系图谱与目的列表，确认 ${ctx.dstIp ?? '-'}:${ctx.dstPort ?? '-'} 是否为合法业务依赖`,
      `如确认属正常业务被误拦，可在当前弹窗底部一键将 ${ctx.srcIp} 加入白名单或在策略中放行对应五元组`,
      `如属越权访问，保持阻断并通知资产负责人整改调用链路`,
    ],
    autoPolicyPreview: `POLICY_REVIEW SRC=${ctx.srcIp} -> DST=${ctx.dstIp ?? '-'}:${ctx.dstPort ?? '-'}`,
  };
}

app.post('/api/disposition/rule-advice', (req, res) => {
  const ctx = req.body as DispositionRequestContext;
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

  const ctx = req.body as DispositionRequestContext;
  if (!ctx || !ctx.scenario || !ctx.srcIp) {
    res.status(400).json({ error: '缺少必要的告警或阻断上下文参数。' });
    return;
  }

  const ruleAdvice = evaluateBackendDispositionRule(ctx);

  const allowedActionsByScenario: Record<DispositionRequestContext['scenario'], string> = {
    exploit:
      ctx.srcHasAgent
        ? 'agent_microseg（Agent 端口收敛，针对源 IP+源端口）、bypass_ban_src（封禁源 IP）、bypass_isolate_dst（隔离受害主机）'
        : 'bypass_ban_src（封禁源 IP）、bypass_isolate_dst（隔离受害主机）（注：源主机未安装 Agent，不可推荐 agent_microseg）',
    scan:
      ctx.srcHasAgent
        ? 'agent_converge（Agent 端口收敛，针对源 IP+源端口）、ban_src_ip（封禁源 IP）、whitelist_src（加入白名单）'
        : 'ban_src_ip（封禁源 IP）、whitelist_src（加入白名单）（注：源主机未安装 Agent，不可推荐 agent_converge）',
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
      '注意：Agent 端口收敛始终作用于「攻击源 IP + 源端口」，仅当源主机已安装 Agent 时才可执行。',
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
      .map((m) => `${m.role === 'user' ? '分析师' : 'Aegis AI'}: ${m.content}`)
      .join('\n');

    const systemInstruction = [
      '你是 AegisXDR 安全运营中心内置的智能安全分析助手。',
      '平台包含以下业务模块：工作台、风险治理、风险发现、资产、对象（网段/域名/端口/分类/负责人/检测规则库）、日志（威胁告警、阻断日志）、事件管理；设置入口在顶栏右侧。',
      '当前内置上下文参考：核心严重事件 INC-2026-089（prod-api-gw-02 疑似 SSRF 读取元数据 169.254.169.254 并拉起 185.220.101.47:2244 反向 SSH 隧道），高危漏洞 CVE-2026-21409 (Ingress-NGINX, CVSS 9.8) 与 CVE-2025-26465 (OpenSSH)。',
      context?.activeModule
        ? `用户当前所在页面：${context.activeModule}${context.activeSubModule ? ` / ${context.activeSubModule}` : ''}。`
        : '',
      '请使用专业、精炼、可落地的中文安全运营语言回答，条理清晰（必要时给出排查命令或处置步骤）。',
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
