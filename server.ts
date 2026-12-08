import 'dotenv/config';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { GoogleGenAI } from '@google/genai';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;

app.use(express.json({ limit: '1mb' }));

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
