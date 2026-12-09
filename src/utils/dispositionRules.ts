export interface DispositionAdviceContext {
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

export interface BackendRuleAdvice {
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

export function evaluateBackendDispositionRule(
  ctx: DispositionAdviceContext
): BackendRuleAdvice {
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
    if (internalSrc && (ctx.srcHost?.includes('scanner') || ctx.srcHost?.includes('audit'))) {
      return {
        ruleId: 'PLAYBOOK-SCAN-03',
        ruleName: '内网疑似安全巡检/漏扫源加白核验规则',
        priority: 'P2 常规',
        recommendedActionId: 'whitelist_src',
        recommendedActionLabel: '加入白名单',
        matchedConditions: [
          `扫描源 ${ctx.srcIp} 属于内网地址且主机标识为 ${ctx.srcHost}`,
          `按源 IP 聚合命中 ${ctx.hitCount ?? 1} 次（${ctx.targetSummary || '多端口探测'}），疑似授权安全扫描或资产巡检节点`,
        ],
        steps: [
          `向安全运维/资产负责人确认 ${ctx.srcIp} 是否在变更窗口或授权扫描清单内`,
          `确认可信后选择「加入白名单」并填写白名单备注，消除重复扫描告警`,
          `若未经授权，立即切换为「封禁源 IP」阻断内网探测流量`,
        ],
        autoPolicyPreview: `SCAN_WHITELIST ADD SRC=${ctx.srcIp} NOTE="内网授权扫描核验"`,
      };
    }

    if (internalSrc) {
      return {
        ruleId: 'PLAYBOOK-SCAN-01',
        ruleName: '内网聚合扫描源旁路封禁与主机排查规则',
        priority: (ctx.hitCount ?? 0) >= 5 ? 'P1 高优' : 'P2 常规',
        recommendedActionId: 'ban_src_ip',
        recommendedActionLabel: '封禁源 IP',
        matchedConditions: [
          `扫描源 ${ctx.srcIp}（${ctx.srcHost || '内网主机'}）触发${ctx.scanMode || '扫描探测'}，按源 IP 聚合累计 ${ctx.hitCount ?? 1} 次（波及 ${ctx.targetSummary || '多个端口'}）`,
          `聚合扫描涉及多源随机端口，不适用单端口 Agent 收敛，应直接按源 IP 维度封禁或核验加白`,
        ],
        steps: [
          `若确认非授权探测，执行「封禁源 IP」下发旁路 Drop 自定义规则，快速阻断内网横向测绘`,
          `若核实 ${ctx.srcIp} 属于内部合法漏扫器/CMDB 拨测节点，改选「加入白名单」避免误报`,
          ctx.srcHasAgent
            ? `该内网主机已安装 Agent，同步上机排查发起扫描的异常进程 PID 与计划任务`
            : `联系资产负责人核查源主机是否存在恶意扫描工具驻留`,
        ],
        autoPolicyPreview: `BYPASS_CUSTOM_RULE ACTION=BLOCK SRC=${ctx.srcIp} -> DST=any (内网防扫描封禁)`,
      };
    }

    return {
      ruleId: 'PLAYBOOK-SCAN-02',
      ruleName: '外部扫描源旁路 Drop 封禁规则',
      priority: (ctx.hitCount ?? 0) >= 5 ? 'P1 高优' : 'P2 常规',
      recommendedActionId: 'ban_src_ip',
      recommendedActionLabel: '封禁源 IP',
      matchedConditions: [
        `外部扫描源 ${ctx.srcIp} 触发「${ctx.ruleName || '扫描探测'}」（按源 IP 聚合累计 ${ctx.hitCount ?? 1} 次，波及 ${ctx.targetSummary || '多个端口'}）`,
        `聚合扫描属于多端口探测行为，建议按源 IP 维度直接执行旁路封禁`,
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
