export type AgentPolicyAction = '允许' | '拒绝';
export type AgentPolicyDirection = '入站' | '出站';
export type AgentPolicyProtocol = 'TCP' | 'UDP' | 'ICMP' | '任意';

/** 资产 → 策略列表（Agent 微隔离策略） */
export interface AgentPolicyRow {
  id: string;
  ruleId: string;
  agentId: string;
  hostname: string;
  direction: AgentPolicyDirection;
  protocol: AgentPolicyProtocol;
  srcIp: string;
  dstIp: string;
  /** 目的端口；ICMP / 任意协议可为 0，展示为「-」 */
  port: number;
  action: AgentPolicyAction;
  hitCount: number;
  updatedDay: string;
  updatedTime: string;
}

export const AGENT_POLICY_ROWS: AgentPolicyRow[] = [
  {
    id: 'pol-1',
    ruleId: 'RULE-10021',
    agentId: 'AGT-8861',
    hostname: 'prod-api-gw-02',
    direction: '入站',
    protocol: 'TCP',
    srcIp: '10.24.0.0/16',
    dstIp: '10.24.18.14',
    port: 443,
    action: '允许',
    hitCount: 1284,
    updatedDay: '今天',
    updatedTime: '13:18:04',
  },
  {
    id: 'pol-2',
    ruleId: 'RULE-10022',
    agentId: 'AGT-8861',
    hostname: 'prod-api-gw-02',
    direction: '入站',
    protocol: 'TCP',
    srcIp: '0.0.0.0/0',
    dstIp: '10.24.18.14',
    port: 443,
    action: '拒绝',
    hitCount: 36,
    updatedDay: '今天',
    updatedTime: '13:18:04',
  },
  {
    id: 'pol-3',
    ruleId: 'RULE-10041',
    agentId: 'AGT-8863',
    hostname: 'db-ledger-primary',
    direction: '入站',
    protocol: 'TCP',
    srcIp: '10.24.18.14',
    dstIp: '10.24.50.8',
    port: 3306,
    action: '允许',
    hitCount: 868,
    updatedDay: '今天',
    updatedTime: '12:16:41',
  },
  {
    id: 'pol-4',
    ruleId: 'RULE-10042',
    agentId: 'AGT-8863',
    hostname: 'db-ledger-primary',
    direction: '入站',
    protocol: 'TCP',
    srcIp: '0.0.0.0/0',
    dstIp: '10.24.50.8',
    port: 3306,
    action: '拒绝',
    hitCount: 7,
    updatedDay: '今天',
    updatedTime: '12:16:41',
  },
  {
    id: 'pol-5',
    ruleId: 'RULE-10055',
    agentId: 'AGT-8862',
    hostname: 'k8s-worker-node-03',
    direction: '出站',
    protocol: 'TCP',
    srcIp: '10.48.3.21',
    dstIp: '10.48.0.0/16',
    port: 8443,
    action: '允许',
    hitCount: 412,
    updatedDay: '今天',
    updatedTime: '11:52:09',
  },
  {
    id: 'pol-6',
    ruleId: 'RULE-10068',
    agentId: 'AGT-8804',
    hostname: 'FIN-WS-054',
    direction: '出站',
    protocol: 'TCP',
    srcIp: '172.16.8.9',
    dstIp: '172.16.48.84',
    port: 3389,
    action: '拒绝',
    hitCount: 3,
    updatedDay: '今天',
    updatedTime: '13:22:17',
  },
  {
    id: 'pol-7',
    ruleId: 'RULE-10073',
    agentId: 'AGT-8862',
    hostname: 'k8s-worker-node-03',
    direction: '入站',
    protocol: 'UDP',
    srcIp: '10.48.0.0/16',
    dstIp: '10.48.3.21',
    port: 53,
    action: '允许',
    hitCount: 2156,
    updatedDay: '今天',
    updatedTime: '10:41:22',
  },
  {
    id: 'pol-8',
    ruleId: 'RULE-10081',
    agentId: 'AGT-8861',
    hostname: 'prod-api-gw-02',
    direction: '入站',
    protocol: 'ICMP',
    srcIp: '10.24.0.0/16',
    dstIp: '10.24.18.14',
    port: 0,
    action: '允许',
    hitCount: 94,
    updatedDay: '昨天',
    updatedTime: '18:05:33',
  },
  {
    id: 'pol-9',
    ruleId: 'RULE-10090',
    agentId: 'AGT-8804',
    hostname: 'FIN-WS-054',
    direction: '出站',
    protocol: '任意',
    srcIp: '172.16.8.9',
    dstIp: '0.0.0.0/0',
    port: 0,
    action: '拒绝',
    hitCount: 12,
    updatedDay: '昨天',
    updatedTime: '16:28:11',
  },
];
