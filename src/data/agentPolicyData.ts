export type AgentPolicyAction = '允许' | '阻断';

/** 资产 → 策略列表（Agent 微隔离策略） */
export interface AgentPolicyRow {
  id: string;
  agentId: string;
  hostname: string;
  srcIp: string;
  dstIp: string;
  port: number;
  action: AgentPolicyAction;
  hitCount: number;
  updatedDay: string;
  updatedTime: string;
}

export const AGENT_POLICY_ROWS: AgentPolicyRow[] = [
  {
    id: 'pol-1',
    agentId: 'AGT-8861',
    hostname: 'prod-api-gw-02',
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
    agentId: 'AGT-8861',
    hostname: 'prod-api-gw-02',
    srcIp: '0.0.0.0/0',
    dstIp: '10.24.18.14',
    port: 443,
    action: '阻断',
    hitCount: 36,
    updatedDay: '今天',
    updatedTime: '13:18:04',
  },
  {
    id: 'pol-3',
    agentId: 'AGT-8863',
    hostname: 'db-ledger-primary',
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
    agentId: 'AGT-8863',
    hostname: 'db-ledger-primary',
    srcIp: '0.0.0.0/0',
    dstIp: '10.24.50.8',
    port: 3306,
    action: '阻断',
    hitCount: 7,
    updatedDay: '今天',
    updatedTime: '12:16:41',
  },
  {
    id: 'pol-5',
    agentId: 'AGT-8862',
    hostname: 'k8s-worker-node-03',
    srcIp: '10.48.0.0/16',
    dstIp: '10.48.3.21',
    port: 8443,
    action: '允许',
    hitCount: 412,
    updatedDay: '今天',
    updatedTime: '11:52:09',
  },
  {
    id: 'pol-6',
    agentId: 'AGT-8804',
    hostname: 'FIN-WS-054',
    srcIp: '172.16.8.9',
    dstIp: '172.16.48.84',
    port: 3389,
    action: '阻断',
    hitCount: 3,
    updatedDay: '今天',
    updatedTime: '13:22:17',
  },
];
