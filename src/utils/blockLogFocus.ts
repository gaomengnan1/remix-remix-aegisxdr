import { LiveBlockRecord, POLICY_BLOCK_LOGS, PolicyBlockLog } from '../data/workbenchData';

export interface BlockLogFocus {
  log: PolicyBlockLog;
}

let pending: BlockLogFocus | null = null;

export function requestBlockLogFocus(focus: BlockLogFocus) {
  pending = focus;
}

export function peekBlockLogFocus(): BlockLogFocus | null {
  return pending;
}

export function clearBlockLogFocus() {
  pending = null;
}

export function resolveLiveBlockLog(row: LiveBlockRecord): PolicyBlockLog {
  const byTime = POLICY_BLOCK_LOGS.find(
    (log) => log.time.endsWith(` ${row.blockedAt}`) || log.time.endsWith(row.blockedAt)
  );
  if (byTime) return byTime;

  const byFlow = POLICY_BLOCK_LOGS.find((log) => {
    const samePort = log.dstPort === row.dstPort;
    const forward = log.srcIp === row.srcIp && log.dstIp === row.dstIp;
    const reverse = log.srcIp === row.dstIp && log.dstIp === row.srcIp;
    return samePort && (forward || reverse);
  });
  if (byFlow) return byFlow;

  const today = new Date().toISOString().slice(0, 10);
  return {
    id: row.id,
    time: `${today} ${row.blockedAt}`,
    policyName: row.reason,
    action: '阻断',
    srcIp: row.srcIp,
    dstIp: row.dstIp,
    dstPort: row.dstPort,
    reason: `${row.protocol} · ${row.reason}`,
    sensor: 'NDR',
  };
}
