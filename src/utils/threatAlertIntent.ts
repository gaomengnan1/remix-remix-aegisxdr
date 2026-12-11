export type ThreatAlertTimeRange = 'today' | '24h' | '7d' | '30d';

export interface ThreatAlertRowFocus {
  /** 威胁告警表格行 id，与 UnifiedAlertRow.id 一致 */
  alertRowId: string;
  srcIp: string;
  dstIp: string;
  dstPort: number;
}

let pendingTimeRange: ThreatAlertTimeRange | null = null;
let pendingRow: ThreatAlertRowFocus | null = null;

export function requestThreatAlerts(timeRange: ThreatAlertTimeRange) {
  pendingTimeRange = timeRange;
}

export function requestThreatAlertFromBlock(row: ThreatAlertRowFocus) {
  pendingTimeRange = 'today';
  pendingRow = row;
}

export function peekThreatAlertTimeRange(): ThreatAlertTimeRange | null {
  return pendingTimeRange;
}

export function peekThreatAlertRowFocus(): ThreatAlertRowFocus | null {
  return pendingRow;
}

export function clearThreatAlertTimeRange() {
  pendingTimeRange = null;
}

export function clearThreatAlertRowFocus() {
  pendingRow = null;
}
