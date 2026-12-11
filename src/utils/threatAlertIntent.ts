export type ThreatAlertTimeRange = 'today' | '24h' | '7d' | '30d';
export type ThreatAlertStatusFilter = 'all' | 'pending' | 'done' | 'ignored';

export interface ThreatAlertRowFocus {
  /** 威胁告警表格行 id，与 UnifiedAlertRow.id 一致 */
  alertRowId: string;
  srcIp: string;
  dstIp: string;
  dstPort: number;
}

let pendingTimeRange: ThreatAlertTimeRange | null = null;
let pendingRow: ThreatAlertRowFocus | null = null;
let pendingStatusFilter: ThreatAlertStatusFilter | null = null;

export function requestThreatAlerts(timeRange: ThreatAlertTimeRange) {
  pendingTimeRange = timeRange;
}

export function requestThreatAlertsByStatus(
  status: ThreatAlertStatusFilter,
  timeRange: ThreatAlertTimeRange = '30d',
) {
  pendingStatusFilter = status;
  pendingTimeRange = timeRange;
  pendingRow = null;
}

export function requestThreatAlertFromBlock(row: ThreatAlertRowFocus) {
  pendingTimeRange = 'today';
  pendingStatusFilter = 'all';
  pendingRow = row;
}

export function peekThreatAlertTimeRange(): ThreatAlertTimeRange | null {
  return pendingTimeRange;
}

export function peekThreatAlertStatusFilter(): ThreatAlertStatusFilter | null {
  return pendingStatusFilter;
}

export function peekThreatAlertRowFocus(): ThreatAlertRowFocus | null {
  return pendingRow;
}

export function clearThreatAlertTimeRange() {
  pendingTimeRange = null;
}

export function clearThreatAlertStatusFilter() {
  pendingStatusFilter = null;
}

export function clearThreatAlertRowFocus() {
  pendingRow = null;
}
