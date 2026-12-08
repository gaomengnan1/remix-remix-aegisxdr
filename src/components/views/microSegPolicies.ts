import type { ConvergenceMethod } from './MicroSegmentationDrawer';

export interface MicroSegPolicyInput {
  assetId: string;
  portId: string;
  sourceIp: string;
  destinationPort: number;
  protocol: string;
  action: 'allow' | 'deny';
  direction: 'inbound';
}

export interface MicroSegPolicy extends MicroSegPolicyInput {
  id: string;
  method?: ConvergenceMethod;
}

export interface MicroSegDispatch {
  method: ConvergenceMethod;
  selectedPeerIdsByPort: Record<string, string[]>;
  customCidrs: string[];
  whitelistSummary: string[];
  policies: MicroSegPolicyInput[];
}

export function normalizePolicySource(value: string): string | null {
  const source = value.trim().toLowerCase();
  if (source === 'all') return source;

  const parts = source.split('/');
  const [address, prefix] = parts;
  if (!address || parts.length > 2) return null;

  const isIpv6 = address.includes(':');
  let normalizedAddress = address;
  if (isIpv6) {
    if (!/^[a-f0-9:.]+$/.test(address)) return null;
    try {
      normalizedAddress = new URL(`http://[${address}]/`).hostname.slice(1, -1);
    } catch {
      return null;
    }
  } else {
    const octets = address.split('.');
    if (octets.length !== 4 || octets.some((octet) => !/^(0|[1-9][0-9]{0,2})$/.test(octet) || Number(octet) > 255)) {
      return null;
    }
  }

  if (prefix === undefined) return normalizedAddress;
  if (!/^\d{1,3}$/.test(prefix)) return null;
  const length = Number(prefix);
  const maxLength = isIpv6 ? 128 : 32;
  if (length > maxLength) return null;
  return length === maxLength ? normalizedAddress : `${normalizedAddress}/${length}`;
}

export function microSegPolicyKey(policy: MicroSegPolicyInput): string {
  return JSON.stringify([
    policy.assetId,
    policy.portId,
    normalizePolicySource(policy.sourceIp) ?? policy.sourceIp,
    policy.direction,
    policy.action,
  ]);
}
