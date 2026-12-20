export interface IpValidationResult {
  valid: boolean;
  type?: 'IPv4' | 'IPv4 CIDR' | 'IPv6' | 'IPv6 CIDR' | 'JA3 Hash';
  message?: string;
}

export function validateIpAddress(input: string): IpValidationResult {
  const trimmed = (input || '').trim();
  if (!trimmed) {
    return { valid: false, message: 'IP address or JA3 hash is required.' };
  }

  // Check for 32-character hex JA3 hash
  if (/^[0-9a-fA-F]{32}$/.test(trimmed)) {
    return { valid: true, type: 'JA3 Hash' };
  }

  if (!/^[0-9a-fA-F.:/]+$/.test(trimmed)) {
    return {
      valid: false,
      message: 'Contains invalid characters. Enter a valid IPv4, IPv6, CIDR, or 32-char JA3 hash.',
    };
  }

  // IPv4 / IPv4 CIDR
  if (trimmed.includes('.')) {
    if (trimmed.includes(':')) {
      return { valid: false, message: 'Invalid format: cannot mix IPv4 dots and IPv6 colons.' };
    }
    const parts = trimmed.split('/');
    if (parts.length > 2) return { valid: false, message: 'Invalid CIDR notation.' };
    const [ipPart, cidrPart] = parts;
    const octets = ipPart.split('.');
    if (octets.length !== 4) {
      return { valid: false, message: 'IPv4 must have 4 octets separated by dots (e.g. 185.220.101.5).' };
    }

    for (let i = 0; i < octets.length; i++) {
      const octet = octets[i];
      if (!octet || !/^\d+$/.test(octet)) {
        return { valid: false, message: `Octet ${i + 1} must be numeric.` };
      }
      const num = parseInt(octet, 10);
      if (num < 0 || num > 255) {
        return { valid: false, message: `Octet ${i + 1} (${octet}) must be between 0 and 255.` };
      }
      if (octet.length > 1 && octet.startsWith('0')) {
        return { valid: false, message: `Octet ${i + 1} cannot have leading zeros.` };
      }
    }

    if (cidrPart !== undefined) {
      if (!cidrPart || !/^\d+$/.test(cidrPart)) return { valid: false, message: 'CIDR mask must be numeric.' };
      const cidrNum = parseInt(cidrPart, 10);
      if (cidrNum < 0 || cidrNum > 32) return { valid: false, message: 'IPv4 CIDR must be between /0 and /32.' };
      return { valid: true, type: 'IPv4 CIDR' };
    }
    return { valid: true, type: 'IPv4' };
  }

  // IPv6 / IPv6 CIDR
  if (trimmed.includes(':')) {
    const parts = trimmed.split('/');
    if (parts.length > 2) return { valid: false, message: 'Invalid CIDR notation.' };
    const [ipPart, cidrPart] = parts;
    if (ipPart.includes(':::')) return { valid: false, message: 'Cannot have more than two consecutive colons.' };

    if (cidrPart !== undefined) {
      const c = parseInt(cidrPart, 10);
      if (isNaN(c) || c < 0 || c > 128) return { valid: false, message: 'IPv6 CIDR mask must be /0 to /128.' };
      return { valid: true, type: 'IPv6 CIDR' };
    }
    return { valid: true, type: 'IPv6' };
  }

  return { valid: false, message: 'Invalid format. Enter IPv4, IPv6, CIDR, or JA3 hash.' };
}

export const TIER: Record<number, [string, string, string]> = {
  3: ['T3', 'bg-crit/15 dark:bg-crit/20 text-crit dark:text-crit border border-crit/30 dark:border-crit/45', 'Confirmed AI Agent'],
  2: ['T2', 'bg-warn/15 dark:bg-warn/20 text-warn dark:text-warn border border-warn/30 dark:border-warn/45', 'Probable AI'],
  1: ['T1', 'bg-info/15 dark:bg-info/20 text-info dark:text-info border border-info/30 dark:border-info/45', 'Automated Bot / Scanner'],
  0: ['T0', 'bg-ok/15 dark:bg-ok/20 text-ok dark:text-ok border border-ok/30 dark:border-ok/45', 'Human / Baseline'],
};

export const formatDuration = (seconds: number) => {
  if (seconds < 60) return `${Math.round(seconds)}s`;
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  if (m < 60) return `${m}m ${s}s`;
  const h = Math.floor(m / 60);
  const remM = m % 60;
  return `${h}h ${remM}m`;
};

export const fmtDT = (ts?: number | null) =>
  ts ? new Date(ts * 1000).toLocaleString([], { dateStyle: 'short', timeStyle: 'short' }) : '—';

export const fmtTimeOnly = (ts?: number | null) =>
  ts ? new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '—';
