import type { ScanResult } from '../types.js';

export function jsonReport(scanResult: ScanResult): string {
  return JSON.stringify(scanResult, null, 2);
}
