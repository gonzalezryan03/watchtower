import type { SourceFile } from 'ts-morph';

export type Severity = 'error' | 'warning' | 'info';

export type RuleCategory = 'supabase' | 'nextjs' | 'general';

export interface RuleResult {
  ruleId: string;
  severity: Severity;
  category: RuleCategory;
  message: string;
  file: string;
  line?: number;
  column?: number;
  fix?: string;
}

export interface Rule {
  id: string;
  name: string;
  description: string;
  severity: Severity;
  category: RuleCategory;
  detect(context: ScanContext): Promise<RuleResult[]>;
}

export interface ScanContext {
  rootDir: string;
  files: string[];
  getFileContent(filePath: string): string;
  getAST(filePath: string): SourceFile;
}

export interface ScanResult {
  results: RuleResult[];
  filesScanned: number;
  rulesRun: number;
  duration: number;
}

export interface WatchtowerConfig {
  rules?: Record<string, 'off' | 'warn' | 'error'>;
  exclude?: string[];
  include?: string[];
}
