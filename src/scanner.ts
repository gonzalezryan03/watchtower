import { glob } from 'glob';
import fs from 'node:fs';
import path from 'node:path';
import { Project, type SourceFile } from 'ts-morph';
import rules from './rules/index.js';
import type {
  Rule,
  RuleResult,
  ScanContext,
  ScanResult,
  Severity,
  WatchtowerConfig,
} from './types.js';

const DEFAULT_INCLUDE = ['**/*.ts', '**/*.tsx', '**/*.js', '**/*.jsx'];
const DEFAULT_EXCLUDE = ['**/node_modules/**', '**/.next/**', '**/dist/**', '**/build/**'];

const SEVERITY_RANK: Record<Severity, number> = {
  error: 2,
  warning: 1,
  info: 0,
};

function resolveSeverity(
  rule: Rule,
  config: WatchtowerConfig | undefined
): Severity | null {
  const override = config?.rules?.[rule.id];
  if (override === 'off') return null;
  if (override === 'warn') return 'warning';
  if (override === 'error') return 'error';
  return rule.severity;
}

export async function scan(
  rootDir: string,
  config?: WatchtowerConfig
): Promise<ScanResult> {
  const startTime = performance.now();
  const absRoot = path.resolve(rootDir);

  const includePatterns = config?.include ?? DEFAULT_INCLUDE;
  const excludePatterns = [...DEFAULT_EXCLUDE, ...(config?.exclude ?? [])];

  // Find all matching files
  const files: string[] = [];
  for (const pattern of includePatterns) {
    const matched = await glob(pattern, {
      cwd: absRoot,
      absolute: true,
      ignore: excludePatterns,
      nodir: true,
    });
    for (const f of matched) {
      if (!files.includes(f)) {
        files.push(f);
      }
    }
  }
  files.sort();

  // File content cache
  const contentCache = new Map<string, string>();
  function getFileContent(filePath: string): string {
    const cached = contentCache.get(filePath);
    if (cached !== undefined) return cached;
    const content = fs.readFileSync(filePath, 'utf-8');
    contentCache.set(filePath, content);
    return content;
  }

  // ts-morph project and AST cache
  const project = new Project({
    compilerOptions: {
      allowJs: true,
      noEmit: true,
    },
    skipAddingFilesFromTsConfig: true,
  });
  const astCache = new Map<string, SourceFile>();

  function getAST(filePath: string): SourceFile {
    const cached = astCache.get(filePath);
    if (cached) return cached;
    const content = getFileContent(filePath);
    const sourceFile = project.createSourceFile(filePath, content, {
      overwrite: true,
    });
    astCache.set(filePath, sourceFile);
    return sourceFile;
  }

  const context: ScanContext = {
    rootDir: absRoot,
    files,
    getFileContent,
    getAST,
  };

  // Run rules, respecting config overrides
  const allResults: RuleResult[] = [];
  let rulesRun = 0;

  for (const rule of rules) {
    const severity = resolveSeverity(rule, config);
    if (severity === null) continue;

    rulesRun++;
    const ruleResults = await rule.detect(context);

    // Apply severity override to results
    for (const result of ruleResults) {
      allResults.push({
        ...result,
        severity,
      });
    }
  }

  // Sort results: errors first, then warnings, then info
  allResults.sort((a, b) => {
    const severityDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (severityDiff !== 0) return severityDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    return (a.line ?? 0) - (b.line ?? 0);
  });

  const duration = performance.now() - startTime;

  return {
    results: allResults,
    filesScanned: files.length,
    rulesRun,
    duration,
  };
}
