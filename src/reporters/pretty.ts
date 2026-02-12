import chalk from 'chalk';
import path from 'node:path';
import type { RuleResult, ScanResult, Severity } from '../types.js';

const SEVERITY_COLORS: Record<Severity, typeof chalk.red> = {
  error: chalk.red,
  warning: chalk.yellow,
  info: chalk.blue,
};

const SEVERITY_ICONS: Record<Severity, string> = {
  error: chalk.red('✖'),
  warning: chalk.yellow('⚠'),
  info: chalk.blue('ℹ'),
};

function groupByFile(results: RuleResult[]): Map<string, RuleResult[]> {
  const grouped = new Map<string, RuleResult[]>();
  for (const result of results) {
    const existing = grouped.get(result.file);
    if (existing) {
      existing.push(result);
    } else {
      grouped.set(result.file, [result]);
    }
  }
  return grouped;
}

function formatLocation(result: RuleResult): string {
  if (result.line != null && result.column != null) {
    return `${result.line}:${result.column}`;
  }
  if (result.line != null) {
    return String(result.line);
  }
  return '';
}

export function prettyReport(scanResult: ScanResult, rootDir: string): string {
  const { results } = scanResult;
  const lines: string[] = [];

  if (results.length === 0) {
    lines.push('');
    lines.push(chalk.green('  No issues found.'));
    lines.push('');
    return lines.join('\n');
  }

  const grouped = groupByFile(results);

  for (const [filePath, fileResults] of grouped) {
    const relativePath = path.relative(rootDir, filePath);
    lines.push('');
    lines.push(chalk.underline(relativePath));

    for (const result of fileResults) {
      const location = formatLocation(result);
      const locationStr = location ? chalk.dim(`  ${location}`) : '';
      const icon = SEVERITY_ICONS[result.severity];
      const severityLabel = SEVERITY_COLORS[result.severity](result.severity.padEnd(7));
      const ruleId = chalk.dim(`(${result.ruleId})`);

      lines.push(`${locationStr}  ${icon} ${severityLabel}  ${result.message}  ${ruleId}`);

      if (result.fix) {
        lines.push(`           ${chalk.dim('fix:')} ${chalk.cyan(result.fix)}`);
      }
    }
  }

  lines.push('');
  lines.push(formatSummary(scanResult));
  lines.push('');

  return lines.join('\n');
}

export function formatSummary(scanResult: ScanResult): string {
  const { results, filesScanned } = scanResult;

  const errorCount = results.filter((r) => r.severity === 'error').length;
  const warningCount = results.filter((r) => r.severity === 'warning').length;
  const infoCount = results.filter((r) => r.severity === 'info').length;

  const parts: string[] = [];

  if (errorCount > 0) {
    parts.push(chalk.red(`${errorCount} error${errorCount !== 1 ? 's' : ''}`));
  } else {
    parts.push('0 errors');
  }

  if (warningCount > 0) {
    parts.push(chalk.yellow(`${warningCount} warning${warningCount !== 1 ? 's' : ''}`));
  } else {
    parts.push('0 warnings');
  }

  if (infoCount > 0) {
    parts.push(chalk.blue(`${infoCount} info`));
  } else {
    parts.push('0 info');
  }

  return `${parts.join(', ')} across ${filesScanned} file${filesScanned !== 1 ? 's' : ''}`;
}
