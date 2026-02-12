#!/usr/bin/env node

import { Command } from 'commander';
import path from 'node:path';
import { prettyReport, jsonReport, formatSummary } from './reporters/index.js';
import { scan } from './scanner.js';
import type { Severity } from './types.js';

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  warning: 1,
  error: 2,
};

const program = new Command();

program
  .name('watchtower')
  .description('Production readiness linter for AI-generated codebases')
  .version('0.1.0');

program
  .command('scan', { isDefault: true })
  .description('Scan a project for production readiness issues')
  .argument('[path]', 'Path to project root', '.')
  .option('-f, --format <format>', 'Output format: pretty | json', 'pretty')
  .option(
    '-s, --severity <level>',
    'Minimum severity to report: info | warning | error',
    'info'
  )
  .action(async (targetPath: string, options: { format: string; severity: string }) => {
    const rootDir = path.resolve(targetPath);
    const minSeverity = options.severity as Severity;

    if (!['info', 'warning', 'error'].includes(minSeverity)) {
      console.error(`Invalid severity level: ${options.severity}`);
      console.error('Valid options: info, warning, error');
      process.exit(2);
    }

    if (!['pretty', 'json'].includes(options.format)) {
      console.error(`Invalid format: ${options.format}`);
      console.error('Valid options: pretty, json');
      process.exit(2);
    }

    const scanResult = await scan(rootDir);

    // Filter by minimum severity
    const minRank = SEVERITY_RANK[minSeverity];
    const filtered = {
      ...scanResult,
      results: scanResult.results.filter(
        (r) => SEVERITY_RANK[r.severity] >= minRank
      ),
    };

    if (options.format === 'json') {
      console.log(jsonReport(filtered));
    } else {
      console.log(prettyReport(filtered, rootDir));
      // If no results after filtering but results exist, note the filter
      if (filtered.results.length === 0 && scanResult.results.length > 0) {
        console.log(
          `  (${scanResult.results.length} issue${scanResult.results.length !== 1 ? 's' : ''} hidden by --severity ${minSeverity})`
        );
        console.log('');
      }
    }

    // Exit code 1 if any errors in the filtered results
    const hasErrors = filtered.results.some((r) => r.severity === 'error');
    process.exit(hasErrors ? 1 : 0);
  });

program.parse();
