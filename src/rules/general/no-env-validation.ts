import path from 'node:path';
import type { Rule, RuleResult, ScanContext } from '../../types.js';

/**
 * Known env validation libraries and their import/usage signatures.
 */
const VALIDATION_INDICATORS = [
  // t3-env
  'createEnv',
  '@t3-oss/env',
  // zod-based env schemas
  'z.object',
  // envalid
  'envalid',
  'cleanEnv',
  // joi
  'Joi.object',
  // env-var
  'env-var',
  // dotenv-safe
  'dotenv-safe',
  // Common custom patterns
  'envSchema',
  'validateEnv',
  'ENV_SCHEMA',
];

const ENV_USAGE_PATTERN = /process\.env\.\w+/g;

function shouldSkipFile(filePath: string): boolean {
  const base = path.basename(filePath);
  if (base.startsWith('.env')) return true;
  if (/\.(test|spec)\.(ts|tsx|js|jsx)$/.test(base)) return true;
  if (filePath.includes('__tests__') || filePath.includes('__mocks__')) return true;
  if (filePath.includes('node_modules')) return true;
  if (base.endsWith('.lock') || base === 'package-lock.json') return true;
  return false;
}

const rule: Rule = {
  id: 'general/no-env-validation',
  name: 'No Environment Variable Validation',
  description:
    'Detects projects that use process.env.* without a validation schema, risking runtime crashes from missing variables.',
  severity: 'warning',
  category: 'general',

  async detect(context: ScanContext): Promise<RuleResult[]> {
    const results: RuleResult[] = [];
    const filesUsingEnv: { file: string; count: number }[] = [];
    let hasValidation = false;

    for (const file of context.files) {
      if (shouldSkipFile(file)) continue;

      let content: string;
      try {
        content = context.getFileContent(file);
      } catch {
        continue;
      }

      // Check if this file contains env validation
      for (const indicator of VALIDATION_INDICATORS) {
        if (content.includes(indicator)) {
          hasValidation = true;
          break;
        }
      }

      // Count process.env usages
      const matches = content.match(ENV_USAGE_PATTERN);
      if (matches && matches.length > 0) {
        filesUsingEnv.push({ file, count: matches.length });
      }
    }

    if (filesUsingEnv.length > 0 && !hasValidation) {
      const totalUsages = filesUsingEnv.reduce((sum, f) => sum + f.count, 0);
      const topFiles = filesUsingEnv
        .sort((a, b) => b.count - a.count)
        .slice(0, 5)
        .map((f) => path.relative(context.rootDir, f.file));

      results.push({
        ruleId: rule.id,
        severity: rule.severity,
        category: rule.category,
        message: `Found ${totalUsages} process.env.* usages across ${filesUsingEnv.length} files with no env validation schema. Top files: ${topFiles.join(', ')}`,
        file: filesUsingEnv[0].file,
        fix: 'Add environment variable validation using a schema library like zod or t3-env to catch missing vars at startup instead of runtime',
      });
    }

    return results;
  },
};

export default rule;
