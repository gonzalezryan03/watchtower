import path from 'node:path';
import type { Rule, RuleResult, ScanContext } from '../../types.js';

const CONSOLE_PATTERN = /\bconsole\.(log|debug|info)\s*\(/g;

const SOURCE_EXTENSIONS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.mts']);

function shouldSkipFile(filePath: string): boolean {
  const base = path.basename(filePath);
  const ext = path.extname(filePath);

  if (!SOURCE_EXTENSIONS.has(ext)) return true;
  if (/\.(test|spec)\.(ts|tsx|js|jsx|mts|mjs)$/.test(base)) return true;
  if (filePath.includes('__tests__') || filePath.includes('__mocks__')) return true;
  if (base.toLowerCase().includes('debug')) return true;
  if (filePath.includes('node_modules')) return true;
  if (/\.(config|setup)\.(ts|js|mjs|mts)$/.test(base)) return true;

  return false;
}

const rule: Rule = {
  id: 'general/console-log-in-prod',
  name: 'Console.log in Production Code',
  description:
    'Detects console.log, console.debug, and console.info statements in non-test source files.',
  severity: 'info',
  category: 'general',

  async detect(context: ScanContext): Promise<RuleResult[]> {
    const results: RuleResult[] = [];

    for (const file of context.files) {
      if (shouldSkipFile(file)) continue;

      let content: string;
      try {
        content = context.getFileContent(file);
      } catch {
        continue;
      }

      const lines = content.split('\n');
      const relPath = path.relative(context.rootDir, file);

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const trimmed = line.trimStart();

        // Skip commented lines
        if (trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('/*')) {
          continue;
        }

        CONSOLE_PATTERN.lastIndex = 0;
        const match = CONSOLE_PATTERN.exec(line);
        if (match) {
          results.push({
            ruleId: rule.id,
            severity: rule.severity,
            category: rule.category,
            message: `console.${match[1]}() found in "${relPath}" at line ${i + 1}.`,
            file,
            line: i + 1,
            fix: 'Remove console.log statements or replace with a proper logging library',
          });
        }
      }
    }

    return results;
  },
};

export default rule;
