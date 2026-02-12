import path from 'node:path';
import type { Rule, RuleResult, ScanContext } from '../../types.js';

/**
 * Known secret prefixes for popular providers.
 */
const SECRET_PREFIXES = [
  // Stripe
  'sk_live_',
  'pk_live_',
  'rk_live_',
  // GitHub
  'ghp_',
  'gho_',
  'ghu_',
  'ghs_',
  'ghr_',
  // AWS
  'AKIA',
  // Slack
  'xoxb-',
  'xoxp-',
  'xoxs-',
  'xapp-',
  // Twilio
  'SK',
  // Supabase / JWT
  'eyJhbGciOi',
  // OpenAI
  'sk-proj-',
  // Anthropic
  'sk-ant-',
  // SendGrid
  'SG.',
];

/**
 * Patterns matching variable assignments that likely contain secrets.
 */
const ASSIGNMENT_PATTERNS = [
  /(?:password|passwd|api_?key|api_?secret|secret_?key|access_?token|auth_?token|private_?key|client_?secret)\s*[:=]\s*["'`][^"'`]{8,}["'`]/gi,
];

function buildPrefixRegex(): RegExp {
  const escaped = SECRET_PREFIXES.map((p) =>
    p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'),
  );
  return new RegExp(
    `["'\`](${escaped.join('|')})[A-Za-z0-9_\\-/+=]{8,}["'\`]`,
    'g',
  );
}

const SKIP_EXTENSIONS = new Set([
  '.env',
  '.lock',
  '.map',
  '.svg',
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.ico',
  '.woff',
  '.woff2',
  '.ttf',
  '.eot',
]);

function shouldSkipFile(filePath: string): boolean {
  const base = path.basename(filePath);
  const ext = path.extname(filePath);

  if (base.startsWith('.env')) return true;
  if (base.endsWith('.lock') || base === 'package-lock.json') return true;
  if (/\.(test|spec)\.(ts|tsx|js|jsx)$/.test(base)) return true;
  if (filePath.includes('__tests__') || filePath.includes('__mocks__')) return true;
  if (SKIP_EXTENSIONS.has(ext)) return true;
  if (filePath.includes('node_modules')) return true;

  return false;
}

const rule: Rule = {
  id: 'general/hardcoded-secrets',
  name: 'Hardcoded Secrets',
  description:
    'Detects hardcoded API keys, tokens, and passwords in source files that should be stored in environment variables.',
  severity: 'error',
  category: 'general',

  async detect(context: ScanContext): Promise<RuleResult[]> {
    const results: RuleResult[] = [];
    const prefixRegex = buildPrefixRegex();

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
      const reported = new Set<number>();

      // Check for known secret prefixes in string literals
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        prefixRegex.lastIndex = 0;
        if (prefixRegex.test(line) && !reported.has(i)) {
          reported.add(i);
          results.push({
            ruleId: rule.id,
            severity: rule.severity,
            category: rule.category,
            message: `Possible hardcoded secret found in "${relPath}" at line ${i + 1}.`,
            file,
            line: i + 1,
            fix: 'Move secrets to environment variables. Use process.env.SECRET_NAME instead of hardcoding values',
          });
        }
      }

      // Check for assignment patterns (password = "...", apiKey = "...", etc.)
      for (let i = 0; i < lines.length; i++) {
        if (reported.has(i)) continue;
        const line = lines[i];
        for (const pattern of ASSIGNMENT_PATTERNS) {
          pattern.lastIndex = 0;
          if (pattern.test(line)) {
            reported.add(i);
            results.push({
              ruleId: rule.id,
              severity: rule.severity,
              category: rule.category,
              message: `Possible hardcoded secret assignment in "${relPath}" at line ${i + 1}.`,
              file,
              line: i + 1,
              fix: 'Move secrets to environment variables. Use process.env.SECRET_NAME instead of hardcoding values',
            });
            break;
          }
        }
      }
    }

    return results;
  },
};

export default rule;
