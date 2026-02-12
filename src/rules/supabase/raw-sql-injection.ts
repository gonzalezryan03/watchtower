import path from 'node:path';
import fs from 'node:fs';
import { glob } from 'glob';
import { SyntaxKind } from 'ts-morph';
import type { Rule, RuleResult, ScanContext } from '../../types.js';

const rule: Rule = {
  id: 'supabase/raw-sql-injection',
  name: 'Raw SQL Injection Risk',
  description:
    'Detects raw SQL queries using string interpolation or concatenation instead of parameterized queries. ' +
    'String interpolation in SQL is the #1 vector for SQL injection attacks.',
  severity: 'error',
  category: 'supabase',

  async detect(context: ScanContext): Promise<RuleResult[]> {
    const results: RuleResult[] = [];

    const FIX_MESSAGE =
      'Use parameterized queries instead of string interpolation to prevent SQL injection. ' +
      'Use .eq(), .filter() methods or parameterized .rpc() calls';

    // --- 1. Check TypeScript/JavaScript files ---
    const tsFiles = context.files.filter((f) => /\.(ts|tsx|js|jsx)$/.test(f));

    for (const filePath of tsFiles) {
      let ast;
      try {
        ast = context.getAST(filePath);
      } catch {
        continue;
      }

      const relPath = path.relative(context.rootDir, filePath);
      const callExpressions = ast.getDescendantsOfKind(SyntaxKind.CallExpression);

      for (const call of callExpressions) {
        const expression = call.getExpression();
        if (expression.getKind() !== SyntaxKind.PropertyAccessExpression) continue;

        const propAccess = expression as unknown as { getName(): string };
        const methodName = propAccess.getName();

        // --- Check .rpc() calls for string interpolation in arguments ---
        if (methodName === 'rpc') {
          const args = call.getArguments();

          for (const arg of args) {
            const kind = arg.getKind();

            // Template literal with interpolation: .rpc(`query ${userInput}`)
            if (kind === SyntaxKind.TemplateExpression) {
              results.push({
                ruleId: rule.id,
                severity: rule.severity,
                category: rule.category,
                message: `.rpc() call in "${relPath}" uses template literal interpolation. This may be vulnerable to SQL injection.`,
                file: filePath,
                line: call.getStartLineNumber(),
                fix: FIX_MESSAGE,
              });
              break;
            }

            // String concatenation: .rpc("query " + userInput)
            if (kind === SyntaxKind.BinaryExpression && arg.getText().includes('+')) {
              results.push({
                ruleId: rule.id,
                severity: rule.severity,
                category: rule.category,
                message: `.rpc() call in "${relPath}" uses string concatenation. This may be vulnerable to SQL injection.`,
                file: filePath,
                line: call.getStartLineNumber(),
                fix: FIX_MESSAGE,
              });
              break;
            }
          }
        }

        // --- Check .filter() calls for string interpolation ---
        if (methodName === 'filter') {
          const args = call.getArguments();

          for (const arg of args) {
            const kind = arg.getKind();

            if (kind === SyntaxKind.TemplateExpression) {
              results.push({
                ruleId: rule.id,
                severity: rule.severity,
                category: rule.category,
                message: `.filter() call in "${relPath}" uses template literal interpolation. This may be vulnerable to SQL injection.`,
                file: filePath,
                line: call.getStartLineNumber(),
                fix: FIX_MESSAGE,
              });
              break;
            }

            if (kind === SyntaxKind.BinaryExpression && arg.getText().includes('+')) {
              results.push({
                ruleId: rule.id,
                severity: rule.severity,
                category: rule.category,
                message: `.filter() call in "${relPath}" uses string concatenation. This may be vulnerable to SQL injection.`,
                file: filePath,
                line: call.getStartLineNumber(),
                fix: FIX_MESSAGE,
              });
              break;
            }
          }
        }
      }

      // --- Check for sql`` tagged template literals with unsafe interpolation ---
      const taggedTemplates = ast.getDescendantsOfKind(SyntaxKind.TaggedTemplateExpression);

      for (const tagged of taggedTemplates) {
        const tagText = tagged.getTag().getText();

        // Match sql``, Prisma.$queryRaw``, or similar SQL tagged templates
        if (tagText !== 'sql' && tagText !== 'Sql' && !tagText.includes('queryRaw')) {
          continue;
        }

        const template = tagged.getTemplate();

        // NoSubstitutionTemplateLiteral = no interpolation, safe
        if (template.getKind() === SyntaxKind.NoSubstitutionTemplateLiteral) {
          continue;
        }

        // TemplateExpression = has ${} substitutions. Libraries like slonik and
        // postgres.js handle parameterization automatically for sql``, but flag
        // patterns that suggest manual query building.
        if (template.getKind() === SyntaxKind.TemplateExpression) {
          const templateText = template.getText();

          const unsafePatterns = [
            /\.toString\(\)/,
            /JSON\.stringify/,
            /\.join\(/,
            /\+\s*['"`]/,
          ];

          const hasUnsafeInterpolation = unsafePatterns.some((pattern) =>
            pattern.test(templateText),
          );

          if (hasUnsafeInterpolation) {
            results.push({
              ruleId: rule.id,
              severity: rule.severity,
              category: rule.category,
              message: `SQL tagged template in "${relPath}" contains potentially unsafe interpolation patterns.`,
              file: filePath,
              line: tagged.getStartLineNumber(),
              fix: FIX_MESSAGE,
            });
          }
        }
      }
    }

    // --- 2. Check SQL files for shell-style variable interpolation ---
    const sqlFiles = await glob('**/*.sql', {
      cwd: context.rootDir,
      absolute: true,
      ignore: ['**/node_modules/**', '**/.git/**'],
      nodir: true,
    });

    const shellInterpolationRe = /\$\{[^}]+\}|'\s*\|\|\s*\$\w+\s*\|\|\s*'/;

    for (const sqlFile of sqlFiles) {
      let content: string;
      try {
        content = fs.readFileSync(sqlFile, 'utf-8');
      } catch {
        continue;
      }

      const lines = content.split('\n');
      const relPath = path.relative(context.rootDir, sqlFile);

      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];

        // Skip SQL comments
        if (line.trim().startsWith('--')) continue;

        if (shellInterpolationRe.test(line)) {
          results.push({
            ruleId: rule.id,
            severity: rule.severity,
            category: rule.category,
            message: `SQL file "${relPath}" contains variable interpolation on line ${i + 1}. This may indicate dynamic query construction.`,
            file: sqlFile,
            line: i + 1,
            fix: FIX_MESSAGE,
          });
        }
      }
    }

    return results;
  },
};

export default rule;
