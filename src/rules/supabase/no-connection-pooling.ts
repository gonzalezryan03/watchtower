import path from 'node:path';
import fs from 'node:fs';
import { glob } from 'glob';
import { SyntaxKind } from 'ts-morph';
import type { Rule, RuleResult, ScanContext } from '../../types.js';

const POOLING_PORT = '6543';
const PGBOUNCER_PARAM = 'pgbouncer=true';

/**
 * Checks whether a connection string uses Supabase connection pooling.
 * Pooling is indicated by port 6543 or the ?pgbouncer=true query parameter.
 */
function hasPoolingIndicators(value: string): boolean {
  return value.includes(`:${POOLING_PORT}`) || value.includes(PGBOUNCER_PARAM);
}

/**
 * Checks whether a string looks like a direct Postgres connection string
 * without connection pooling configured.
 */
function isUnpooledPostgresUrl(value: string): boolean {
  const isPostgresUrl = /postgres(ql)?:\/\//.test(value);
  if (!isPostgresUrl) return false;
  return !hasPoolingIndicators(value);
}

const rule: Rule = {
  id: 'supabase/no-connection-pooling',
  name: 'No Connection Pooling',
  description:
    'Detects Supabase connections that are not using connection pooling (port 6543 or pgbouncer=true). ' +
    'Without pooling, serverless environments will exhaust database connections rapidly.',
  severity: 'error',
  category: 'supabase',

  async detect(context: ScanContext): Promise<RuleResult[]> {
    const results: RuleResult[] = [];

    // --- 1. Check TypeScript/JavaScript files for createClient() calls ---
    const tsFiles = context.files.filter((f) =>
      /\.(ts|tsx|js|jsx)$/.test(f),
    );

    for (const filePath of tsFiles) {
      let ast;
      try {
        ast = context.getAST(filePath);
      } catch {
        continue;
      }

      // Find all import declarations from @supabase/supabase-js
      const hasSupabaseImport = ast.getImportDeclarations().some((decl) => {
        const moduleSpecifier = decl.getModuleSpecifierValue();
        return moduleSpecifier === '@supabase/supabase-js';
      });

      if (!hasSupabaseImport) continue;

      // Find createClient() calls and inspect their arguments
      const callExpressions = ast.getDescendantsOfKind(SyntaxKind.CallExpression);

      for (const call of callExpressions) {
        const expression = call.getExpression();
        const expressionText = expression.getText();

        if (expressionText !== 'createClient') continue;

        const args = call.getArguments();
        if (args.length === 0) continue;

        const firstArg = args[0];

        // Check if the URL argument is a string literal containing a postgres:// URL
        if (firstArg.getKind() === SyntaxKind.StringLiteral) {
          const value = firstArg.getText().slice(1, -1);
          if (isUnpooledPostgresUrl(value)) {
            results.push({
              ruleId: rule.id,
              severity: rule.severity,
              category: rule.category,
              message: 'createClient() uses a direct Postgres URL without connection pooling.',
              file: filePath,
              line: call.getStartLineNumber(),
              fix: 'Use Supabase connection pooling by connecting through port 6543 or adding ?pgbouncer=true to your connection string',
            });
          }
        }

        // Check if the URL argument is a template literal with a hardcoded postgres URL
        if (
          firstArg.getKind() === SyntaxKind.TemplateExpression ||
          firstArg.getKind() === SyntaxKind.NoSubstitutionTemplateLiteral
        ) {
          const templateText = firstArg.getText().slice(1, -1);
          if (isUnpooledPostgresUrl(templateText)) {
            results.push({
              ruleId: rule.id,
              severity: rule.severity,
              category: rule.category,
              message: 'createClient() uses a direct Postgres URL without connection pooling.',
              file: filePath,
              line: call.getStartLineNumber(),
              fix: 'Use Supabase connection pooling by connecting through port 6543 or adding ?pgbouncer=true to your connection string',
            });
          }
        }
      }

      // Also look for raw postgres:// string literals assigned to variables
      const stringLiterals = ast.getDescendantsOfKind(SyntaxKind.StringLiteral);
      for (const literal of stringLiterals) {
        const value = literal.getLiteralValue();
        if (!isUnpooledPostgresUrl(value)) continue;

        // Skip if this literal is already a createClient argument (avoid duplicates)
        const parent = literal.getParent();
        const grandparent = parent?.getParent();
        if (
          grandparent?.getKind() === SyntaxKind.CallExpression &&
          grandparent.getChildAtIndex(0)?.getText() === 'createClient'
        ) {
          continue;
        }

        const relPath = path.relative(context.rootDir, filePath);
        results.push({
          ruleId: rule.id,
          severity: rule.severity,
          category: rule.category,
          message: `Hardcoded Postgres connection string in "${relPath}" lacks pooling configuration.`,
          file: filePath,
          line: literal.getStartLineNumber(),
          fix: 'Use Supabase connection pooling by connecting through port 6543 or adding ?pgbouncer=true to your connection string',
        });
      }
    }

    // --- 2. Check .env files for unpooled connection strings ---
    const envFiles = await glob('**/.env*', {
      cwd: context.rootDir,
      absolute: true,
      ignore: ['**/node_modules/**', '**/.git/**'],
      nodir: true,
      dot: true,
    });

    const envKeyPattern =
      /^(DATABASE_URL|SUPABASE_DB_URL|POSTGRES_URL|DIRECT_URL|SUPABASE_URL)\s*=\s*(.+)$/;

    for (const envFile of envFiles) {
      let content: string;
      try {
        content = fs.readFileSync(envFile, 'utf-8');
      } catch {
        continue;
      }

      const lines = content.split('\n');
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i].trim();
        if (line.startsWith('#')) continue;

        const match = envKeyPattern.exec(line);
        if (!match) continue;

        const envKey = match[1];
        const envValue = match[2].replace(/^["']|["']$/g, '');

        if (isUnpooledPostgresUrl(envValue)) {
          const relPath = path.relative(context.rootDir, envFile);
          results.push({
            ruleId: rule.id,
            severity: rule.severity,
            category: rule.category,
            message: `${envKey} in "${relPath}" contains a Postgres URL without connection pooling.`,
            file: envFile,
            line: i + 1,
            fix: 'Use Supabase connection pooling by connecting through port 6543 or adding ?pgbouncer=true to your connection string',
          });
        }
      }
    }

    return results;
  },
};

export default rule;
