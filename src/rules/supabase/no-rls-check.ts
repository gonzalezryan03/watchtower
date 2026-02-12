import path from 'node:path';
import fs from 'node:fs';
import { glob } from 'glob';
import { SyntaxKind } from 'ts-morph';
import type { Rule, RuleResult, ScanContext } from '../../types.js';

/**
 * Regex to match CREATE TABLE statements and capture the table name.
 * Handles optional schema prefix (e.g., public.my_table) and IF NOT EXISTS.
 */
const CREATE_TABLE_RE =
  /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:"?(\w+)"?\.)?"?(\w+)"?\s*\(/gi;

/**
 * Checks whether a given table has RLS enabled somewhere in the SQL content.
 */
function hasRlsEnabled(tableName: string, fullContent: string): boolean {
  const rlsPattern = new RegExp(
    `ALTER\\s+TABLE\\s+(?:(?:"?\\w+"?\\.)?)?(?:"?${escapeRegExp(tableName)}"?)\\s+ENABLE\\s+ROW\\s+LEVEL\\s+SECURITY`,
    'i',
  );
  return rlsPattern.test(fullContent);
}

function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Returns the line number (1-indexed) where a match starts in the content.
 */
function getLineNumber(content: string, matchIndex: number): number {
  return content.substring(0, matchIndex).split('\n').length;
}

const rule: Rule = {
  id: 'supabase/no-rls-check',
  name: 'Missing Row Level Security',
  description:
    'Detects tables created in Supabase migration files without Row Level Security (RLS) enabled. ' +
    'Tables without RLS bypass all security policies and expose data to any authenticated user.',
  severity: 'error',
  category: 'supabase',

  async detect(context: ScanContext): Promise<RuleResult[]> {
    const results: RuleResult[] = [];

    // --- 1. Check SQL migration files ---
    const sqlFiles = await glob(
      '**/{supabase/migrations,migrations,sql}/**/*.sql',
      {
        cwd: context.rootDir,
        absolute: true,
        ignore: ['**/node_modules/**', '**/.git/**'],
        nodir: true,
      },
    );

    // Also include standalone .sql files in the supabase directory
    const supabaseSqlFiles = await glob('**/supabase/**/*.sql', {
      cwd: context.rootDir,
      absolute: true,
      ignore: ['**/node_modules/**', '**/.git/**'],
      nodir: true,
    });

    const allSqlFiles = [...new Set([...sqlFiles, ...supabaseSqlFiles])];

    for (const sqlFile of allSqlFiles) {
      let content: string;
      try {
        content = fs.readFileSync(sqlFile, 'utf-8');
      } catch {
        continue;
      }

      // Reset lastIndex for the global regex before each file
      CREATE_TABLE_RE.lastIndex = 0;

      let match: RegExpExecArray | null;
      while ((match = CREATE_TABLE_RE.exec(content)) !== null) {
        const tableName = match[2];
        const lineNumber = getLineNumber(content, match.index);
        const relPath = path.relative(context.rootDir, sqlFile);

        // Skip internal Supabase/PostgREST tables
        if (tableName.startsWith('_') || tableName === 'schema_migrations') {
          continue;
        }

        if (!hasRlsEnabled(tableName, content)) {
          results.push({
            ruleId: rule.id,
            severity: rule.severity,
            category: rule.category,
            message: `Table "${tableName}" in "${relPath}" is created without enabling Row Level Security.`,
            file: sqlFile,
            line: lineNumber,
            fix: `Enable Row Level Security (RLS) on all Supabase tables. Add: ALTER TABLE ${tableName} ENABLE ROW LEVEL SECURITY;`,
          });
        }
      }
    }

    // --- 2. Check TypeScript files for .from()/.rpc() calls without auth context ---
    const tsFiles = context.files.filter((f) => /\.(ts|tsx|js|jsx)$/.test(f));

    for (const filePath of tsFiles) {
      let ast;
      try {
        ast = context.getAST(filePath);
      } catch {
        continue;
      }

      // Look for supabase-related imports
      const hasSupabaseImport = ast.getImportDeclarations().some((decl) => {
        const specifier = decl.getModuleSpecifierValue();
        return (
          specifier.includes('supabase') ||
          specifier.includes('db') ||
          specifier.includes('database')
        );
      });

      if (!hasSupabaseImport) continue;

      const callExpressions = ast.getDescendantsOfKind(SyntaxKind.CallExpression);

      for (const call of callExpressions) {
        const expression = call.getExpression();
        if (expression.getKind() !== SyntaxKind.PropertyAccessExpression) continue;

        const propAccess = expression as unknown as { getName(): string };
        const methodName = propAccess.getName();

        if (methodName !== 'from' && methodName !== 'rpc') continue;

        // Walk up to the containing function
        let currentNode = call.getParent();
        let containingFunction = null;
        while (currentNode) {
          const kind = currentNode.getKind();
          if (
            kind === SyntaxKind.FunctionDeclaration ||
            kind === SyntaxKind.ArrowFunction ||
            kind === SyntaxKind.FunctionExpression ||
            kind === SyntaxKind.MethodDeclaration
          ) {
            containingFunction = currentNode;
            break;
          }
          currentNode = currentNode.getParent();
        }

        if (!containingFunction) continue;

        // Check if the function references any auth patterns
        const functionText = containingFunction.getText();
        const hasAuthContext =
          /\.(auth|session|getSession|getUser|signIn|signOut)\s*\(/.test(functionText) ||
          /supabase\.auth/.test(functionText) ||
          /getServerSession/.test(functionText) ||
          /createServerClient/.test(functionText) ||
          /createRouteHandlerClient/.test(functionText);

        if (!hasAuthContext) {
          const relPath = path.relative(context.rootDir, filePath);
          results.push({
            ruleId: rule.id,
            severity: 'warning',
            category: rule.category,
            message: `Supabase .${methodName}() call in "${relPath}" has no visible auth context in the containing function. RLS policies may not be applied.`,
            file: filePath,
            line: call.getStartLineNumber(),
            fix: 'Ensure the Supabase client is initialized with a user session so RLS policies are enforced. Use createServerClient() or verify auth before querying.',
          });
        }
      }
    }

    return results;
  },
};

export default rule;
