import path from 'node:path';
import type { Node, PropertyAccessExpression, VariableDeclaration } from 'ts-morph';
import { SyntaxKind } from 'ts-morph';
import type { Rule, RuleResult, ScanContext } from '../../types.js';

const HANDLER_NAMES = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'];

/**
 * Recursively check whether a node's subtree contains a TryStatement.
 */
function hasTryCatch(node: Node): boolean {
  return node.getDescendantsOfKind(SyntaxKind.TryStatement).length > 0;
}

/**
 * Check whether a node's subtree contains a .catch() call (promise-based error handling).
 */
function hasCatchCall(node: Node): boolean {
  const callExpressions = node.getDescendantsOfKind(SyntaxKind.CallExpression);
  return callExpressions.some((call) => {
    const propAccess = call.getDescendantsOfKind(SyntaxKind.PropertyAccessExpression);
    return propAccess.some(
      (p: PropertyAccessExpression) => p.getName() === 'catch',
    );
  });
}

const rule: Rule = {
  id: 'nextjs/unhandled-api-errors',
  name: 'Unhandled API Route Errors',
  description:
    'Detects Next.js API route handlers (GET, POST, etc.) that lack try/catch or .catch() error handling.',
  severity: 'error',
  category: 'nextjs',

  async detect(context: ScanContext): Promise<RuleResult[]> {
    const results: RuleResult[] = [];

    const routeFiles = context.files.filter((f) =>
      /\/route\.(ts|js)$/.test(f),
    );

    for (const routeFile of routeFiles) {
      let ast;
      try {
        ast = context.getAST(routeFile);
      } catch {
        continue;
      }

      const exportedDecls = ast.getExportedDeclarations();

      for (const [name, declarations] of exportedDecls) {
        if (!HANDLER_NAMES.includes(name)) continue;

        for (const decl of declarations) {
          const kind = decl.getKind();
          let hasErrorHandling = false;

          if (
            kind === SyntaxKind.FunctionDeclaration ||
            kind === SyntaxKind.ArrowFunction ||
            kind === SyntaxKind.FunctionExpression
          ) {
            hasErrorHandling = hasTryCatch(decl) || hasCatchCall(decl);
          } else if (kind === SyntaxKind.VariableDeclaration) {
            const varDecl = decl as VariableDeclaration;
            const initializer = varDecl.getInitializer();
            if (initializer) {
              hasErrorHandling = hasTryCatch(initializer) || hasCatchCall(initializer);
            }
          }

          if (!hasErrorHandling) {
            const line = decl.getStartLineNumber();
            const relPath = path.relative(context.rootDir, routeFile);
            results.push({
              ruleId: rule.id,
              severity: rule.severity,
              category: rule.category,
              message: `API route handler "${name}" in "${relPath}" has no try/catch error handling.`,
              file: routeFile,
              line,
              fix: "Wrap API route handler in try/catch and return appropriate error responses (e.g., NextResponse.json({ error: 'message' }, { status: 500 }))",
            });
          }
        }
      }
    }

    return results;
  },
};

export default rule;
