import path from 'node:path';
import type { Rule, RuleResult, ScanContext } from '../../types.js';

/**
 * Heuristic check for whether a page file contains an async component or use() hook,
 * indicating it performs async work and would benefit from a loading.tsx.
 */
function isAsyncPage(content: string): boolean {
  // async function component patterns
  const asyncComponentPattern =
    /\basync\s+function\s+\w*Page|export\s+default\s+async\s+function|async\s+\([^)]*\)\s*=>/;
  // React.use() or use() hook for unwrapping promises
  const useHookPattern = /\buse\s*\(/;
  // Top-level await in server components
  const awaitPattern = /\bawait\s+/;

  return (
    asyncComponentPattern.test(content) ||
    useHookPattern.test(content) ||
    awaitPattern.test(content)
  );
}

const rule: Rule = {
  id: 'nextjs/missing-loading-state',
  name: 'Missing Loading State',
  description:
    'Detects Next.js route segments with async pages that lack a loading.tsx file for Suspense boundaries.',
  severity: 'info',
  category: 'nextjs',

  async detect(context: ScanContext): Promise<RuleResult[]> {
    const results: RuleResult[] = [];

    const pageFiles = context.files.filter((f) =>
      /\/page\.(tsx|jsx)$/.test(f),
    );

    for (const pageFile of pageFiles) {
      let content: string;
      try {
        content = context.getFileContent(pageFile);
      } catch {
        continue;
      }

      if (!isAsyncPage(content)) continue;

      const dir = path.dirname(pageFile);

      const hasLoading = context.files.some((f) => {
        const fDir = path.dirname(f);
        const fBase = path.basename(f);
        return fDir === dir && /^loading\.(tsx|jsx)$/.test(fBase);
      });

      if (!hasLoading) {
        const relativeDir = path.relative(context.rootDir, dir);
        results.push({
          ruleId: rule.id,
          severity: rule.severity,
          category: rule.category,
          message: `Route segment "${relativeDir || '.'}" has an async page but no loading.tsx for Suspense.`,
          file: pageFile,
          fix: "Add a loading.tsx file to show a loading state while this page's data loads",
        });
      }
    }

    return results;
  },
};

export default rule;
