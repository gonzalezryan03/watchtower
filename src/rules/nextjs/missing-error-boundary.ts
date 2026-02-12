import path from 'node:path';
import type { Rule, RuleResult, ScanContext } from '../../types.js';

const rule: Rule = {
  id: 'nextjs/missing-error-boundary',
  name: 'Missing Error Boundary',
  description:
    'Detects Next.js App Router route segments that have a page.tsx but no corresponding error.tsx file.',
  severity: 'warning',
  category: 'nextjs',

  async detect(context: ScanContext): Promise<RuleResult[]> {
    const results: RuleResult[] = [];

    const pageFiles = context.files.filter((f) =>
      /\/page\.(tsx|jsx)$/.test(f),
    );

    for (const pageFile of pageFiles) {
      const dir = path.dirname(pageFile);

      const hasErrorBoundary = context.files.some((f) => {
        const fDir = path.dirname(f);
        const fBase = path.basename(f);
        return fDir === dir && /^error\.(tsx|jsx)$/.test(fBase);
      });

      if (!hasErrorBoundary) {
        const relativeDir = path.relative(context.rootDir, dir);
        results.push({
          ruleId: rule.id,
          severity: rule.severity,
          category: rule.category,
          message: `Route segment "${relativeDir || '.'}" has a page file but no error.tsx boundary.`,
          file: pageFile,
          fix: 'Add an error.tsx file to this route segment to handle runtime errors gracefully',
        });
      }
    }

    return results;
  },
};

export default rule;
