import path from 'node:path';
import type { Rule, RuleResult, ScanContext } from '../../types.js';

/**
 * File path patterns that indicate a health check route exists.
 */
const HEALTH_ROUTE_PATTERNS = [
  /\/health\/route\.(ts|js)$/,
  /\/healthz\/route\.(ts|js)$/,
  /\/api\/health\/route\.(ts|js)$/,
  /\/api\/healthz\/route\.(ts|js)$/,
  /\/api\/health\.(ts|js)$/,
  /\/api\/healthz\.(ts|js)$/,
];

/**
 * Content patterns indicating health check registration in Express/Fastify/Hono.
 */
const HEALTH_CONTENT_PATTERNS = [
  /\.get\s*\(\s*['"`]\/health[z]?['"`]/,
  /\.get\s*\(\s*['"`]\/api\/health[z]?['"`]/,
  /router\.(get|all)\s*\(\s*['"`]\/health[z]?['"`]/,
  /app\.(get|all)\s*\(\s*['"`]\/health[z]?['"`]/,
];

const rule: Rule = {
  id: 'general/no-health-check',
  name: 'No Health Check Endpoint',
  description:
    'Detects projects with API routes but no /health or /healthz endpoint for uptime monitoring.',
  severity: 'warning',
  category: 'general',

  async detect(context: ScanContext): Promise<RuleResult[]> {
    const results: RuleResult[] = [];

    // Check for API route files (Next.js route handlers)
    const apiRoutes = context.files.filter((f) => /\/route\.(ts|js)$/.test(f));

    // Check for traditional server entry points
    const serverFiles = context.files.filter((f) => {
      const base = path.basename(f);
      return /^(server|app|index)\.(ts|js|mjs|mts)$/.test(base);
    });

    const hasApiRoutes = apiRoutes.length > 0 || serverFiles.length > 0;
    if (!hasApiRoutes) return results;

    // Check if any file path matches a health route pattern
    const hasHealthRoute = context.files.some((f) =>
      HEALTH_ROUTE_PATTERNS.some((pattern) => pattern.test(f)),
    );
    if (hasHealthRoute) return results;

    // Check server entry files for health endpoint registration
    for (const file of serverFiles) {
      let content: string;
      try {
        content = context.getFileContent(file);
      } catch {
        continue;
      }

      if (HEALTH_CONTENT_PATTERNS.some((pattern) => pattern.test(content))) {
        return results;
      }
    }

    const targetFile = apiRoutes[0] ?? serverFiles[0] ?? context.files[0];

    results.push({
      ruleId: rule.id,
      severity: rule.severity,
      category: rule.category,
      message: `Project has ${apiRoutes.length} API route(s) but no health check endpoint (/health or /healthz).`,
      file: targetFile,
      fix: 'Add a /api/health endpoint that returns 200 OK for uptime monitoring',
    });

    return results;
  },
};

export default rule;
