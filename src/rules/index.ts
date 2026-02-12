import type { Rule } from '../types.js';

// Supabase rules
import noConnectionPooling from './supabase/no-connection-pooling.js';
import noRlsCheck from './supabase/no-rls-check.js';
import rawSqlInjection from './supabase/raw-sql-injection.js';

// Next.js rules
import missingErrorBoundary from './nextjs/missing-error-boundary.js';
import unhandledApiErrors from './nextjs/unhandled-api-errors.js';
import missingLoadingState from './nextjs/missing-loading-state.js';

// General production readiness rules
import hardcodedSecrets from './general/hardcoded-secrets.js';
import noEnvValidation from './general/no-env-validation.js';
import consoleLogInProd from './general/console-log-in-prod.js';
import noHealthCheck from './general/no-health-check.js';

const rules: Rule[] = [
  // Supabase
  noConnectionPooling,
  noRlsCheck,
  rawSqlInjection,
  // Next.js
  missingErrorBoundary,
  unhandledApiErrors,
  missingLoadingState,
  // General
  hardcodedSecrets,
  noEnvValidation,
  consoleLogInProd,
  noHealthCheck,
];

export default rules;
