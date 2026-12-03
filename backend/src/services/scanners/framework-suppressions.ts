/**
 * Framework-Aware Auto-Suppressions
 *
 * Auto-suppresses known false positives based on detected frameworks.
 * For example, Django ORM uses parameterized queries by default, so
 * SQL injection findings on Django projects are likely false positives.
 *
 * These suppressions are conservative — only applied when the framework's
 * default protections are known to be enabled. Every suppression is logged
 * for audit trail.
 */

import { readRegularFile } from '../../utils/read-regular-file.js';
import path from 'node:path';
import { db } from '../../db/client.js';
import { sql } from 'drizzle-orm';
import { createLogger } from '../../utils/logger.js';
import type { FrameworkDetection } from '../test-generator/types.js';
/** How a framework note begins (`metadata.frameworkNote`). */
export const FRAMEWORK_NOTE_PREFIX = 'Framework default, ';

const logger = createLogger('framework-suppressions');

interface SuppressionRule {
  rulePattern?: RegExp;
  cwePattern?: string;
  titlePattern?: RegExp;
  reason: string;
  /**
   * The rule applies only when this npm package is a runtime dependency of the
   * scan target (`dependencies` of its root package.json, readTargetNpmDependencies).
   * A rule whose reason rests on a package names it here, so that the reason is
   * true whenever the rule fires.
   */
  requiresPackage?: string;
}

interface FrameworkSuppression {
  framework: string;
  suppressions: SuppressionRule[];
}

export interface SuppressionMatch {
  framework: string;
  cwePattern?: string;
  titlePattern?: RegExp;
  rulePattern?: RegExp;
  reason: string;
}

const FRAMEWORK_SUPPRESSIONS: FrameworkSuppression[] = [
  {
    framework: 'django',
    suppressions: [
      {
        cwePattern: 'CWE-89',
        titlePattern: /sql.?injection/i,
        reason: 'Django ORM uses parameterized queries by default — SQL injection requires raw() or extra() bypass',
      },
      {
        cwePattern: 'CWE-352',
        reason: 'Django has built-in CSRF middleware enabled by default (django.middleware.csrf.CsrfViewMiddleware)',
      },
      {
        cwePattern: 'CWE-79',
        titlePattern: /xss|cross.?site.?script/i,
        reason: 'Django templates auto-escape variables by default — XSS requires |safe filter or mark_safe()',
      },
    ],
  },
  {
    framework: 'react',
    suppressions: [
      {
        cwePattern: 'CWE-79',
        titlePattern: /xss|cross.?site.?script/i,
        reason: 'React JSX auto-escapes expressions by default — XSS requires explicit unsafe innerHTML usage',
      },
    ],
  },
  {
    framework: 'nextjs',
    suppressions: [
      {
        cwePattern: 'CWE-79',
        titlePattern: /xss|cross.?site.?script/i,
        reason: 'Next.js (React) auto-escapes JSX expressions by default',
      },
    ],
  },
  {
    framework: 'express',
    suppressions: [
      {
        // Measured at c23d735 (2026-11-15): this rule fired on every Express
        // project, and its reason said helmet was "detected in dependencies",
        // yet nothing read the dependencies (CodeAnalysisResult.dependencies is
        // always [], and the framework detector looks for `express` only). Now
        // it fires only when helmet is a runtime dependency, and the reason
        // says what was and was not checked.
        titlePattern: /security.?header|x-frame|hsts|x-content-type|x-xss-protection/i,
        requiresPackage: 'helmet',
        reason: 'helmet is a runtime dependency in package.json, and helmet middleware sets these security headers '
          + '(that the app calls app.use(helmet()) was not checked)',
      },
    ],
  },
  {
    framework: 'rails',
    suppressions: [
      {
        cwePattern: 'CWE-89',
        titlePattern: /sql.?injection/i,
        reason: 'Rails ActiveRecord uses parameterized queries by default — injection requires raw SQL or string interpolation',
      },
      {
        cwePattern: 'CWE-352',
        reason: 'Rails has built-in CSRF protection enabled by default (protect_from_forgery)',
      },
      {
        cwePattern: 'CWE-79',
        titlePattern: /xss|cross.?site.?script/i,
        reason: 'Rails ERB templates auto-escape output by default — XSS requires raw() or html_safe',
      },
    ],
  },
  {
    framework: 'spring',
    suppressions: [
      {
        cwePattern: 'CWE-89',
        titlePattern: /sql.?injection/i,
        reason: 'Spring JPA/Hibernate uses parameterized queries by default — injection requires native queries with string concatenation',
      },
      {
        cwePattern: 'CWE-352',
        reason: 'Spring Security enables CSRF protection by default',
      },
    ],
  },
  {
    framework: 'fastapi',
    suppressions: [
      {
        cwePattern: 'CWE-89',
        titlePattern: /sql.?injection/i,
        reason: 'FastAPI + SQLAlchemy uses parameterized queries by default',
      },
    ],
  },
  {
    framework: 'flask',
    suppressions: [
      {
        cwePattern: 'CWE-79',
        titlePattern: /xss|cross.?site.?script/i,
        reason: 'Flask Jinja2 templates auto-escape variables by default — XSS requires |safe filter or Markup()',
      },
    ],
  },
  {
    framework: 'gin',
    suppressions: [
      {
        cwePattern: 'CWE-89',
        titlePattern: /sql.?injection/i,
        reason: 'Go database/sql uses parameterized queries by default — injection requires string concatenation in queries',
      },
    ],
  },
  {
    framework: 'echo',
    suppressions: [
      {
        cwePattern: 'CWE-89',
        titlePattern: /sql.?injection/i,
        reason: 'Go database/sql uses parameterized queries by default',
      },
    ],
  },
];

/** Larger than any real package.json; a bigger file is not read. */
const MAX_PACKAGE_JSON_BYTES = 1024 * 1024;

/**
 * The names in `dependencies` of the scan target's root package.json, or null
 * when there is none or it cannot be read (not a regular file, so a symlink is
 * not followed; too large; not JSON). devDependencies are not runtime code and
 * are not read. Only the root manifest is read: the same one the framework
 * detector reads to decide that a project is an Express project.
 */
export async function readTargetNpmDependencies(root: string): Promise<ReadonlySet<string> | null> {
  const file = path.join(root, 'package.json');
  try {
    // Opened once and checked through the descriptor (no symlink, size bound).
    const read = await readRegularFile(file, { maxBytes: MAX_PACKAGE_JSON_BYTES });
    if (!read.ok) return null;
    const pkg: unknown = JSON.parse(read.content);
    const deps = pkg && typeof pkg === 'object' ? (pkg as Record<string, unknown>).dependencies : undefined;
    if (!deps || typeof deps !== 'object' || Array.isArray(deps)) return new Set();
    return new Set(Object.keys(deps));
  } catch {
    return null;
  }
}

/**
 * Get suppression rules applicable to the detected frameworks. A rule that
 * `requiresPackage` is left out unless `npmDependencies` (readTargetNpmDependencies)
 * holds that package; without the dependency list it is always left out.
 */
export function getFrameworkSuppressions(
  frameworks: FrameworkDetection[],
  npmDependencies: ReadonlySet<string> | null = null,
): SuppressionMatch[] {
  const matches: SuppressionMatch[] = [];
  const detectedNames = new Set(frameworks.map(f => (f.name || f.framework).toLowerCase()));

  for (const fs of FRAMEWORK_SUPPRESSIONS) {
    if (!detectedNames.has(fs.framework)) continue;

    for (const rule of fs.suppressions) {
      if (rule.requiresPackage && !npmDependencies?.has(rule.requiresPackage)) continue;
      matches.push({
        framework: fs.framework,
        cwePattern: rule.cwePattern,
        titlePattern: rule.titlePattern,
        rulePattern: rule.rulePattern,
        reason: rule.reason,
      });
    }
  }

  return matches;
}

/**
 * Note on each matching finding what the framework does by default. The finding stays OPEN.
 *
 * Until 0.2.2 a match set the finding `false_positive` ("[Auto] Framework: ..."). Owner's ruling,
 * 2026-11-15: annotate only. Measured that day (bandit in the scanner image on a Django project, the
 * rules of this file applied to its output): B608 "hardcoded SQL expressions" (CWE-89) and
 * `User.objects.raw("..." + n)` were dismissed with "Django ORM uses parameterized queries by default",
 * and B308 `mark_safe()` (CWE-79) with "XSS requires |safe filter or mark_safe()": real findings,
 * dismissed with a reason that describes them. A framework default says nothing about the line a
 * scanner flagged, so it is a note for the reader (`metadata.frameworkNote`), not a decision.
 *
 * Returns the number of findings annotated.
 */
export async function applyFrameworkSuppressions(
  scanId: string,
  _projectId: string,
  suppressions: SuppressionMatch[],
): Promise<number> {
  if (suppressions.length === 0) return 0;

  let totalSuppressed = 0;

  for (const sup of suppressions) {
    // Build WHERE conditions for this suppression rule
    const conditions: ReturnType<typeof sql>[] = [
      sql`f.scan_id = ${scanId}`,
      sql`f.status = 'open'`,
    ];

    if (sup.cwePattern) {
      conditions.push(sql`f.cwe_id = ${sup.cwePattern}`);
    }

    if (sup.titlePattern) {
      conditions.push(sql`f.title ~* ${sup.titlePattern.source}`);
    }

    // Must match on a CWE or a title: `rulePattern` adds no condition here, so a rule with only that
    // would match every open finding of the scan.
    if (!sup.cwePattern && !sup.titlePattern) continue;

    const whereClause = sql.join(conditions, sql` AND `);
    const note = `${FRAMEWORK_NOTE_PREFIX}${sup.framework}: ${sup.reason}. This is the framework's default, not a check of this line: the finding stays open.`;

    const result = await db.execute(sql`
      UPDATE findings f
      SET metadata = jsonb_set(COALESCE(f.metadata, '{}'::jsonb), '{frameworkNote}', to_jsonb(${note}::text))
      WHERE ${whereClause}
      RETURNING f.id
    `);

    if (result.rows.length > 0) {
      logger.info(
        { scanId, framework: sup.framework, suppressed: result.rows.length, reason: sup.reason },
        'Framework default noted on findings (left open)'
      );
      totalSuppressed += result.rows.length;
    }
  }

  return totalSuppressed;
}
