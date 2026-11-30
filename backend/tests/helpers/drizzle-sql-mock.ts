/**
 * A faithful stand-in for drizzle's `sql` tagged template, for suites that mock
 * `drizzle-orm` and dispatch `db.execute` on the query's text.
 *
 * WHY THIS EXISTS (INC-H).
 *
 * The mock these suites shipped with was:
 *
 *     sql: (strings, ...values) => ({ strings, values, _tag: 'sql' })
 *
 * which is accurate for flat queries and WRONG for composed ones. Real drizzle
 * (verified on 0.45.2) splices a nested `SQL` fragment into the query as
 * LITERAL TEXT, while ordinary values still bind as `$1` parameters. The flat
 * mock instead dropped a nested fragment into `values`, so the fragment's text
 * vanished from `strings` entirely.
 *
 * That mattered the moment `CONSENT_SELECT` was spliced into three co-fetch
 * queries: every suite that routed `db.execute` by matching on SQL text stopped
 * recognising those queries, and the consent gate silently received `undefined`
 * rows. The tests failed loudly, which is the good outcome — but the failure was
 * the MOCK's, not the code's, and "fixing" it by loosening the matchers would
 * have left five suites unable to prove their stage is wired to the gate at all.
 * That blind spot is precisely what let D2 ship under a green suite.
 *
 * So the mock is corrected to model the real splice instead.
 */

/** The shape these suites already expect from the mocked `sql`. */
export interface MockSql {
  strings: string[];
  values: unknown[];
  _tag: 'sql';
}

const isMockSql = (v: unknown): v is MockSql =>
  typeof v === 'object' && v !== null && (v as { _tag?: unknown })._tag === 'sql';

/**
 * Build the `sql` replacement. Nested fragments are inlined into `strings`
 * (matching drizzle); everything else accumulates into `values` in order.
 */
export function makeSqlMock() {
  return function sql(strings: TemplateStringsArray | string[], ...values: unknown[]): MockSql {
    const outStrings: string[] = [];
    const outValues: unknown[] = [];

    const splice = (ss: readonly string[], vv: readonly unknown[]): void => {
      for (let i = 0; i < ss.length; i++) {
        outStrings.push(ss[i]);
        if (i < vv.length) {
          const value = vv[i];
          if (isMockSql(value)) splice(value.strings, value.values);
          else outValues.push(value);
        }
      }
    };

    splice(strings, values);
    return { strings: outStrings, values: outValues, _tag: 'sql' };
  };
}

/** The text of a mocked query, as the suites read it. */
export const mockSqlText = (q: { strings: readonly string[] }): string => q.strings.join(' ');
