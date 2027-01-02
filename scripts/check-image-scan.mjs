#!/usr/bin/env node
/**
 * The release rule for one scanned image: a HIGH or CRITICAL finding stops the release. The one
 * exception is a package of the operating system for which the distribution has no fix: it is
 * printed and counted, and does not stop it. An operating system past its end of life stops the
 * release as well: it gets no fixes any more.
 *
 *   node scripts/check-image-scan.mjs <image> <amd64|arm64> <trivy report, JSON>
 *
 * An exception is an entry in .github/image-scan-acceptances.json. It names one image, one
 * advisory and one package, gives the reason, says who confirmed it and when, and ends after at
 * most 90 days. A wrong or expired entry stops the release as well. This is a record: the script
 * cannot check who wrote it.
 *
 * Exit code: 0 passes, 1 findings stop the release, 2 the report or the exceptions are not usable.
 * Used by .github/workflows/release-images.yml; tests: backend/src/release-images-workflow.test.ts.
 */
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const IMAGES = ['backend', 'scanner', 'scanner-extended', 'dashboard'];
const MAX_DAYS = 90;
const DAY = 86_400_000;

function day(value) {
  const time = typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value) ? Date.parse(`${value}T00:00:00Z`) : NaN;
  return !Number.isNaN(time) && new Date(time).toISOString().startsWith(value) ? time : null;
}

/** Problems with the exceptions file; empty when every entry is usable today. */
export function acceptanceProblems(file, today) {
  if (!Array.isArray(file?.acceptances)) return ['there is no "acceptances" list'];
  const now = day(today);
  return file.acceptances.flatMap((entry, index) => {
    const name = `entry ${index + 1} (${entry?.id ?? 'no id'})`;
    const problems = [];
    if (!IMAGES.includes(entry?.image)) problems.push(`${name}: image must be one of ${IMAGES.join(', ')}`);
    if (!/^(CVE-\d{4}-\d{4,}|GHSA(-[0-9a-z]{4}){3})$/.test(entry?.id ?? '')) problems.push(`${name}: id must be one CVE or GHSA number`);
    if (typeof entry?.package !== 'string' || !/^[^\s*]+$/.test(entry.package)) problems.push(`${name}: package must be one exact name`);
    if (typeof entry?.reason !== 'string' || entry.reason.trim().length < 20) problems.push(`${name}: reason is missing or too short`);
    if (typeof entry?.confirmed_by !== 'string' || !entry.confirmed_by.trim()) problems.push(`${name}: confirmed_by is missing`);
    const confirmed = day(entry?.confirmed_on);
    if (confirmed === null) problems.push(`${name}: confirmed_on must be a date, YYYY-MM-DD`);
    else if (confirmed > now) problems.push(`${name}: confirmed_on lies in the future`);
    const accepted = day(entry?.accepted);
    const expires = day(entry?.expires);
    if (accepted === null || expires === null) problems.push(`${name}: accepted and expires must be dates, YYYY-MM-DD`);
    else {
      if (accepted > now) problems.push(`${name}: accepted lies in the future`);
      if (expires <= accepted || expires - accepted > MAX_DAYS * DAY) problems.push(`${name}: expires must be 1 to ${MAX_DAYS} days after accepted`);
      if (confirmed !== null && confirmed > expires) problems.push(`${name}: confirmed_on lies after expires`);
      if (expires < now) problems.push(`${name}: expired on ${entry.expires}`);
    }
    return problems;
  });
}

/** Why this is not a complete trivy report of a supported image for this platform; null when it is. */
export function reportProblem(report, arch) {
  if (!report?.Metadata?.OS?.Family) return 'the report names no operating system: this is not a finished image scan';
  if (report.Metadata.OS.EOSL) return `the operating system (${report.Metadata.OS.Family} ${report.Metadata.OS.Name ?? ''}) is past its end of life`;
  const found = report.Metadata.ImageConfig?.architecture;
  if (found !== arch) return `the report is for ${found ?? 'an unknown platform'}, not ${arch}`;
  if (!Array.isArray(report.Results) || !report.Results.some((r) => r.Class === 'os-pkgs')) return 'the report has no package results';
  return null;
}

export function judge(report, image, acceptances) {
  const result = { blocking: [], accepted: [], unfixed: [] };
  for (const { Target, Class, Vulnerabilities } of report.Results) {
    for (const v of Vulnerabilities ?? []) {
      if (v.Severity !== 'HIGH' && v.Severity !== 'CRITICAL') continue;
      const finding = {
        severity: v.Severity, id: v.VulnerabilityID, package: v.PkgName, installed: v.InstalledVersion,
        fixed: v.FixedVersion || '', where: v.PkgPath || Target,
      };
      if (Class === 'os-pkgs' && !finding.fixed && v.Status !== 'fixed') result.unfixed.push(finding);
      else if (acceptances.some((a) => a.image === image && a.id === finding.id && a.package === finding.package)) result.accepted.push(finding);
      else result.blocking.push(finding);
    }
  }
  return result;
}

function main([image, arch, reportFile]) {
  const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
  const stop = (message) => {
    console.log(`::error::${image} ${arch}: ${message}`);
    return 2;
  };
  if (!IMAGES.includes(image) || !['amd64', 'arm64'].includes(arch) || !reportFile) {
    return stop('usage: check-image-scan.mjs <image> <amd64|arm64> <trivy report>');
  }
  // trivy reads these by itself, and would hide findings before this script sees them.
  for (const name of ['.trivyignore', '.trivyignore.yaml', 'trivy.yaml']) {
    if (existsSync(path.join(root, name))) return stop(`${name} is not allowed; use .github/image-scan-acceptances.json`);
  }
  let report;
  let file;
  try {
    report = JSON.parse(readFileSync(reportFile, 'utf8'));
    file = JSON.parse(readFileSync(path.join(root, '.github', 'image-scan-acceptances.json'), 'utf8'));
  } catch (error) {
    return stop(error.message);
  }
  const wrong = reportProblem(report, arch);
  if (wrong) return stop(wrong);
  const problems = acceptanceProblems(file, new Date().toISOString().slice(0, 10));
  if (problems.length > 0) return stop(`.github/image-scan-acceptances.json: ${problems.join('; ')}`);

  const result = judge(report, image, file.acceptances);
  for (const [kind, title] of [['blocking', 'STOPS THE RELEASE'], ['accepted', 'accepted'], ['unfixed', 'operating system, no fix yet']]) {
    for (const f of result[kind]) {
      console.log(`${title}: ${f.severity} ${f.id} ${f.package} ${f.installed} (fixed in: ${f.fixed || 'none'}) ${f.where}`);
    }
  }
  const counts = `${result.blocking.length} blocking, ${result.accepted.length} accepted, ${result.unfixed.length} in the operating system without a fix`;
  if (result.blocking.length > 0) {
    console.log(`::error::${image} ${arch}: HIGH/CRITICAL findings stop the release: ${counts}`);
    return 1;
  }
  console.log(`${image} ${arch}: passes the release rule (HIGH/CRITICAL: ${counts})`);
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
