-- Which migrations does this database already have?
--
-- Run once by scripts/migrate.sh, inside its transaction, on a Code Hardener
-- database that has no `applied_migrations` table: one created by a release that
-- did not record migrations. Each line looks at the schema itself: a migration is
-- recorded only when the tables, columns, indexes, constraints, triggers and policies
-- it adds are there, by name, and the types, defaults and settings named below are as
-- it leaves them. Otherwise it is left out and migrate.sh runs it.
--
-- Not looked at: the definition behind a name, grants and the role of 010b, and rows a
-- migration rewrites. For 015 the rows cannot tell: the dashboard still stores the
-- reason 'accepted_risk', which 015 once replaced.
--
-- The list is closed: 002-031 are all the migrations such a database can have.
-- A later migration needs no line here.

CREATE TABLE public.applied_migrations (
    filename TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    adopted BOOLEAN NOT NULL DEFAULT FALSE
);
COMMENT ON TABLE public.applied_migrations IS 'Files of postgres/migrations/ this database has; a file listed here never runs again (scripts/migrate.sh). adopted: found already present, not run by migrate.sh.';

-- Every table, index, column ('table.column'), constraint and trigger
-- ('table/name'), and policy ('table/name') named is there.
CREATE FUNCTION pg_temp.has(VARIADIC wanted TEXT[]) RETURNS BOOLEAN LANGUAGE sql AS $$
    SELECT bool_and(
        CASE
            WHEN w LIKE '%/%' THEN
                EXISTS (SELECT 1 FROM pg_constraint
                         WHERE conrelid = to_regclass('public.' || split_part(w, '/', 1)) AND conname = split_part(w, '/', 2))
                OR EXISTS (SELECT 1 FROM pg_trigger
                         WHERE tgrelid = to_regclass('public.' || split_part(w, '/', 1)) AND tgname = split_part(w, '/', 2))
                OR EXISTS (SELECT 1 FROM pg_policy
                         WHERE polrelid = to_regclass('public.' || split_part(w, '/', 1)) AND polname = split_part(w, '/', 2))
            WHEN w LIKE '%.%' THEN
                EXISTS (SELECT 1 FROM pg_attribute
                         WHERE attrelid = to_regclass('public.' || split_part(w, '.', 1)) AND attname = split_part(w, '.', 2)
                           AND NOT attisdropped)
            ELSE to_regclass('public.' || w) IS NOT NULL
        END)
    FROM unnest(wanted) AS w
$$;

CREATE FUNCTION pg_temp.column_type(t TEXT, c TEXT) RETURNS TEXT LANGUAGE sql AS $$
    SELECT format_type(atttypid, atttypmod) FROM pg_attribute
     WHERE attrelid = to_regclass('public.' || t) AND attname = c AND NOT attisdropped
$$;

CREATE FUNCTION pg_temp.not_null(t TEXT, c TEXT) RETURNS BOOLEAN LANGUAGE sql AS $$
    SELECT attnotnull FROM pg_attribute
     WHERE attrelid = to_regclass('public.' || t) AND attname = c AND NOT attisdropped
$$;

CREATE FUNCTION pg_temp.constraint_has(t TEXT, c TEXT, part TEXT) RETURNS BOOLEAN LANGUAGE sql AS $$
    SELECT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = to_regclass('public.' || t) AND conname = c
                      AND strpos(pg_get_constraintdef(oid), part) > 0)
$$;

INSERT INTO public.applied_migrations (filename, adopted)
SELECT filename, TRUE
  FROM (VALUES
    ('002_webhook_dispatcher.sql', pg_temp.has(
        'webhooks.project_id', 'webhooks.headers', 'idx_webhooks_project_id',
        'webhook_deliveries.attempts', 'webhook_deliveries.success', 'webhook_deliveries.created_at',
        'webhook_deliveries.next_retry_at', 'webhook_deliveries.error_message', 'webhook_deliveries.event',
        'idx_webhook_deliveries_webhook_id', 'idx_webhook_deliveries_success',
        'idx_webhook_deliveries_created_at', 'idx_webhook_deliveries_next_retry')),
    ('003_test_generator.sql', pg_temp.has(
        'code_analysis_results', 'brd_analysis_results', 'generated_test_cases',
        'idx_code_analysis_project', 'idx_code_analysis_status', 'idx_code_analysis_created_at',
        'idx_brd_analysis_project', 'idx_brd_analysis_status', 'idx_brd_analysis_created_at',
        'idx_test_cases_project', 'idx_test_cases_category', 'idx_test_cases_owasp',
        'idx_test_cases_cwe', 'idx_test_cases_priority')
        -- its three updated_at triggers
        AND (SELECT count(*) = 3 FROM pg_trigger
              WHERE NOT tgisinternal
                AND tgfoid = to_regproc('public.update_updated_at_column')
                AND tgrelid IN (to_regclass('public.code_analysis_results'),
                                to_regclass('public.brd_analysis_results'),
                                to_regclass('public.generated_test_cases')))),
    ('004_github_integration.sql', pg_temp.has(
        'github_connections', 'github_oauth_states', 'github_repositories', 'github_webhook_events',
        'idx_github_connections_user_id', 'idx_github_oauth_states_state_token',
        'idx_github_repositories_user_id', 'idx_github_repositories_github_repo_id',
        'github_connections/github_connections_updated_at', 'github_repositories/github_repositories_updated_at')),
    ('005_defectdojo_integration.sql', pg_temp.has(
        'projects.defectdojo_product_id', 'idx_projects_dd_product',
        'scans.defectdojo_engagement_id', 'idx_scans_dd_engagement', 'scans.n8n_execution_id')),
    ('006_findings_dismissed_comment.sql', pg_temp.has(
        'findings.dismissed_comment', 'findings.dismissed_at', 'idx_findings_dismissed')),
    ('007_combined.sql', pg_temp.has(
        'scans.updated_at', 'scans.duration', 'scans.profile', 'scans.scanners_executed',
        'projects.last_scan_id', 'projects.last_scan_at', 'projects.last_score',
        'findings.project_id', 'findings.scanner', 'findings.metadata', 'idx_findings_project_id',
        'reports.report_content', 'reports.content_type',
        'badges.user_id', 'badges.is_public', 'badges.config', 'badges.updated_at', 'badges.token',
        'badges/badges_token_key', 'idx_badges_token', 'idx_badges_user_id',
        'teams', 'team_members.team_id', 'team_members.status', 'team_members.updated_at',
        'idx_team_members_team_id', 'idx_team_members_user_id',
        'team_invites', 'idx_team_invites_team_id', 'idx_team_invites_token',
        'notifications', 'idx_notifications_user_id', 'idx_notifications_unread',
        'notification_preferences', 'subscriptions', 'idx_subscriptions_user_id', 'idx_subscriptions_status',
        'invoices', 'idx_invoices_user_id', 'payment_methods', 'idx_payment_methods_user_id')),
    ('008_oauth_audit_log.sql', pg_temp.has(
        'oauth_audit_log', 'idx_oauth_audit_user_id', 'idx_oauth_audit_timestamp',
        'idx_oauth_audit_event_type', 'idx_oauth_audit_result', 'idx_oauth_audit_user_timestamp')),
    ('009_widen_finding_columns.sql', (
        SELECT bool_and(COALESCE(pg_temp.column_type('findings', c) = 'text', FALSE))
          FROM unnest(ARRAY['title', 'file_path', 'rule_id', 'cwe_id', 'owasp_category',
                            'scanner', 'tool_name', 'severity', 'status']) AS c)),
    ('010_dual_scoring.sql', pg_temp.has(
        'scans.score_raw', 'finding_suppressions', 'finding_suppressions.target_status', 'idx_suppressions_project', 'idx_suppressions_active',
        'finding_suppressions/update_finding_suppressions_updated_at')),
    ('010b_row_level_security.sql', pg_temp.has(
        'projects/projects_tenant_isolation', 'scans/scans_tenant_isolation',
        'findings/findings_tenant_isolation', 'attestations/attestations_tenant_isolation',
        'api_keys/api_keys_tenant_isolation', 'policies/policies_tenant_isolation')
        -- a policy does nothing while row level security is off
        AND (SELECT count(*) = 6 FROM pg_class
              WHERE relrowsecurity AND relforcerowsecurity
                AND oid IN (to_regclass('public.projects'), to_regclass('public.scans'),
                            to_regclass('public.findings'), to_regclass('public.attestations'),
                            to_regclass('public.api_keys'), to_regclass('public.policies')))),
    ('011_ai_code_quality.sql', pg_temp.has(
        'scans.mutation_score', 'scans.license_risk_count', 'scans.hallucinated_package_count')),
    ('012_finding_enrichment.sql', pg_temp.has(
        'findings.exploitability', 'findings.reachable', 'findings.dataflow_match', 'findings.llm_verified',
        'idx_findings_exploitability', 'idx_findings_reachable', 'scans.code_analysis_summary')),
    ('013_findings_updated_at.sql', pg_temp.has(
        'findings.updated_at', 'findings/update_findings_updated_at')),
    ('014_deduplicate_findings.sql', pg_temp.has('idx_findings_unique_per_scan')),
    ('015_quality_terminology.sql', pg_temp.has('scans.quality_level') AND NOT pg_temp.has('scans.risk_level')
        AND COALESCE((SELECT pg_get_expr(d.adbin, d.adrelid) LIKE '''deferred''%'
                        FROM pg_attrdef d JOIN pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum
                       WHERE d.adrelid = to_regclass('public.finding_suppressions') AND a.attname = 'target_status'), FALSE)),
    ('016_project_scan_context.sql', pg_temp.has(
        'projects.target_url', 'projects.container_image', 'projects.openapi_spec_path',
        'projects.auth_config', 'projects.registry_credentials_id', 'idx_projects_target_url',
        'registry_credentials', 'idx_registry_credentials_user',
        'projects/fk_projects_registry_credentials', 'projects/chk_auth_config_password_encrypted',
        'registry_credentials/update_registry_credentials_updated_at')),
    ('017_fix_fk_constraints.sql',
        COALESCE(pg_temp.column_type('registry_credentials', 'user_id') = 'uuid', FALSE)
        -- the foreign key has one name from init.sql and another from 017
        AND EXISTS (SELECT 1 FROM pg_constraint
                     WHERE conrelid = to_regclass('public.registry_credentials') AND contype = 'f'
                       AND confrelid = to_regclass('public.users') AND confdeltype = 'c')
        AND pg_temp.constraint_has('findings', 'findings_dismissed_by_fkey', 'ON DELETE SET NULL')),
    ('018_database_hardening.sql', pg_temp.has(
        'idx_findings_scan_status', 'idx_findings_project_status_severity',
        'idx_scans_project_status_created', 'idx_findings_tool_name',
        'findings/chk_findings_status', 'findings/chk_findings_severity',
        'findings/chk_findings_exploitability', 'findings/chk_findings_dataflow', 'scans/chk_scans_status',
        'badges/update_badges_updated_at', 'teams/update_teams_updated_at',
        'team_members/update_team_members_updated_at', 'notifications/update_notifications_updated_at',
        'notification_preferences/update_notification_preferences_updated_at',
        'subscriptions/update_subscriptions_updated_at', 'schema_migrations')),
    ('019_sso_gdpr_tables.sql', pg_temp.has(
        'sso_configurations', 'idx_sso_configurations_team_id',
        'sso_sessions', 'idx_sso_sessions_request_id', 'idx_sso_sessions_config_status', 'idx_sso_sessions_user_id',
        'processing_records', 'idx_processing_records_user_id', 'idx_processing_records_created_at',
        'users.sso_provider', 'users.sso_subject_id', 'idx_users_sso')),
    ('023_llm_assurance_scanners.sql', pg_temp.has(
        'threat_models', 'candidate_patches', 'idx_candidate_patches_finding', 'idx_candidate_patches_scan',
        'projects.llm_analysis_enabled')),
    ('024_saml_replay_protection.sql', pg_temp.has(
        'saml_assertion_replay', 'saml_assertion_replay/uq_saml_assertion_replay',
        'idx_saml_assertion_replay_expires_at', 'sso_sessions.updated_at', 'uq_sso_sessions_pending_request')),
    ('025_llm_disclosure_correction.sql', COALESCE((
        SELECT col_description(attrelid, attnum) LIKE '%REQ-SB-073%' FROM pg_attribute
         WHERE attrelid = to_regclass('public.projects') AND attname = 'llm_analysis_enabled'), FALSE)),
    ('026_scan_coverage.sql', pg_temp.has(
        'scans.coverage_assessment', 'scans.coverage_evaluated', 'scans.coverage_gap_count',
        'scans.coverage_executed_count', 'scans.coverage_total_scanners', 'idx_scans_coverage_gap')),
    ('027_consent_three_state.sql', pg_temp.has(
        'projects.llm_analysis_consent', 'projects/projects_llm_analysis_consent_check',
        'consent_events', 'idx_consent_events_project', 'consent_events/consent_events_append_only',
        'scans.consent_at_dispatch', 'scans/scans_consent_at_dispatch', 'scans/scans_consent_at_dispatch_frozen')
        AND COALESCE(pg_temp.not_null('projects', 'llm_analysis_consent'), FALSE)
        AND COALESCE((SELECT attgenerated = 's' FROM pg_attribute
                       WHERE attrelid = to_regclass('public.projects') AND attname = 'llm_analysis_enabled'), FALSE)),
    ('028_api_keys_updated_at.sql', pg_temp.has('api_keys.updated_at', 'api_keys/update_api_keys_updated_at')
        AND COALESCE(pg_temp.not_null('api_keys', 'updated_at'), FALSE)),
    ('029_registry_credentials_name_optional.sql',
        COALESCE(NOT pg_temp.not_null('registry_credentials', 'name'), FALSE)),
    ('030_scan_status_and_dataflow_values.sql',
        pg_temp.constraint_has('findings', 'chk_findings_dataflow', 'no_match')
        AND pg_temp.constraint_has('scans', 'chk_scans_status', 'queued')),
    ('031_project_test_run_settings.sql', pg_temp.has(
        'projects.python_test_extras', 'projects.pytest_timeout_seconds',
        'projects/chk_projects_python_test_extras', 'projects/chk_projects_pytest_timeout_seconds'))
  ) AS known(filename, present)
 WHERE present;
