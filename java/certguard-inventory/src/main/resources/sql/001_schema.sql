-- Certificate Guard inventory schema (PostgreSQL 17).
-- Applied by the inventory service at every startup (embedded in its jar). Every statement must be re-runnable.

-- ---------------------------------------------------------------------------------------------
-- Settings the SQL view needs (written by the inventory service from its environment at startup).
-- ---------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS collector_settings (
  key         text PRIMARY KEY,
  value       text NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now()
);
INSERT INTO collector_settings(key, value) VALUES ('recent_window_seconds', '120') ON CONFLICT (key) DO NOTHING;

-- ---------------------------------------------------------------------------------------------
-- Identity registry (logical identities, declared by operators through the API or a seed file).
-- ---------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS identities (
  principal           text PRIMARY KEY,
  cn                  text,
  tenant              text,
  owner               text,
  identity_type       text NOT NULL CHECK (identity_type IN ('APPLICATION','BROKER','CONTROLLER','ADMIN')),
  expected_ips        inet[] NOT NULL DEFAULT '{}',
  reserved            boolean NOT NULL DEFAULT false,
  expected_issuer_dn  text,
  registered_at       timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now(),
  status              text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE','OFFBOARDED')),
  offboarded_at       timestamptz
);

-- ---------------------------------------------------------------------------------------------
-- Certificates: one row per unique SHA-256 fingerprint.
-- ---------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS certificates (
  fingerprint_sha256            text PRIMARY KEY,
  public_key_fingerprint_sha256 text,
  public_key_algorithm          text,
  public_key_size               integer,
  serial_number                 text,          -- decimal text
  serial_number_hex             text,
  subject_dn                    text,
  cn                            text,
  sans                          text[] NOT NULL DEFAULT '{}',
  issuer_dn                     text,
  not_before                    timestamptz,
  not_after                     timestamptz,
  key_usage                     text[] NOT NULL DEFAULT '{}',
  extended_key_usage            text[] NOT NULL DEFAULT '{}',
  crl_distribution_points       text[] NOT NULL DEFAULT '{}',
  ocsp_urls                     text[] NOT NULL DEFAULT '{}',
  ca_issuers_urls               text[] NOT NULL DEFAULT '{}',
  signature_algorithm           text,
  version                       integer,
  pem                           text,
  principal                     text,          -- principal most recently resolved for this certificate
  certificate_type              text NOT NULL DEFAULT 'UNKNOWN' CHECK (certificate_type IN ('APPLICATION','BROKER','CONTROLLER','ADMIN','UNKNOWN')),
  lifecycle_status              text NOT NULL DEFAULT 'ACTIVE' CHECK (lifecycle_status IN ('ACTIVE','RETIRED')),
  retired_at                    timestamptz,
  first_seen                    timestamptz NOT NULL DEFAULT now(),
  last_seen                     timestamptz NOT NULL DEFAULT now(),
  observation_count             bigint NOT NULL DEFAULT 0,
  last_outcome                  text,
  last_policy_decision          text,
  last_policy_mode              text,
  last_policy_version           text,
  last_policy_rule              text,
  updated_at                    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS certificates_principal_idx ON certificates(principal);
CREATE INDEX IF NOT EXISTS certificates_cn_idx        ON certificates(cn);
CREATE INDEX IF NOT EXISTS certificates_issuer_idx    ON certificates(issuer_dn);
CREATE INDEX IF NOT EXISTS certificates_pubkey_idx    ON certificates(public_key_fingerprint_sha256);
CREATE INDEX IF NOT EXISTS certificates_not_after_idx ON certificates(not_after);

-- ---------------------------------------------------------------------------------------------
-- Observations: append-only, one row per received event (idempotent on event_id).
-- ---------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS certificate_observations (
  id                  bigserial PRIMARY KEY,
  event_id            text NOT NULL,
  event_type          text NOT NULL,
  observed_at         timestamptz NOT NULL,
  received_at         timestamptz NOT NULL DEFAULT now(),
  node_id             text,
  node_fqdn           text,
  node_role           text,
  listener            text,
  principal           text,
  source_ip           inet,
  source_port         integer,
  tls_protocol        text,
  tls_cipher          text,
  tls_session_id      text,
  tls_resumed         boolean,
  handshake_observed  boolean,
  connection_id       text,
  outcome             text,
  reason              text,
  policy_version      text,
  policy_mode         text,
  policy_decision     text,
  policy_rule         text,
  policy_expected_ips text[],
  count               integer NOT NULL DEFAULT 1,
  fingerprint_sha256  text REFERENCES certificates(fingerprint_sha256),
  chain               jsonb,
  metrics             jsonb,       -- EXTENSION_HEALTH payload
  claimed_principal   text         -- observation-only examples: identity a certificate claims, not an authenticated principal
);
ALTER TABLE certificate_observations ADD COLUMN IF NOT EXISTS claimed_principal text;
CREATE UNIQUE INDEX IF NOT EXISTS certificate_observations_event_id_uq ON certificate_observations(event_id);
CREATE INDEX IF NOT EXISTS certificate_observations_fp_time_idx   ON certificate_observations(fingerprint_sha256, observed_at DESC);
CREATE INDEX IF NOT EXISTS certificate_observations_time_idx      ON certificate_observations(observed_at DESC);
CREATE INDEX IF NOT EXISTS certificate_observations_type_time_idx ON certificate_observations(event_type, observed_at DESC);
CREATE INDEX IF NOT EXISTS certificate_observations_node_idx      ON certificate_observations(node_fqdn, observed_at DESC);

-- ---------------------------------------------------------------------------------------------
-- Where each certificate was seen from / on.
-- ---------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS certificate_sources (
  fingerprint_sha256  text NOT NULL REFERENCES certificates(fingerprint_sha256),
  source_ip           inet NOT NULL,
  node_fqdn           text NOT NULL DEFAULT '',
  listener            text NOT NULL DEFAULT '',
  first_seen          timestamptz NOT NULL,
  last_seen           timestamptz NOT NULL,
  observation_count   bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (fingerprint_sha256, source_ip, node_fqdn, listener)
);
CREATE INDEX IF NOT EXISTS certificate_sources_ip_idx ON certificate_sources(source_ip);

-- ---------------------------------------------------------------------------------------------
-- Certificates registered for an identity (legitimate rotation = every certificate registered).
-- ---------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS identity_certificates (
  principal            text NOT NULL REFERENCES identities(principal) ON DELETE CASCADE,
  fingerprint_sha256   text NOT NULL,
  registration_status  text NOT NULL DEFAULT 'REGISTERED' CHECK (registration_status IN ('REGISTERED','RETIRED')),
  registered_at        timestamptz NOT NULL DEFAULT now(),
  retired_at           timestamptz,
  valid_until_overlap  timestamptz,
  PRIMARY KEY (principal, fingerprint_sha256)
);
CREATE INDEX IF NOT EXISTS identity_certificates_fp_idx ON identity_certificates(fingerprint_sha256);

-- ---------------------------------------------------------------------------------------------
-- CA revocation status (never derived from anything but a validated CRL of the right issuer).
-- ---------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS revocation_status (
  fingerprint_sha256  text PRIMARY KEY REFERENCES certificates(fingerprint_sha256),
  status              text NOT NULL CHECK (status IN ('REVOKED','NOT_REVOKED_AS_OF_LAST_CHECK','UNKNOWN','CRL_UNAVAILABLE','CRL_STALE','CRL_NOT_CONFIGURED')),
  source              text,
  revocation_date     timestamptz,
  revocation_reason   text,
  last_checked        timestamptz,
  crl_this_update     timestamptz,
  crl_next_update     timestamptz,
  crl_number          text,
  status_since        timestamptz NOT NULL DEFAULT now(),
  updated_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS revocation_status_status_idx ON revocation_status(status);

CREATE TABLE IF NOT EXISTS revocation_history (
  id                  bigserial PRIMARY KEY,
  fingerprint_sha256  text NOT NULL,
  old_status          text,
  new_status          text NOT NULL,
  source              text,
  revocation_date     timestamptz,
  revocation_reason   text,
  crl_number          text,
  crl_this_update     timestamptz,
  changed_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS revocation_history_fp_idx ON revocation_history(fingerprint_sha256, changed_at DESC);

-- Per-issuer CRL state (last accepted CRL kept for rollback protection and restart continuity).
CREATE TABLE IF NOT EXISTS crl_issuers (
  issuer_dn           text PRIMARY KEY,
  url                 text,
  issuer_cert_file    text,
  status              text NOT NULL DEFAULT 'NEVER_FETCHED' CHECK (status IN ('NEVER_FETCHED','FRESH','STALE','UNAVAILABLE','MISCONFIGURED')),
  last_success_at     timestamptz,
  last_failure_at     timestamptz,
  last_error          text,
  last_outcome        text,
  crl_number          text,
  this_update         timestamptz,
  next_update         timestamptz,
  revoked_count       integer,
  crl_der             bytea,
  updated_at          timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS crl_fetches (
  id             bigserial PRIMARY KEY,
  url            text NOT NULL,
  issuer_dn      text,
  started_at     timestamptz NOT NULL,
  finished_at    timestamptz,
  http_status    integer,
  bytes          integer,
  outcome        text NOT NULL CHECK (outcome IN ('OK','SIGNATURE_INVALID','STALE','TOO_LARGE','TIMEOUT','ERROR','ROLLBACK_REJECTED','WRONG_ISSUER','NOT_YET_VALID')),
  crl_number     text,
  this_update    timestamptz,
  next_update    timestamptz,
  revoked_count  integer,
  error          text
);
CREATE INDEX IF NOT EXISTS crl_fetches_issuer_time_idx ON crl_fetches(issuer_dn, started_at DESC);

-- ---------------------------------------------------------------------------------------------
-- Security alerts (idempotent on alert_key).
-- ---------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS security_alerts (
  id                  bigserial PRIMARY KEY,
  alert_key           text NOT NULL UNIQUE,
  alert_type          text NOT NULL,
  severity            text NOT NULL CHECK (severity IN ('CRITICAL','HIGH','WARNING','INFO')),
  fingerprint_sha256  text,
  principal           text,
  source_ip           inet,
  details             jsonb NOT NULL DEFAULT '{}'::jsonb,
  first_raised        timestamptz NOT NULL DEFAULT now(),
  last_raised         timestamptz NOT NULL DEFAULT now(),
  occurrences         bigint NOT NULL DEFAULT 1,
  status              text NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN','RESOLVED')),
  resolved_at         timestamptz,
  resolved_reason     text
);
CREATE INDEX IF NOT EXISTS security_alerts_status_type_idx ON security_alerts(status, alert_type);
CREATE INDEX IF NOT EXISTS security_alerts_fp_idx          ON security_alerts(fingerprint_sha256);
CREATE INDEX IF NOT EXISTS security_alerts_last_raised_idx ON security_alerts(last_raised DESC);

-- ---------------------------------------------------------------------------------------------
-- Collector self-monitoring.
-- ---------------------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS collector_metrics (
  key         text PRIMARY KEY,
  value       double precision NOT NULL,
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS collector_health (
  id                   integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  updated_at           timestamptz NOT NULL DEFAULT now(),
  started_at           timestamptz,
  last_ingest_at       timestamptz,
  queue_size           integer NOT NULL DEFAULT 0,
  queue_capacity       integer NOT NULL DEFAULT 0,
  received_total       bigint NOT NULL DEFAULT 0,
  persisted_total      bigint NOT NULL DEFAULT 0,
  duplicate_total      bigint NOT NULL DEFAULT 0,
  invalid_total        bigint NOT NULL DEFAULT 0,
  dropped_total        bigint NOT NULL DEFAULT 0,
  db_ok                boolean NOT NULL DEFAULT false,
  writer_alive         boolean NOT NULL DEFAULT false,
  last_crl_refresh_at  timestamptz,
  last_crl_failure_at  timestamptz,
  version              text
);

-- ---------------------------------------------------------------------------------------------
-- Views used by Grafana and the read API.
-- ---------------------------------------------------------------------------------------------
DROP VIEW IF EXISTS v_certificate_inventory;
CREATE VIEW v_certificate_inventory AS
WITH settings AS (
  SELECT COALESCE((SELECT value::int FROM collector_settings WHERE key = 'recent_window_seconds'), 120) AS recent_window_seconds
),
ranked AS (
  -- Rotation is ranked only among the certificates that legitimately represent the principal: when the identity has
  -- registered certificates, unregistered ones are excluded (UNREGISTERED); when the identity declares an expected
  -- issuer (machines, administrators), certificates from another CA are excluded (UNEXPECTED_ISSUER). Otherwise an
  -- unauthorised but newer certificate would be reported as the CURRENT one.
  SELECT c.fingerprint_sha256,
         e.exclusion,
         count(*) FILTER (WHERE c.lifecycle_status = 'ACTIVE' AND e.exclusion IS NULL)
           OVER (PARTITION BY COALESCE(c.principal, 'cn:' || COALESCE(c.cn, '?'))) AS group_size,
         CASE WHEN c.lifecycle_status = 'ACTIVE' AND e.exclusion IS NULL
              THEN row_number() OVER (PARTITION BY COALESCE(c.principal, 'cn:' || COALESCE(c.cn, '?')),
                                                   (c.lifecycle_status = 'ACTIVE' AND e.exclusion IS NULL)
                                      ORDER BY c.not_before DESC NULLS LAST, c.first_seen DESC)
         END AS active_rank
  FROM certificates c
  LEFT JOIN identities i ON i.principal = c.principal
  CROSS JOIN LATERAL (
    SELECT CASE
      WHEN i.expected_issuer_dn IS NOT NULL AND c.issuer_dn IS DISTINCT FROM i.expected_issuer_dn THEN 'UNEXPECTED_ISSUER'
      WHEN EXISTS (SELECT 1 FROM identity_certificates ic WHERE ic.principal = c.principal AND ic.registration_status = 'REGISTERED')
       AND NOT EXISTS (SELECT 1 FROM identity_certificates ic WHERE ic.principal = c.principal AND ic.fingerprint_sha256 = c.fingerprint_sha256)
        THEN 'UNREGISTERED'
    END AS exclusion
  ) e
),
src AS (
  SELECT fingerprint_sha256,
         string_agg(DISTINCT host(source_ip), ', ' ORDER BY host(source_ip)) AS observed_ips,
         count(DISTINCT source_ip) AS observed_ip_count,
         string_agg(DISTINCT NULLIF(node_fqdn, ''), ', ' ORDER BY NULLIF(node_fqdn, '')) AS observed_nodes,
         string_agg(DISTINCT NULLIF(listener, ''), ', ' ORDER BY NULLIF(listener, '')) AS observed_listeners
  FROM certificate_sources GROUP BY fingerprint_sha256
),
reg AS (
  SELECT fingerprint_sha256,
         min(registration_status) AS registration_status,  -- REGISTERED wins over RETIRED
         max(valid_until_overlap) AS valid_until_overlap,
         string_agg(principal, ', ') AS registered_principals
  FROM identity_certificates GROUP BY fingerprint_sha256
),
alerts AS (
  SELECT fingerprint_sha256, count(*) AS open_alerts,
         string_agg(DISTINCT alert_type, ', ' ORDER BY alert_type) AS open_alert_types
  FROM security_alerts WHERE status = 'OPEN' AND fingerprint_sha256 IS NOT NULL GROUP BY fingerprint_sha256
)
SELECT
  c.principal,
  c.cn,
  i.tenant,
  i.owner,
  COALESCE(i.identity_type, c.certificate_type) AS certificate_type,
  i.status AS identity_status,
  c.issuer_dn,
  c.serial_number,
  c.serial_number_hex,
  c.fingerprint_sha256,
  c.public_key_fingerprint_sha256,
  c.public_key_algorithm,
  c.public_key_size,
  c.subject_dn,
  array_to_string(c.sans, ', ') AS sans,
  c.not_before,
  c.not_after,
  floor(extract(epoch FROM (c.not_after - now())) / 86400)::int AS remaining_days,
  CASE
    WHEN c.not_after IS NULL THEN 'UNKNOWN'
    WHEN c.not_after <= now() THEN 'EXPIRED'
    WHEN c.not_after <= now() + interval '1 day'  THEN '1_DAY'
    WHEN c.not_after <= now() + interval '7 days' THEN '7_DAYS'
    WHEN c.not_after <= now() + interval '15 days' THEN '15_DAYS'
    WHEN c.not_after <= now() + interval '30 days' THEN '30_DAYS'
    WHEN c.not_after <= now() + interval '60 days' THEN '60_DAYS'
    WHEN c.not_after <= now() + interval '90 days' THEN '90_DAYS'
    ELSE 'OVER_90_DAYS'
  END AS expiry_bucket,
  COALESCE(rs.status, 'UNKNOWN') AS revocation_status,
  rs.source AS revocation_source,
  rs.revocation_date,
  rs.revocation_reason,
  rs.last_checked AS revocation_last_checked,
  rs.crl_number,
  c.lifecycle_status,
  c.retired_at,
  c.last_policy_decision,
  c.last_policy_mode,
  c.last_policy_version,
  c.last_policy_rule,
  c.first_seen,
  c.last_seen,
  c.observation_count,
  s.observed_ips,
  COALESCE(s.observed_ip_count, 0) AS observed_ip_count,
  s.observed_nodes AS observed_brokers,
  s.observed_listeners AS listeners,
  c.last_outcome,
  CASE
    WHEN c.lifecycle_status = 'RETIRED' THEN 'RETIRED'
    WHEN r.exclusion IS NOT NULL THEN r.exclusion
    WHEN r.group_size = 1 THEN 'SINGLE'
    WHEN r.active_rank = 1 THEN 'CURRENT'
    WHEN reg.valid_until_overlap IS NOT NULL AND reg.valid_until_overlap > now() THEN 'OVERLAP'
    ELSE 'SUPERSEDED'
  END AS rotation_status,
  COALESCE(reg.registration_status, 'UNREGISTERED') AS registration_status,
  reg.valid_until_overlap,
  reg.registered_principals,
  (c.last_seen >= now() - make_interval(secs => st.recent_window_seconds)) AS active_recently,
  st.recent_window_seconds,
  COALESCE(a.open_alerts, 0) AS open_alerts,
  a.open_alert_types,
  array_to_string(c.crl_distribution_points, ', ') AS crl_distribution_points,
  array_to_string(c.key_usage, ', ') AS key_usage,
  array_to_string(c.extended_key_usage, ', ') AS extended_key_usage,
  c.signature_algorithm
FROM certificates c
CROSS JOIN settings st
JOIN ranked r ON r.fingerprint_sha256 = c.fingerprint_sha256
LEFT JOIN identities i ON i.principal = c.principal
LEFT JOIN revocation_status rs ON rs.fingerprint_sha256 = c.fingerprint_sha256
LEFT JOIN src s ON s.fingerprint_sha256 = c.fingerprint_sha256
LEFT JOIN reg ON reg.fingerprint_sha256 = c.fingerprint_sha256
LEFT JOIN alerts a ON a.fingerprint_sha256 = c.fingerprint_sha256;

-- Latest EXTENSION_HEALTH report per node.
DROP VIEW IF EXISTS v_extension_health_latest;
CREATE VIEW v_extension_health_latest AS
SELECT DISTINCT ON (node_fqdn)
  node_fqdn, node_id, node_role, observed_at, received_at,
  metrics->>'mode' AS mode,
  metrics->>'policyVersion' AS policy_version,
  (metrics->>'queueSize')::bigint AS queue_size,
  (metrics->>'queueCapacity')::bigint AS queue_capacity,
  (metrics->>'emitted')::bigint AS emitted,
  (metrics->>'dropped')::bigint AS dropped,
  (metrics->>'sendFailures')::bigint AS send_failures,
  (metrics->>'buildCalls')::bigint AS build_calls,
  (metrics->>'dedupHits')::bigint AS dedup_hits,
  metrics->'revocationSnapshot'->>'status' AS revocation_snapshot_status,
  metrics->'revocationSnapshot'->>'crlNumber' AS revocation_snapshot_crl_number,
  (metrics->'revocationSnapshot'->>'nextUpdate')::timestamptz AS revocation_snapshot_next_update,
  (metrics->'revocationSnapshot'->>'revokedCount')::bigint AS revocation_snapshot_revoked_count,
  extract(epoch FROM (now() - observed_at))::bigint AS age_seconds,
  metrics
FROM certificate_observations
WHERE event_type = 'EXTENSION_HEALTH'
ORDER BY node_fqdn, observed_at DESC;
