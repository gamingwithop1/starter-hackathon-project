-- Run once as ACCOUNTADMIN (or equivalent). Timestamps are stored in UTC.
CREATE WAREHOUSE IF NOT EXISTS GATEWAY_WH WAREHOUSE_SIZE='XSMALL' AUTO_SUSPEND=60 AUTO_RESUME=TRUE;
CREATE DATABASE IF NOT EXISTS GEMMA_MON;
CREATE SCHEMA IF NOT EXISTS GEMMA_MON.LOGS;
USE SCHEMA GEMMA_MON.LOGS;

CREATE TABLE IF NOT EXISTS GATEWAY_EVENTS (
  ts TIMESTAMP_NTZ, event STRING, event_id STRING, client STRING, rule STRING, path STRING,
  model STRING, status NUMBER, latency_ms NUMBER, queue_ms NUMBER, ttft_ms NUMBER, judge_ms NUMBER, prompt_chars NUMBER, tokens_out NUMBER,
  cpu_pct FLOAT, ram_pct FLOAT, gemma_rss_mb FLOAT, gemma_cpu_pct FLOAT,
  gpu_util_pct FLOAT, gpu_mem_mb FLOAT, upstream_up BOOLEAN, detail STRING);

-- Upgrading from an earlier version of this project? These are no-ops on a fresh install.
ALTER TABLE GATEWAY_EVENTS ADD COLUMN IF NOT EXISTS model STRING;
ALTER TABLE GATEWAY_EVENTS ADD COLUMN IF NOT EXISTS queue_ms NUMBER;
ALTER TABLE GATEWAY_EVENTS ADD COLUMN IF NOT EXISTS ttft_ms NUMBER;
ALTER TABLE GATEWAY_EVENTS ADD COLUMN IF NOT EXISTS judge_ms NUMBER;
ALTER TABLE GATEWAY_EVENTS ADD COLUMN IF NOT EXISTS gpu_util_pct FLOAT;
ALTER TABLE GATEWAY_EVENTS ADD COLUMN IF NOT EXISTS gpu_mem_mb FLOAT;

-- The shipper is at-least-once, so every view reads through this de-duplicated view.
CREATE OR REPLACE VIEW V_EVENTS AS
SELECT * FROM GATEWAY_EVENTS QUALIFY ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY ts) = 1;

CREATE OR REPLACE VIEW V_EVENTS_LITE AS
SELECT ts, event, rule, status, latency_ms, queue_ms, ttft_ms, judge_ms, model FROM V_EVENTS;

CREATE OR REPLACE VIEW V_JUDGE AS
SELECT ts, event, client, path, judge_ms, detail FROM V_EVENTS
WHERE event IN ('judge_shadow_flag','judge_error','judge_circuit_open','regex_overridden');

CREATE OR REPLACE VIEW V_PROBES AS
SELECT ts, event, latency_ms FROM V_EVENTS WHERE event IN ('probe_ok','probe_failed');

CREATE OR REPLACE VIEW V_TRAFFIC_1M AS
SELECT DATE_TRUNC('minute', ts) AS minute,
  COUNT_IF(event='request_ok') AS ok,
  COUNT_IF(event IN ('attack_blocked','request_blocked','output_blocked')) AS blocked,
  COUNT_IF(event='upstream_error') AS upstream_errors,
  ROUND(AVG(IFF(event='request_ok', latency_ms, NULL))) AS avg_latency_ms,
  ROUND(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY IFF(event='request_ok', latency_ms, NULL))) AS p95_latency_ms
FROM V_EVENTS GROUP BY 1;

CREATE OR REPLACE VIEW V_ATTACKS AS
SELECT ts, event, rule, client, path, status FROM V_EVENTS
WHERE event IN ('attack_blocked','request_blocked','output_blocked');

CREATE OR REPLACE VIEW V_RESOURCES AS
SELECT ts, cpu_pct, ram_pct, gemma_rss_mb, gemma_cpu_pct, gpu_util_pct, gpu_mem_mb, upstream_up
FROM V_EVENTS WHERE event='system_metrics';

CREATE OR REPLACE VIEW V_INCIDENTS AS
SELECT ts, event, detail FROM V_EVENTS
WHERE event IN ('upstream_crash','upstream_down','upstream_hung','judge_circuit_open','upstream_recovered','upstream_restart','monitor_error','gateway_start');

-- Writer: the shipper can only INSERT.
CREATE ROLE IF NOT EXISTS GATEWAY_WRITER;
GRANT USAGE ON WAREHOUSE GATEWAY_WH TO ROLE GATEWAY_WRITER;
GRANT USAGE ON DATABASE GEMMA_MON TO ROLE GATEWAY_WRITER;
GRANT USAGE ON SCHEMA GEMMA_MON.LOGS TO ROLE GATEWAY_WRITER;
GRANT INSERT ON TABLE GEMMA_MON.LOGS.GATEWAY_EVENTS TO ROLE GATEWAY_WRITER;

-- Viewer: dashboard readers see the summary views, not the raw table or V_EVENTS.
CREATE ROLE IF NOT EXISTS GATEWAY_VIEWER;
GRANT USAGE ON WAREHOUSE GATEWAY_WH TO ROLE GATEWAY_VIEWER;
GRANT USAGE ON DATABASE GEMMA_MON TO ROLE GATEWAY_VIEWER;
GRANT USAGE ON SCHEMA GEMMA_MON.LOGS TO ROLE GATEWAY_VIEWER;
GRANT SELECT ON VIEW V_EVENTS_LITE TO ROLE GATEWAY_VIEWER;
GRANT SELECT ON VIEW V_TRAFFIC_1M TO ROLE GATEWAY_VIEWER;
GRANT SELECT ON VIEW V_ATTACKS TO ROLE GATEWAY_VIEWER;
GRANT SELECT ON VIEW V_PROBES TO ROLE GATEWAY_VIEWER;
GRANT SELECT ON VIEW V_JUDGE TO ROLE GATEWAY_VIEWER;
GRANT SELECT ON VIEW V_RESOURCES TO ROLE GATEWAY_VIEWER;
GRANT SELECT ON VIEW V_INCIDENTS TO ROLE GATEWAY_VIEWER;

-- Shipper user (key-pair auth) and an IP allowlist for it:
-- CREATE NETWORK POLICY GATEWAY_SHIPPER_NP ALLOWED_IP_LIST=('<server public IP>');
-- CREATE USER gateway_shipper RSA_PUBLIC_KEY='<paste>' DEFAULT_ROLE=GATEWAY_WRITER NETWORK_POLICY=GATEWAY_SHIPPER_NP;
-- GRANT ROLE GATEWAY_WRITER TO USER gateway_shipper;

-- Retention (optional): keep 90 days.
-- CREATE TASK PURGE_OLD_EVENTS WAREHOUSE=GATEWAY_WH SCHEDULE='USING CRON 0 3 * * * UTC'
--   AS DELETE FROM GEMMA_MON.LOGS.GATEWAY_EVENTS WHERE ts < DATEADD('day', -90, CONVERT_TIMEZONE('UTC', CURRENT_TIMESTAMP())::TIMESTAMP_NTZ);
-- ALTER TASK PURGE_OLD_EVENTS RESUME;

-- Dashboard (Streamlit in Snowflake)
CREATE STAGE IF NOT EXISTS DASH_STAGE;
-- PUT file://dashboard/streamlit_app.py @DASH_STAGE OVERWRITE=TRUE AUTO_COMPRESS=FALSE;
-- CREATE STREAMLIT GEMMA_DASHBOARD ROOT_LOCATION='@GEMMA_MON.LOGS.DASH_STAGE'
--   MAIN_FILE='streamlit_app.py' QUERY_WAREHOUSE=GATEWAY_WH;

-- Alerts (optional; UNTESTED templates). Needs an email notification integration, e.g.:
-- CREATE NOTIFICATION INTEGRATION gateway_email TYPE=EMAIL ENABLED=TRUE ALLOWED_RECIPIENTS=('you@example.com');
-- CREATE ALERT GATEWAY_DOWN_ALERT WAREHOUSE=GATEWAY_WH SCHEDULE='1 MINUTE'
--   IF (EXISTS (SELECT 1 FROM V_INCIDENTS WHERE event IN ('upstream_crash','upstream_down','upstream_hung')
--       AND ts >= DATEADD('minute', -2, CONVERT_TIMEZONE('UTC', CURRENT_TIMESTAMP())::TIMESTAMP_NTZ)))
--   THEN CALL SYSTEM$SEND_EMAIL('gateway_email', 'you@example.com', 'Gemma gateway: upstream down', 'See the dashboard.');
-- CREATE ALERT GATEWAY_SILENT_ALERT WAREHOUSE=GATEWAY_WH SCHEDULE='5 MINUTE'
--   IF (EXISTS (SELECT 1 FROM (SELECT MAX(ts) AS m FROM V_RESOURCES)
--       WHERE m IS NULL OR m < DATEADD('minute', -5, CONVERT_TIMEZONE('UTC', CURRENT_TIMESTAMP())::TIMESTAMP_NTZ)))
--   THEN CALL SYSTEM$SEND_EMAIL('gateway_email', 'you@example.com', 'Gemma gateway: no metrics', 'Gateway or shipper may be down.');
-- CREATE ALERT GATEWAY_ATTACK_SPIKE WAREHOUSE=GATEWAY_WH SCHEDULE='5 MINUTE'
--   IF (EXISTS (SELECT 1 FROM V_ATTACKS WHERE event='attack_blocked'
--       AND ts >= DATEADD('minute', -5, CONVERT_TIMEZONE('UTC', CURRENT_TIMESTAMP())::TIMESTAMP_NTZ) HAVING COUNT(*) > 50))
--   THEN CALL SYSTEM$SEND_EMAIL('gateway_email', 'you@example.com', 'Gemma gateway: attack spike', '50+ blocked attacks in 5 minutes.');
-- CREATE ALERT GATEWAY_JUDGE_ALERT WAREHOUSE=GATEWAY_WH SCHEDULE='1 MINUTE'
--   IF (EXISTS (SELECT 1 FROM V_INCIDENTS WHERE event = 'judge_circuit_open'
--       AND ts >= DATEADD('minute', -2, CONVERT_TIMEZONE('UTC', CURRENT_TIMESTAMP())::TIMESTAMP_NTZ)))
--   THEN CALL SYSTEM$SEND_EMAIL('gateway_email', 'you@example.com', 'Gemma gateway: classifier paused', 'The judge failed repeatedly; check the judge model.');
-- ALTER ALERT GATEWAY_DOWN_ALERT RESUME; ALTER ALERT GATEWAY_SILENT_ALERT RESUME; ALTER ALERT GATEWAY_ATTACK_SPIKE RESUME;
