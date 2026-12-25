/**
 * MQTT → PostgreSQL bridge for the FastAPI CyberTwin API (cybertwin_registry).
 * Writes simulator traffic into `devices` (get-or-create), `telemetry`, and selective `alerts`.
 *
 * Env:
 *   DATABASE_URL or CYBERTWIN_DATABASE_URL — full URL (preferred), e.g.
 *     postgresql://cybertwin:cybertwin_pw@postgres:5432/cybertwin_registry
 *   POSTGRES_HOST, POSTGRES_PORT, POSTGRES_USER, POSTGRES_PASSWORD, POSTGRES_DB — if no URL
 *   MQTT_URL — `mqtt://mqtt:1883` (default in docker-compose) matches simulator port; use `mqtts://mqtt:8883` + `/app/certs` for TLS.
 *   CYBERTWIN_ATTACK_ALERT_COOLDOWN_MS — min gap between attack alerts per device+type (default 60000)
 *   CYBERTWIN_ATTACK_ALLOWLIST_PATH — optional path to JSON array of entity ids (default ./attack-demo-allowlist.json)
 *   CYBERTWIN_ATTACK_ALLOWLIST_OFF=1 — ignore allowlist (any whitelisted node may emit attacks)
 *   CYBERTWIN_CLOSE_ATTACK_ALERT_AFTER_ISOLATE=1 — after auto-isolate on simulator Attack JSON, mark the new alert closed (legacy containment). Default "0" keeps alerts **open** so the dashboard shows them.
 */
require('dotenv').config();

const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const mqtt = require('mqtt');
const { Pool } = require('pg');

/** Same canonical ids as frontend/src/lib/constants.ts (see infra/whitelisted-device-ids.json). */
const WHITELIST_PATH = path.join(__dirname, 'whitelisted-device-ids.json');
let WHITELISTED_DEVICE_IDS;
try {
  WHITELISTED_DEVICE_IDS = JSON.parse(fs.readFileSync(WHITELIST_PATH, 'utf8'));
} catch (e) {
  console.error('❌ Missing or invalid whitelisted-device-ids.json next to bridge.js:', e.message);
  process.exit(1);
}
const WHITELIST_SET = new Set(WHITELISTED_DEVICE_IDS.map((id) => String(id).trim().toLowerCase()));

/** Lab-only: MQTT Attack payloads from other devices are ignored so UI matches docker-compose.attacks.yml. */
let ATTACK_ENTITY_ALLOWLIST = null;
if (process.env.CYBERTWIN_ATTACK_ALLOWLIST_OFF !== '1') {
  try {
    const ap = process.env.CYBERTWIN_ATTACK_ALLOWLIST_PATH
      ? path.resolve(process.env.CYBERTWIN_ATTACK_ALLOWLIST_PATH)
      : path.join(__dirname, 'attack-demo-allowlist.json');
    if (fs.existsSync(ap)) {
      const raw = JSON.parse(fs.readFileSync(ap, 'utf8'));
      if (Array.isArray(raw) && raw.length > 0) {
        ATTACK_ENTITY_ALLOWLIST = new Set(
          raw.map((x) =>
            String(x)
              .trim()
              .toLowerCase()
              .replace(/\//g, '.'),
          ),
        );
        console.log(
          `✅ Attack alert allowlist active: ${ATTACK_ENTITY_ALLOWLIST.size} ids (${path.relative(process.cwd(), ap) || ap})`,
        );
      }
    } else {
      console.warn(
        '⚠️ attack-demo-allowlist.json not found next to bridge.js — any whitelisted simulator may create attack alerts',
      );
    }
  } catch (e) {
    console.warn(`⚠️ Could not load attack allowlist: ${e.message}`);
  }
}

const MQTT_URL = process.env.MQTT_URL || 'mqtts://mqtt:8883';

const useTls = /^mqtts:/i.test(MQTT_URL);

/** Plain `mqtt://` uses the same anonymous listener as IoT simulators (port 1883) — avoids TLS client-cert failures in local Docker. */
const mqttOptions = useTls
  ? {
      ca: fs.readFileSync('/app/certs/ca.crt'),
      cert: fs.readFileSync('/app/certs/backend.crt'),
      key: fs.readFileSync('/app/certs/backend.key'),
      rejectUnauthorized: false,
    }
  : {};

console.log(useTls ? `🔐 MQTT using TLS (${MQTT_URL})` : `📡 MQTT plain (${MQTT_URL}) — same listener as IoT simulators`);

function pgPoolConfig() {
  const url = (process.env.DATABASE_URL || process.env.CYBERTWIN_DATABASE_URL || '').trim();
  if (url) {
    return { connectionString: url };
  }
  return {
    host: (process.env.POSTGRES_HOST || 'postgres').trim(),
    port: parseInt(process.env.POSTGRES_PORT || '5432', 10),
    user: (process.env.POSTGRES_USER || 'cybertwin').trim(),
    password: (process.env.POSTGRES_PASSWORD || 'cybertwin_pw').trim(),
    database: (process.env.POSTGRES_DB || 'cybertwin_registry').trim(),
  };
}

/** @type {import('pg').Pool} */
const pool = new Pool(pgPoolConfig());
pool.on('error', (err) => {
  console.error('❌ PostgreSQL pool error:', err.message);
});

async function testPool() {
  await pool.query('SELECT 1');
  console.log('✅ PostgreSQL (pg) ready');
  console.log(`✅ MQTT device whitelist: ${WHITELIST_SET.size} ids (from whitelisted-device-ids.json)`);
}

testPool().catch((err) => {
  console.error('❌ Failed to connect to PostgreSQL:', err.message);
  process.exit(1);
});

async function shutdownPool() {
  try {
    await pool.end();
    console.log('✅ PostgreSQL pool closed');
  } catch (_) {
    /* ignore */
  }
}

process.once('SIGINT', async () => {
  await shutdownPool();
  process.exit(0);
});
process.once('SIGTERM', async () => {
  await shutdownPool();
  process.exit(0);
});

/**
 * Canonical entity id from topic — matches simulator.js / MQTT layout (strip trailing `state`).
 * e.g. cybertwin/thermostat1/state → thermostat1 ; cybertwin/lock/main/state → lock.main
 */
function parseTopicParts(topic) {
  const parts = topic.split('/').filter((p) => p.length > 0);
  if (parts.length < 2 || parts[0].toLowerCase() !== 'cybertwin') {
    return null;
  }
  let segs = parts.slice(1);
  if (segs.length && segs[segs.length - 1].toLowerCase() === 'state') {
    segs = segs.slice(0, -1);
  }
  if (segs.length === 0) return null;
  const entityId = segs.join('.').toLowerCase();
  const category = segs[0];
  return { parts, entityId, category };
}

function payloadToValue(payloadStr) {
  const raw = payloadStr.toString().trim();
  const n = parseFloat(raw);
  if (!Number.isNaN(n)) {
    return { value: n, unit: '°C' };
  }
  const u = raw.toUpperCase();
  if (u === 'ON' || u === 'LOCKED') {
    return { value: 1, unit: null };
  }
  if (u === 'OFF' || u === 'UNLOCKED') {
    return { value: 0, unit: null };
  }
  return { value: 0, unit: null };
}

/** Deterministic MAC (matches “one MAC per device” when MQTT has no hardware fields). */
function stableMacFromEntityId(entityId) {
  const h = crypto.createHash('sha256').update(String(entityId).toLowerCase()).digest();
  const b = [h[0], h[1], h[2], h[3], h[4], h[5]];
  b[0] = (b[0] | 0x02) & 0xfe;
  return b.map((n) => n.toString(16).toUpperCase().padStart(2, '0')).join(':');
}

function versionParts(version) {
  const s = String(version ?? '')
    .trim()
    .replace(/^v/i, '');
  if (!s) return [0];
  const nums = [];
  for (const part of s.split(/[.\s\-_]+/)) {
    const m = /^(\d+)/.exec(part);
    nums.push(m ? parseInt(m[1], 10) : 0);
  }
  return nums.length ? nums : [0];
}

function compareVersions(a, b) {
  const ta = versionParts(a);
  const tb = versionParts(b);
  const n = Math.max(ta.length, tb.length);
  for (let i = 0; i < n; i++) {
    const va = ta[i] ?? 0;
    const vb = tb[i] ?? 0;
    if (va < vb) return -1;
    if (va > vb) return 1;
  }
  return 0;
}

/** Prefer the higher firmware version so API-applied upgrades persist across MQTT traffic. */
function mergeFirmwareTelemetry(stored, incoming) {
  if (incoming == null || String(incoming).trim() === '') return stored ?? incoming;
  const inc = String(incoming).trim();
  if (!stored || String(stored).trim() === '') return inc;
  const st = String(stored).trim();
  return compareVersions(st, inc) >= 0 ? st : inc;
}

function defaultFirmwareVersion(topic, entityId) {
  const t = topic.toLowerCase();
  const e = (entityId || '').toLowerCase();
  if (t.includes('camera') || e.startsWith('camera.')) return 'v3.1.2';
  if (t.includes('lock') || e.startsWith('lock.')) return 'v1.0.5';
  if (t.includes('thermostat') || t.includes('aqara') || e.includes('thermostat') || e.includes('aqara')) {
    return 'v2.0.8';
  }
  if (t.includes('motion') || t.includes('glass') || e.includes('motion') || e.includes('glass')) {
    return 'v2.3.1';
  }
  return 'v2.5.0';
}

/**
 * Plain telemetry string, optional mac + firmware from JSON payloads
 * (simulator publishes JSON: { state, mac_address, firmware_version }).
 */
function parseMqttPayload(payloadStr, topic, entityId) {
  const raw = payloadStr.toString();
  const trimmed = raw.trim();
  let stateForTelemetry = trimmed;
  let macFromPayload = null;
  let firmwareFromPayload = null;

  if (trimmed.startsWith('{')) {
    try {
      const j = JSON.parse(trimmed);
      const s =
        j.state ??
        j.value ??
        j.status ??
        j.payload ??
        (typeof j.raw === 'string' ? j.raw : null);
      if (s != null) stateForTelemetry = String(s);
      macFromPayload = j.mac_address ?? j.macAddress ?? j.mac ?? null;
      firmwareFromPayload = j.firmware_version ?? j.firmwareVersion ?? j.fw ?? null;
      if (macFromPayload != null) macFromPayload = String(macFromPayload).trim() || null;
      if (firmwareFromPayload != null) {
        firmwareFromPayload = String(firmwareFromPayload).trim() || null;
        if (firmwareFromPayload !== '' && !firmwareFromPayload.startsWith('v')) {
          firmwareFromPayload = `v${firmwareFromPayload}`;
        }
      }
    } catch {
      /* treat as opaque string */
    }
  }

  const { value, unit } = payloadToValue(stateForTelemetry);
  const fw = firmwareFromPayload ?? defaultFirmwareVersion(topic, entityId);
  const mac = macFromPayload ?? stableMacFromEntityId(entityId);
  return {
    value,
    unit,
    firmware_version: fw,
    mac_address: mac,
    stateForTelemetry: stateForTelemetry,
  };
}

async function getOrCreateDeviceId(client, entityId, category, firmwareVersion, macAddress) {
  const sel = await client.query('SELECT id FROM devices WHERE name = $1', [entityId]);
  if (sel.rows[0]) return Number(sel.rows[0].id);
  const ins = await client.query(
    `INSERT INTO devices (name, type, location, status, device_username, device_password, security_status, firmware_version, mac_address)
     VALUES ($1, $2, NULL, 'online', 'admin', 'admin', 'healthy', $3, $4)
     RETURNING id`,
    [entityId, category || 'device', firmwareVersion, macAddress],
  );
  return Number(ins.rows[0].id);
}

/** In-memory throttle; DB duplicate check below is the main anti-spam guard. Default 60s — override with CYBERTWIN_ATTACK_ALERT_COOLDOWN_MS. */
const attackAlertCooldownMs = Number(process.env.CYBERTWIN_ATTACK_ALERT_COOLDOWN_MS || 60_000);
const lastAttackAlertAt = new Map();

/** Only when "1": close the mqtt_bridge alert immediately after isolate. Default leaves alerts open for demo dashboards. */
const closeAttackAlertAfterIsolate =
  String(process.env.CYBERTWIN_CLOSE_ATTACK_ALERT_AFTER_ISOLATE ?? '0').trim() === '1';

function parseJsonPayload(payloadStr) {
  const s = String(payloadStr ?? '').trim();
  if (!s.startsWith('{')) return null;
  try {
    return JSON.parse(s);
  } catch {
    return null;
  }
}

/**
 * Inserts rows when simulator / HA-style states warrant it.
 * simulator.py publishes JSON with `status` + `attack_type`, not plain ON/UNLOCKED.
 */
async function maybeInsertAlert(client, deviceId, entityId, topic, stateStr, numericValue, rawPayloadStr) {
  const t = topic.toLowerCase();
  const p = String(stateStr ?? '').trim().toUpperCase();
  let type = 'mqtt';
  let severity = 'low';
  let message = '';

  const j = parseJsonPayload(rawPayloadStr);
  const declaredStatusNorm =
    j && typeof j === 'object' ? String(j.status ?? '').trim().toLowerCase() : '';
  /** Simulator uses `Attack`; accept any casing so payloads still insert if HA/other clients vary. */
  if (j && typeof j === 'object' && declaredStatusNorm === 'attack') {
    const eidNorm = String(entityId).trim().toLowerCase();
    if (ATTACK_ENTITY_ALLOWLIST && ATTACK_ENTITY_ALLOWLIST.size > 0 && !ATTACK_ENTITY_ALLOWLIST.has(eidNorm)) {
      return;
    }
    const atk = String(j.attack_type || 'anomaly').toLowerCase();
    const key = `${deviceId}:${atk}`;
    const now = Date.now();
    if (now - (lastAttackAlertAt.get(key) ?? 0) < attackAlertCooldownMs) {
      return;
    }
    lastAttackAlertAt.set(key, now);

    const detail =
      atk === 'unauthorized_access'
        ? `Credential-style flood / unauthorized access pattern (${entityId})`
        : atk === 'spoofing'
          ? `sim_cam_spoof — identity / command spoofing (${entityId})`
          : atk === 'dos'
            ? `sim_lock_dos — MQTT broker flood / denial pattern (${entityId})`
            : atk === 'eavesdropping'
              ? `Passive long-session / eavesdropping pattern (${entityId})`
              : atk === 'firmware_exploit'
                ? `Firmware / exploitation-style traffic (${entityId})`
                : `Anomaly / attack traffic (${entityId})`;

    type =
      atk === 'dos' || atk === 'firmware_exploit'
        ? 'security'
        : atk === 'spoofing' || atk === 'unauthorized_access'
          ? 'security'
          : atk === 'eavesdropping'
            ? 'security'
            : 'security';
    severity =
      atk === 'dos' || atk === 'firmware_exploit' ? 'critical' : atk === 'spoofing' ? 'high' : 'high';
    message = detail;
    const dup = await client.query(
      "SELECT id FROM alerts WHERE device_id = $1 AND status = 'open' AND source = 'mqtt_bridge' AND message = $2 LIMIT 1",
      [deviceId, message],
    );
    if (dup.rows[0]) {
      return;
    }
    const insertResult = await client.query(
      "INSERT INTO alerts (device_id, type, severity, message, status, source) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id",
      [deviceId, type, severity, message, 'open', 'mqtt_bridge'],
    );
    const newAlertId = Number(insertResult.rows[0].id);
    try {
      await client.query(
        'UPDATE devices SET is_network_isolated = true, updated_at = CURRENT_TIMESTAMP WHERE id = $1',
        [deviceId],
      );
      if (closeAttackAlertAfterIsolate && Number.isFinite(newAlertId) && newAlertId > 0) {
        await client.query("UPDATE alerts SET status = 'closed' WHERE id = $1", [newAlertId]);
      }
      console.log(
        closeAttackAlertAfterIsolate
          ? `🛡️ Auto-isolate: device id=${deviceId} (${entityId}) quarantined; alert #${newAlertId} closed (contained)`
          : `🛡️ Auto-isolate: device id=${deviceId} (${entityId}) quarantined; alert #${newAlertId} left open (dashboard demo)`,
      );
    } catch (e) {
      console.warn(`⚠️ Auto-isolate skipped (add is_network_isolated to devices?): ${e.message}`);
    }
    return;
  }

  /**
   * Door locks: close open `Lock unlocked:` alerts when MQTT shows LOCKED (same idea as motion OFF).
   * Without this, Reset demo clears DB rows then the next LOCKED tick never clears stale opens.
   */
  const lockUnlockMsg = `Lock unlocked: ${entityId}`;
  if (t.includes('lock')) {
    const explicitlyUnlocked = p === 'UNLOCKED';
    if (!explicitlyUnlocked) {
      await client.query(
        `UPDATE alerts SET status = 'closed'
         WHERE device_id = $1 AND status = 'open' AND source = 'mqtt_bridge'
           AND type = 'security' AND message = $2`,
        [deviceId, lockUnlockMsg],
      );
      // Do not force is_locked=true here — simulators heartbeat LOCKED every few seconds and
      // would undo PATCH /toggle-lock. Dashboard/API is the source of truth for lock state.
      return;
    }
    await client.query(
      `UPDATE devices SET is_locked = false, updated_at = CURRENT_TIMESTAMP WHERE id = $1`,
      [deviceId],
    );
    type = 'security';
    severity = 'high';
    message = lockUnlockMsg;
    const dupLock = await client.query(
      `SELECT id FROM alerts WHERE device_id = $1 AND status = 'open' AND source = 'mqtt_bridge' AND type = 'security' AND message = $2 LIMIT 1`,
      [deviceId, lockUnlockMsg],
    );
    if (dupLock.rows[0]) {
      return;
    }
    await client.query(
      "INSERT INTO alerts (device_id, type, severity, message, status, source) VALUES ($1, $2, $3, $4, $5, $6)",
      [deviceId, type, severity, message, 'open', 'mqtt_bridge'],
    );
    return;
  }

  /**
   * Motion / glass binary sensors: close **all** open mqtt motion alerts for this device whenever the
   * payload is anything other than an explicit ON/active edge (fixes stale red UI when HA/sim omit OFF).
   */
  const motionGlassRoutineMsg = `Motion / activity: ${entityId}`;
  if (t.includes('motion') || t.includes('glass')) {
    const pu = String(stateStr ?? '').trim().toUpperCase();
    /** Simulator uses ON/OFF; HA-style payloads may use detected/present/clear tokens. */
    const explicitOn =
      numericValue === 1 ||
      pu === 'ON' ||
      ['DETECTED', 'PRESENT', 'OCCUPIED', 'TRUE', 'ACTIVE', 'TRIGGERED'].includes(pu);
    if (!explicitOn) {
      await client.query(
        `UPDATE alerts SET status = 'closed'
         WHERE device_id = $1 AND status = 'open' AND source = 'mqtt_bridge' AND type = 'motion'`,
        [deviceId],
      );
      return;
    }

    type = 'motion';
    severity = 'medium';
    message = motionGlassRoutineMsg;
    const dupOpen = await client.query(
      `SELECT id FROM alerts WHERE device_id = $1 AND status = 'open' AND source = 'mqtt_bridge' AND type = 'motion' AND message = $2 LIMIT 1`,
      [deviceId, motionGlassRoutineMsg],
    );
    if (dupOpen.rows[0]) {
      return;
    }

    await client.query(
      "INSERT INTO alerts (device_id, type, severity, message, status, source) VALUES ($1, $2, $3, $4, $5, $6)",
      [deviceId, type, severity, message, 'open', 'mqtt_bridge'],
    );
    return;
  }

  /**
   * Smoke binary sensor: close open mqtt smoke alerts when payload is calm (demo toggles ON/OFF like motion).
   */
  const smokeRoutineMsg = `Smoke sensor triggered: ${entityId}`;
  if (t.includes('smoke')) {
    const pu = String(stateStr ?? '').trim().toUpperCase();
    const explicitOn =
      numericValue === 1 ||
      pu === 'ON' ||
      ['DETECTED', 'ALARM', 'TRUE', 'ACTIVE', 'TRIGGERED', 'SMOKE'].includes(pu);
    if (!explicitOn) {
      await client.query(
        `UPDATE alerts SET status = 'closed'
         WHERE device_id = $1 AND status = 'open' AND source = 'mqtt_bridge' AND type = 'smoke'`,
        [deviceId],
      );
      return;
    }

    type = 'smoke';
    severity = 'critical';
    message = smokeRoutineMsg;
    const dupSmoke = await client.query(
      `SELECT id FROM alerts WHERE device_id = $1 AND status = 'open' AND source = 'mqtt_bridge' AND type = 'smoke' AND message = $2 LIMIT 1`,
      [deviceId, smokeRoutineMsg],
    );
    if (dupSmoke.rows[0]) {
      return;
    }

    await client.query(
      "INSERT INTO alerts (device_id, type, severity, message, status, source) VALUES ($1, $2, $3, $4, $5, $6)",
      [deviceId, type, severity, message, 'open', 'mqtt_bridge'],
    );
    return;
  }

  return;
}

async function recordMqttMessage(topic, payloadBuf) {
  const parsed = parseTopicParts(topic);
  if (!parsed) {
    console.log(`⚠️ Skip unsupported topic: ${topic}`);
    return;
  }

  const { entityId, category } = parsed;
  if (!WHITELIST_SET.has(entityId)) {
    console.log(`⚠️ Skip non-whitelisted device (no DB insert): ${entityId} (${topic})`);
    return;
  }

  const payloadStr = payloadBuf.toString();
  const { value, unit, firmware_version, mac_address, stateForTelemetry } = parseMqttPayload(
    payloadStr,
    topic,
    entityId,
  );

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    const deviceId = await getOrCreateDeviceId(client, entityId, category, firmware_version, mac_address);
    const existingFwRow = await client.query('SELECT firmware_version FROM devices WHERE id = $1', [deviceId]);
    const storedFw = existingFwRow.rows[0]?.firmware_version ?? null;
    const mergedFw = mergeFirmwareTelemetry(storedFw, firmware_version);
    await client.query(
      `UPDATE devices SET
         status = 'online',
         firmware_version = $1,
         mac_address = $2,
         updated_at = CURRENT_TIMESTAMP
       WHERE id = $3`,
      [mergedFw, mac_address, deviceId],
    );

    const tl = topic.toLowerCase();
    let metricType = `mqtt:${topic}`;
    if (tl.includes('thermostat') || tl.includes('aqara')) {
      metricType = 'temperature';
    }
    await client.query('INSERT INTO telemetry (device_id, metric_type, value, unit) VALUES ($1, $2, $3, $4)', [
      deviceId,
      metricType,
      value,
      unit,
    ]);

    await maybeInsertAlert(client, deviceId, entityId, topic, stateForTelemetry, value, payloadStr);

    await client.query('COMMIT');
  } catch (e) {
    try {
      await client.query('ROLLBACK');
    } catch (_) {
      /* ignore */
    }
    throw e;
  } finally {
    client.release();
  }
}

const mqttClient = mqtt.connect(MQTT_URL, mqttOptions);
mqttClient.on('connect', async () => {
  console.log(`📡 MQTT connected: ${MQTT_URL}`);
  /** Legacy containment UX only — demo stacks leave alerts open (`CYBERTWIN_CLOSE_ATTACK_ALERT_AFTER_ISOLATE=0`). */
  if (closeAttackAlertAfterIsolate) {
    try {
      const repaired = await pool.query(`
      UPDATE alerts SET status = 'closed'
      WHERE status = 'open' AND source = 'mqtt_bridge' AND type = 'security'
        AND device_id IN (SELECT id FROM devices WHERE is_network_isolated = true)
    `);
      if (repaired.rowCount > 0) {
        console.log(
          `✅ Closed ${repaired.rowCount} stale open security alert(s) for already-quarantined devices`,
        );
      }
    } catch (e) {
      console.warn(`⚠️ Quarantine alert repair skipped: ${e.message}`);
    }
  }
  mqttClient.subscribe('cybertwin/#', (subErr) => {
    if (subErr) {
      console.error('❌ MQTT subscribe cybertwin/# failed:', subErr.message || subErr);
    } else {
      console.log('✅ Subscribed cybertwin/#');
    }
  });
});

mqttClient.on('message', async (topic, message) => {
  try {
    await recordMqttMessage(topic, message);
    console.log(`✅ ${topic} → device + telemetry`);
  } catch (err) {
    console.error('❌ Bridge error:', err.message);
  }
});

mqttClient.on('error', (err) => {
  console.error('❌ MQTT error:', err.message);
});
