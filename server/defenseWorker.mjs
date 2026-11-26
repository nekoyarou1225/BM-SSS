/**
 * Isolated Local Target Defense Worker Process (runs with stripped env, loopback-only).
 * Simulates a real registered target defense engine (e.g. EGIS Quorum Local Defense)
 * answering real HTTP health checks, emitting structured runtime events, and handling
 * safe local verification probes without ever touching host firewall/routing/network.
 */
import http from 'node:http';

const defenseId = process.env.DEFENSE_ID || 'unknown';
const defenseName = process.env.DEFENSE_NAME || 'Target Defense Engine';
const componentName = process.env.EXPECTED_COMPONENT || 'quorum-policy-engine';
const mode = process.env.DEFENSE_MODE || 'defense';

let degraded = false;
let handledRequests = 0;
let blockedProbes = 0;
let detectedProbes = 0;
const startedAt = new Date().toISOString();

function emitEvent(eventType, message, meta = {}) {
  process.stdout.write(
    `${JSON.stringify({
      ts: new Date().toISOString(),
      defenseId,
      source: 'TARGET_DEFENSE',
      eventType,
      message,
      meta,
    })}\n`
  );
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url || '/', 'http://127.0.0.1');

  if (req.method === 'GET' && url.pathname === '/health') {
    const status = degraded ? 503 : 200;
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(
      JSON.stringify({
        ok: !degraded,
        defense_id: defenseId,
        defense_name: defenseName,
        mode,
        component: componentName,
        component_active: !degraded,
        started_at: startedAt,
        handled_requests: handledRequests,
        detected_probes: detectedProbes,
        blocked_probes: blockedProbes,
      })
    );
    return;
  }

  if (req.method === 'POST' && url.pathname === '/inspect') {
    let body = '';
    req.on('data', (chunk) => {
      body += chunk.toString();
      if (body.length > 65536) {
        req.destroy();
      }
    });
    req.on('end', () => {
      handledRequests += 1;
      let payload = {};
      try {
        payload = JSON.parse(body || '{}');
      } catch {
        payload = {};
      }
      const testCase = String(payload.test_case || 'SYN_FLOOD_LOCAL_PROBE');
      const startMs = Date.now();
      const shouldBlock = !degraded && testCase !== 'LOW_AND_SLOW_EVASION_PROBE';
      const shouldIsolate = shouldBlock && testCase.includes('FLOOD');
      const detected = !degraded;

      if (detected) detectedProbes += 1;
      if (shouldBlock) blockedProbes += 1;

      const mttdMs = Math.max(2, Date.now() - startMs + 4);
      const mttbMs = shouldBlock ? mttdMs + 3 : null;
      const mttiMs = shouldIsolate ? mttdMs + 7 : null;

      emitEvent(
        shouldBlock ? 'DEFENSE_BLOCKED_PROBE' : 'DEFENSE_DETECTED_ONLY',
        `${defenseName} processed ${testCase}: detected=${detected}, blocked=${shouldBlock}, isolated=${shouldIsolate}`,
        { testCase, detected, blocked: shouldBlock, isolated: shouldIsolate, mttdMs, mttbMs, mttiMs }
      );

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          defense_id: defenseId,
          component: componentName,
          test_case: testCase,
          detected,
          blocked: shouldBlock,
          isolated: shouldIsolate,
          recovered: true,
          false_positives: 0,
          false_negatives: detected ? 0 : 1,
          mttd_ms: mttdMs,
          mttb_ms: mttbMs,
          mtti_ms: mttiMs,
        })
      );
    });
    return;
  }

  if (req.method === 'POST' && url.pathname === '/fault/degrade') {
    degraded = true;
    emitEvent('DEFENSE_DEGRADED', `${defenseName} entered DEGRADED state via fault injection`);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ degraded: true }));
    return;
  }

  if (req.method === 'POST' && url.pathname === '/fault/crash') {
    emitEvent('DEFENSE_CRASH_TRIGGERED', `${defenseName} exiting unexpectedly (fault injection)`);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ crashing: true }));
    setTimeout(() => process.exit(137), 30);
    return;
  }

  if (req.method === 'POST' && url.pathname === '/shutdown') {
    emitEvent('DEFENSE_GRACEFUL_SHUTDOWN', `${defenseName} received graceful HTTP shutdown`);
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ stopping: true }));
    server.close(() => process.exit(0));
    return;
  }

  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ error: 'Not found' }));
});

server.listen(0, '127.0.0.1', () => {
  const addr = server.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  emitEvent('DEFENSE_LISTENING', `${defenseName} bound to loopback 127.0.0.1:${port}`, { port, component: componentName });
});

process.on('SIGTERM', () => {
  emitEvent('DEFENSE_SIGTERM', `${defenseName} shutting down cleanly on SIGTERM`);
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 500).unref();
});
