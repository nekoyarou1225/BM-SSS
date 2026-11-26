import http from 'node:http';
import crypto from 'node:crypto';
import { sha256Hex } from './crypto';
import type { P2PPeerInfo, P2PSeederSettings } from '../shared/types';
import type { DbContext } from './db';

const CHUNK_SIZE = 16 * 1024; // 16 KiB deterministic chunks for fast real loopback verification

interface StoredContent {
  cid: string;
  totalSize: number;
  sha256: string;
  chunkHashes: string[];
  chunks: Buffer[];
}

interface LocalPeerNode {
  peerId: string;
  role: P2PPeerInfo['role'];
  server: http.Server;
  port: number;
  online: boolean;
  corruptChunkIndex: number | null;
  store: Map<string, StoredContent>;
  reputation: number;
  bytesSent: number;
  bytesReceived: number;
}

export interface P2PTransferReport {
  cid: string;
  ok: boolean;
  classification: 'LOCAL_LOOPBACK_MULTI_PEER';
  peers_used: string[];
  chunks_total: number;
  chunks_verified: number;
  corrupt_chunks_rejected: number;
  peer_failovers: number;
  bytes_transferred: number;
  duration_ms: number;
  throughput_kbps: number;
  verified_sha256: string;
  buffer?: Buffer;
  errors: string[];
}

export class LocalP2PNetwork {
  private peers: LocalPeerNode[] = [];
  private ctx: DbContext;
  private started = false;

  constructor(ctx: DbContext) {
    this.ctx = ctx;
  }

  async start(): Promise<void> {
    if (this.started) return;
    this.started = true;

    const specs: Array<{ peerId: string; role: P2PPeerInfo['role'] }> = [
      { peerId: 'peer-seeder-alpha', role: 'SEEDER' },
      { peerId: 'peer-relay-beta', role: 'RELAY_SEEDER' },
      { peerId: 'peer-downloader-gamma', role: 'DOWNLOADER' },
      { peerId: 'peer-malicious-test', role: 'MALICIOUS_TEST_PEER' },
    ];

    for (const spec of specs) {
      const node = await this.spawnPeerNode(spec.peerId, spec.role);
      // Malicious test peer starts OFFLINE unless explicitly triggered in fault-injection tests
      if (spec.role === 'MALICIOUS_TEST_PEER') {
        node.online = false;
        node.corruptChunkIndex = 0;
      }
      this.peers.push(node);
    }

    // Hydrate existing artifacts from DB into Seeder Alpha & Relay Beta
    const rows = this.ctx.db
      .prepare('SELECT cid, content_base64 FROM artifacts')
      .all() as Array<{ cid: string; content_base64: string }>;
    for (const r of rows) {
      const buf = Buffer.from(r.content_base64, 'base64');
      this.announceContent(r.cid, buf);
    }
  }

  private async spawnPeerNode(peerId: string, role: P2PPeerInfo['role']): Promise<LocalPeerNode> {
    const node: LocalPeerNode = {
      peerId,
      role,
      server: null as unknown as http.Server,
      port: 0,
      online: true,
      corruptChunkIndex: null,
      store: new Map(),
      reputation: role === 'MALICIOUS_TEST_PEER' ? 10 : 100,
      bytesSent: 0,
      bytesReceived: 0,
    };

    const server = http.createServer((req, res) => {
      if (!node.online) {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Peer offline' }));
        return;
      }

      const url = new URL(req.url || '/', 'http://127.0.0.1');
      if (url.pathname === '/providers') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            peer_id: node.peerId,
            role: node.role,
            cids: Array.from(node.store.keys()),
          })
        );
        return;
      }

      const metaMatch = url.pathname.match(/^\/content\/([^/]+)\/meta$/);
      if (metaMatch) {
        const cid = decodeURIComponent(metaMatch[1]);
        const item = node.store.get(cid);
        if (!item) {
          res.writeHead(404);
          res.end();
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            cid: item.cid,
            total_size: item.totalSize,
            sha256: item.sha256,
            chunk_hashes: item.chunkHashes,
          })
        );
        return;
      }

      const chunkMatch = url.pathname.match(/^\/content\/([^/]+)\/chunk\/(\d+)$/);
      if (chunkMatch) {
        const cid = decodeURIComponent(chunkMatch[1]);
        const idx = Number.parseInt(chunkMatch[2], 10);
        const item = node.store.get(cid);
        if (!item || !item.chunks[idx]) {
          res.writeHead(404);
          res.end();
          return;
        }
        let payload = item.chunks[idx];
        if (node.corruptChunkIndex === idx) {
          // Deliberately tamper 1 byte to verify downloader rejects corrupted chunks
          payload = Buffer.from(payload);
          payload[0] = payload[0] ^ 0xff;
        }
        node.bytesSent += payload.length;
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.end(payload);
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => {
        const addr = server.address();
        node.port = typeof addr === 'object' && addr ? addr.port : 0;
        node.server = server;
        resolve();
      });
    });

    return node;
  }

  announceContent(cid: string, content: Buffer): { cid: string; chunks: number; providers: string[] } {
    const chunks: Buffer[] = [];
    const chunkHashes: string[] = [];
    for (let offset = 0; offset < content.length; offset += CHUNK_SIZE) {
      const slice = content.subarray(offset, Math.min(offset + CHUNK_SIZE, content.length));
      chunks.push(Buffer.from(slice));
      chunkHashes.push(sha256Hex(slice));
    }
    if (chunks.length === 0) {
      chunks.push(Buffer.alloc(0));
      chunkHashes.push(sha256Hex(Buffer.alloc(0)));
    }
    const stored: StoredContent = {
      cid,
      totalSize: content.length,
      sha256: sha256Hex(content),
      chunkHashes,
      chunks,
    };

    const providers: string[] = [];
    for (const peer of this.peers) {
      if (peer.role === 'SEEDER' || peer.role === 'RELAY_SEEDER' || peer.role === 'MALICIOUS_TEST_PEER') {
        peer.store.set(cid, stored);
        if (peer.online) providers.push(peer.peerId);
      }
    }
    return { cid, chunks: chunks.length, providers };
  }

  getPeers(): P2PPeerInfo[] {
    return this.peers.map((p) => ({
      peer_id: p.peerId,
      role: p.role,
      host: '127.0.0.1',
      port: p.port,
      status: p.online ? 'ONLINE' : 'OFFLINE',
      stored_cids: Array.from(p.store.keys()),
      reputation: p.reputation,
      bytes_sent: p.bytesSent,
      bytes_received: p.bytesReceived,
    }));
  }

  getAvailableProviderCount(cid: string): number {
    return this.peers.filter((p) => p.online && p.role !== 'MALICIOUS_TEST_PEER' && p.store.has(cid)).length;
  }

  setPeerOnline(peerId: string, online: boolean): P2PPeerInfo {
    const peer = this.peers.find((p) => p.peerId === peerId);
    if (!peer) throw new Error('Peer not found');
    peer.online = online;
    return this.getPeers().find((p) => p.peer_id === peerId)!;
  }

  /**
   * Performs a REAL local multi-peer chunked download over 127.0.0.1 loopback sockets,
   * verifying every chunk's SHA-256 hash, rejecting corrupted chunks, penalizing malicious peers,
   * and failing over across live peers.
   */
  async downloadAndVerify(
    cid: string,
    expectedSha256: string,
    options: { includeMaliciousPeer?: boolean; disconnectPrimaryAfterChunk?: boolean } = {}
  ): Promise<P2PTransferReport> {
    const startMs = performance.now();
    const errors: string[] = [];
    const candidatePeers = this.peers.filter((p) => {
      if (!p.store.has(cid)) return false;
      if (p.role === 'MALICIOUS_TEST_PEER') return Boolean(options.includeMaliciousPeer);
      return p.online;
    });

    // If malicious peer test is requested, temporarily bring it first to prove rejection & failover
    const malicious = this.peers.find((p) => p.role === 'MALICIOUS_TEST_PEER');
    let restoredMalicious = false;
    if (options.includeMaliciousPeer && malicious && !malicious.online) {
      malicious.online = true;
      restoredMalicious = true;
    }

    const orderedPeers = options.includeMaliciousPeer && malicious
      ? [malicious, ...candidatePeers.filter((p) => p.peerId !== malicious.peerId)]
      : candidatePeers.sort((a, b) => b.reputation - a.reputation);

    if (orderedPeers.length === 0) {
      return {
        cid,
        ok: false,
        classification: 'LOCAL_LOOPBACK_MULTI_PEER',
        peers_used: [],
        chunks_total: 0,
        chunks_verified: 0,
        corrupt_chunks_rejected: 0,
        peer_failovers: 0,
        bytes_transferred: 0,
        duration_ms: Math.round((performance.now() - startMs) * 100) / 100,
        throughput_kbps: 0,
        verified_sha256: '',
        errors: ['No online P2P providers available for CID'],
      };
    }

    // Fetch chunk hash manifest from a healthy online peer
    let meta: { total_size: number; sha256: string; chunk_hashes: string[] } | null = null;
    for (const peer of orderedPeers) {
      if (peer.role === 'MALICIOUS_TEST_PEER') continue;
      try {
        const res = await fetch(`http://127.0.0.1:${peer.port}/content/${encodeURIComponent(cid)}/meta`);
        if (res.ok) {
          meta = (await res.json()) as { total_size: number; sha256: string; chunk_hashes: string[] };
          break;
        }
      } catch {
        // try next peer
      }
    }

    if (!meta) {
      if (restoredMalicious && malicious) malicious.online = false;
      return {
        cid,
        ok: false,
        classification: 'LOCAL_LOOPBACK_MULTI_PEER',
        peers_used: [],
        chunks_total: 0,
        chunks_verified: 0,
        corrupt_chunks_rejected: 0,
        peer_failovers: 0,
        bytes_transferred: 0,
        duration_ms: Math.round((performance.now() - startMs) * 100) / 100,
        throughput_kbps: 0,
        verified_sha256: '',
        errors: ['Unable to retrieve chunk metadata from online peers'],
      };
    }

    const assembled: Buffer[] = new Array(meta.chunk_hashes.length);
    const peersUsed = new Set<string>();
    let chunksVerified = 0;
    let corruptChunksRejected = 0;
    let peerFailovers = 0;
    let bytesTransferred = 0;

    for (let i = 0; i < meta.chunk_hashes.length; i++) {
      const expectedChunkHash = meta.chunk_hashes[i];
      let gotChunk = false;

      // Distribute chunks across available peers (round-robin starting at different peer)
      const startIndex = options.includeMaliciousPeer && i === 0 ? 0 : i % orderedPeers.length;
      for (let attempt = 0; attempt < orderedPeers.length; attempt++) {
        const peer = orderedPeers[(startIndex + attempt) % orderedPeers.length];
        if (!peer.online) continue;

        try {
          const res = await fetch(`http://127.0.0.1:${peer.port}/content/${encodeURIComponent(cid)}/chunk/${i}`, {
            signal: AbortSignal.timeout(3000),
          });
          if (!res.ok) {
            peerFailovers += 1;
            continue;
          }
          const buf = Buffer.from(await res.arrayBuffer());
          bytesTransferred += buf.length;
          const actualHash = sha256Hex(buf);
          if (actualHash !== expectedChunkHash) {
            corruptChunksRejected += 1;
            peerFailovers += 1;
            peer.reputation = Math.max(0, peer.reputation - 25);
            errors.push(`Rejected corrupted chunk #${i} from ${peer.peerId} (hash mismatch)`);
            continue;
          }
          assembled[i] = buf;
          chunksVerified += 1;
          peersUsed.add(peer.peerId);
          gotChunk = true;

          // Optional fault injection: simulate primary peer disconnect after first chunk
          if (options.disconnectPrimaryAfterChunk && i === 0 && peer.role === 'SEEDER') {
            peer.online = false;
            setTimeout(() => {
              peer.online = true;
            }, 500).unref();
          }
          break;
        } catch {
          peerFailovers += 1;
        }
      }

      if (!gotChunk) {
        errors.push(`Failed to obtain verified chunk #${i} from any peer`);
      }
    }

    if (restoredMalicious && malicious) {
      malicious.online = false;
    }

    const downloader = this.peers.find((p) => p.role === 'DOWNLOADER');
    if (downloader) {
      downloader.bytesReceived += bytesTransferred;
    }

    const durationMs = Math.max(0.1, Math.round((performance.now() - startMs) * 100) / 100);
    const throughputKbps = Math.round(((bytesTransferred / 1024) / (durationMs / 1000)) * 100) / 100;

    if (chunksVerified !== meta.chunk_hashes.length) {
      return {
        cid,
        ok: false,
        classification: 'LOCAL_LOOPBACK_MULTI_PEER',
        peers_used: Array.from(peersUsed),
        chunks_total: meta.chunk_hashes.length,
        chunks_verified: chunksVerified,
        corrupt_chunks_rejected: corruptChunksRejected,
        peer_failovers: peerFailovers,
        bytes_transferred: bytesTransferred,
        duration_ms: durationMs,
        throughput_kbps: throughputKbps,
        verified_sha256: '',
        errors,
      };
    }

    const fullBuffer = Buffer.concat(assembled);
    const fullSha256 = sha256Hex(fullBuffer);
    const hashMatches = fullSha256 === expectedSha256;
    if (!hashMatches) {
      errors.push(`Full package SHA-256 mismatch (expected ${expectedSha256}, got ${fullSha256})`);
    }

    // If community seeder is enabled by user, cache verified content on downloader peer
    const settings = this.getSeederSettings();
    if (hashMatches && settings.enabled && downloader) {
      downloader.store.set(cid, {
        cid,
        totalSize: fullBuffer.length,
        sha256: fullSha256,
        chunkHashes: meta.chunk_hashes,
        chunks: assembled,
      });
    }

    return {
      cid,
      ok: hashMatches,
      classification: 'LOCAL_LOOPBACK_MULTI_PEER',
      peers_used: Array.from(peersUsed),
      chunks_total: meta.chunk_hashes.length,
      chunks_verified: chunksVerified,
      corrupt_chunks_rejected: corruptChunksRejected,
      peer_failovers: peerFailovers,
      bytes_transferred: bytesTransferred,
      duration_ms: durationMs,
      throughput_kbps: throughputKbps,
      verified_sha256: fullSha256,
      buffer: hashMatches ? fullBuffer : undefined,
      errors,
    };
  }

  getSeederSettings(): P2PSeederSettings {
    const row = this.ctx.db
      .prepare('SELECT * FROM p2p_seeder_settings WHERE id = 1')
      .get() as Record<string, unknown>;
    return {
      enabled: Boolean(row.enabled),
      max_upload_kbps: Number(row.max_upload_kbps),
      max_storage_mb: Number(row.max_storage_mb),
      schedule_window: String(row.schedule_window),
      max_concurrent_peers: Number(row.max_concurrent_peers),
      pause_on_metered: Boolean(row.pause_on_metered),
      pause_on_battery_saver: Boolean(row.pause_on_battery_saver),
    };
  }

  updateSeederSettings(input: Partial<P2PSeederSettings>): P2PSeederSettings {
    const current = this.getSeederSettings();
    const next: P2PSeederSettings = {
      enabled: input.enabled !== undefined ? Boolean(input.enabled) : current.enabled,
      max_upload_kbps: Math.min(50000, Math.max(64, Number(input.max_upload_kbps ?? current.max_upload_kbps))),
      max_storage_mb: Math.min(20480, Math.max(64, Number(input.max_storage_mb ?? current.max_storage_mb))),
      schedule_window: String(input.schedule_window ?? current.schedule_window).slice(0, 32),
      max_concurrent_peers: Math.min(32, Math.max(1, Number(input.max_concurrent_peers ?? current.max_concurrent_peers))),
      pause_on_metered: input.pause_on_metered !== undefined ? Boolean(input.pause_on_metered) : current.pause_on_metered,
      pause_on_battery_saver:
        input.pause_on_battery_saver !== undefined ? Boolean(input.pause_on_battery_saver) : current.pause_on_battery_saver,
    };

    this.ctx.db
      .prepare(
        `UPDATE p2p_seeder_settings
         SET enabled = ?, max_upload_kbps = ?, max_storage_mb = ?, schedule_window = ?,
             max_concurrent_peers = ?, pause_on_metered = ?, pause_on_battery_saver = ?, updated_at = ?
         WHERE id = 1`
      )
      .run(
        next.enabled ? 1 : 0,
        next.max_upload_kbps,
        next.max_storage_mb,
        next.schedule_window,
        next.max_concurrent_peers,
        next.pause_on_metered ? 1 : 0,
        next.pause_on_battery_saver ? 1 : 0,
        new Date().toISOString()
      );
    return next;
  }

  async stop(): Promise<void> {
    for (const p of this.peers) {
      p.server.closeAllConnections();
      await new Promise<void>((resolve) => p.server.close(() => resolve()));
    }
    this.peers = [];
    this.started = false;
  }
}

export function createDeterministicPackagePayload(projectId: string, version: string, files: Record<string, string>): Buffer {
  // Produce a realistic multi-chunk payload (> 36 KiB) so multi-peer chunk splitting is genuinely exercised
  const header = JSON.stringify({ projectId, version, files: Object.keys(files), format: 'bmddos-nexus-archive-v2' });
  const bodyEntries = Object.entries(files).map(([k, v]) => `---FILE:${k}---\n${v}\n`).join('');
  const paddingBlock = crypto
    .createHash('sha256')
    .update(`${projectId}@${version}`)
    .digest('hex')
    .repeat(600);
  return Buffer.from(`${header}\n${bodyEntries}\n---INTEGRITY_BLOCK---\n${paddingBlock}\n`, 'utf8');
}
