/**
 * BM-DDOS Nexus Cloudflare Worker Reference (Control Plane Only — NOT DEPLOYED).
 * Separates Cloudflare HTTP metadata/revocation API from P2P binary distribution.
 * Never attempts UDP DHT inside Workers; serves metadata, search, badges, and revocations only.
 */
export interface Env {
  ENVIRONMENT: string;
  DAILY_WRITE_BUDGET_CAP: string;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === '/api/control-plane/health') {
      return Response.json({
        ok: true,
        service: 'bmddos-nexus-control-plane',
        environment: env.ENVIRONMENT,
        binary_distribution: 'DELEGATED_TO_P2P_NETWORK',
        private_keys_stored: false,
      });
    }
    return Response.json(
      { error: 'Control Plane worker reference — deploy only after explicit approval and D1 binding.' },
      { status: 501 }
    );
  },
};
