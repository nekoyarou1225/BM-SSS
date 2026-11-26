// In-memory token store only — NEVER persisted to localStorage or sessionStorage.
let coreToken: string | null = null;
let nexusToken: string | null = null;

export function setCoreToken(token: string | null): void {
  coreToken = token;
}

export function getCoreToken(): string | null {
  return coreToken;
}

export function setNexusToken(token: string | null): void {
  nexusToken = token;
}

export function getNexusToken(): string | null {
  return nexusToken;
}

export async function apiRequest<T = unknown>(
  url: string,
  options: {
    method?: string;
    body?: unknown;
    useCore?: boolean;
    useNexus?: boolean;
  } = {}
): Promise<T> {
  const method = options.method || 'GET';
  const headers: Record<string, string> = {
    'X-BMDDOS-CSRF': '1',
  };
  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (options.useCore !== false && coreToken) {
    headers['Authorization'] = `Bearer ${coreToken}`;
  }
  if (options.useNexus !== false && nexusToken) {
    headers['X-Nexus-Token'] = nexusToken;
  }

  const res = await fetch(url, {
    method,
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error((data as { error?: string }).error || `Request failed (${res.status})`);
  }
  return data as T;
}
