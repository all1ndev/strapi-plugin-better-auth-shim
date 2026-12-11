import { spawn, type ChildProcess } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

export interface Response {
  status: number;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  body: any;
  headers: Headers;
}

export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'DELETE';
  /** A Bearer token. */
  token?: string;
  /** JSON body. */
  body?: unknown;
  headers?: Record<string, string>;
}

export interface TestApp {
  port: number;
  baseUrl: string;
  /** One request. Redirects are not followed: assert the 3xx and its `location`. */
  request: (path: string, options?: RequestOptions) => Promise<Response>;
  /** Runs a test action in the server (see `scripts/start-app.cjs`). */
  control: <T = unknown>(action: string, args?: unknown) => Promise<T>;
  stop: () => Promise<void>;
  output: () => string;
}

/** A free port is picked per file: fixed here so URLs can be built before the app starts. */
export const pickPort = () => 21000 + Math.floor(Math.random() * 4000);

/**
 * Boots `apps/test-app` with a fresh SQLite database. `env` reaches its config
 * (`UP_JWT_MANAGEMENT`, `TRUSTED_ORIGINS`, `APPLE_*`…).
 */
export const startTestApp = async ({
  port = pickPort(),
  env = {},
}: { port?: number; env?: Record<string, string> } = {}): Promise<TestApp> => {
  const baseUrl = `http://127.0.0.1:${port}`;
  let logs = '';

  const child: ChildProcess = spawn(
    process.execPath,
    [path.join(root, 'scripts/start-app.cjs'), path.join(root, 'apps/test-app'), String(port)],
    {
      env: { ...process.env, ...env, NODE_ENV: 'test' },
      stdio: ['ignore', 'pipe', 'pipe', 'ipc'],
    }
  );
  child.stdout?.on('data', (chunk) => (logs += chunk));
  child.stderr?.on('data', (chunk) => (logs += chunk));

  const pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  let nextId = 0;

  await new Promise<void>((resolve, reject) => {
    child.on(
      'message',
      (message: { type?: string; id?: number; result?: unknown; error?: string }) => {
        if (message.type === 'ready') {
          resolve();
          return;
        }
        const call = message.id === undefined ? undefined : pending.get(message.id);
        if (call) {
          pending.delete(message.id!);
          if (message.error) {
            call.reject(new Error(message.error));
          } else {
            call.resolve(message.result);
          }
        }
      }
    );
    child.once('exit', (code) => reject(new Error(`The test app exited (${code}):\n${logs}`)));
  });

  const request = async (pathname: string, options: RequestOptions = {}): Promise<Response> => {
    const { method = options.body === undefined ? 'GET' : 'POST', token, body, headers } = options;
    const res = await fetch(`${baseUrl}${pathname}`, {
      method,
      redirect: 'manual',
      headers: {
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...headers,
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });

    const text = await res.text();
    let parsed: unknown = text === '' ? null : text;
    try {
      parsed = text === '' ? null : JSON.parse(text);
    } catch {
      // not JSON
    }

    return { status: res.status, body: parsed, headers: res.headers };
  };

  const control = <T>(action: string, args?: unknown) =>
    new Promise<T>((resolve, reject) => {
      nextId += 1;
      pending.set(nextId, { resolve: resolve as (v: unknown) => void, reject });
      child.send({ id: nextId, action, args });
    });

  const stop = async () => {
    if (child.exitCode !== null) {
      return;
    }
    const exited = new Promise((resolve) => child.once('exit', resolve));
    child.disconnect();
    const timer = setTimeout(() => child.kill('SIGKILL'), 10_000);
    await exited;
    clearTimeout(timer);
  };

  return { port, baseUrl, request, control, stop, output: () => logs };
};
