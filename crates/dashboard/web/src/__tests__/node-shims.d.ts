declare module 'node:fs' {
  export function existsSync(path: string): boolean;
  export function mkdtempSync(prefix: string): string;
  export function readFileSync(path: string, encoding: 'utf8'): string;
  export function rmSync(
    path: string,
    options?: { recursive?: boolean; force?: boolean; maxRetries?: number; retryDelay?: number },
  ): void;
  export function readdirSync(
    path: string,
    options: { withFileTypes: true },
  ): Array<{
    name: string;
    isDirectory(): boolean;
    isFile(): boolean;
  }>;
}

declare module 'node:os' {
  export function tmpdir(): string;
}

declare module 'node:child_process' {
  export interface ChildProcess {
    readonly exitCode: number | null;
    readonly signalCode: string | null;
    stderr: {
      setEncoding(encoding: 'utf8'): this;
      on(event: 'data', listener: (chunk: string) => void): void;
    } | null;
    pid: number | undefined;
    once(event: 'exit' | 'error' | 'close', listener: (...args: unknown[]) => void): void;
  }
  export function spawn(
    command: string,
    args: readonly string[],
    options?: { detached?: boolean; stdio?: readonly string[]; env?: Record<string, string | undefined> },
  ): ChildProcess;
}

declare module 'node:timers/promises' {
  export function setImmediate(): Promise<void>;
  export function setTimeout(
    delay?: number,
    value?: undefined,
    options?: { signal?: AbortSignal },
  ): Promise<void>;
}

declare module 'node:url' {
  export function fileURLToPath(url: string | URL): string;
}

declare module 'node:events' {
  export function once(emitter: import('node:child_process').ChildProcess, event: 'spawn'): Promise<[]>;
}

declare module 'node:path' {
  export function resolve(...paths: string[]): string;
  export function join(...paths: string[]): string;
  export function relative(from: string, to: string): string;
}

declare const __dirname: string;
declare const process: {
  platform: string;
  execPath: string;
  env: Record<string, string | undefined>;
  kill(pid: number, signal: string | number): void;
};
