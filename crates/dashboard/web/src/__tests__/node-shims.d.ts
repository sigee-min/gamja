declare module 'node:fs' {
  export function watch(
    path: string,
    listener: (event: string, filename: string | null) => void,
  ): { close(): void; once(event: 'error', listener: (error: Error) => void): void };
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
  interface ChildPipe {
    destroy(): void;
    on(event: 'error' | 'end', listener: () => void): void;
    on(event: 'data', listener: (chunk: string) => void): void;
  }
  export interface ChildProcess {
    stdio: {
      3?: ChildPipe & { write(data: string): boolean };
      4?: ChildPipe & { setEncoding(encoding: 'utf8'): void };
    };
    stderr: {
      on(event: 'data', listener: (chunk: { toString(encoding?: string): string }) => void): void;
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
