import * as React from 'react';
import { parseAsOfMs } from '@/lib/asOf';
import type { BranchRequestOptions } from '@/lib/types';
import { useRequestScope } from './useLatestRequest';

/** Undefined is intentional latest on main; null is invalid and must never reach an API. */
export type ValidatedBranchOptions = BranchRequestOptions | undefined | null;

interface BranchRequestScope {
  key: string;
  options: ValidatedBranchOptions;
  /** Reject stale callbacks as well as invalid input before they start a request. */
  optionsForDispatch: () => ValidatedBranchOptions;
}

/**
 * Bind requests and delayed reloads to one committed browser selection.
 * useLatestRequest still owns response ordering within that selection.
 */
export function useBranchRequestScope(
  target: string | null,
  branch: string,
  asOfInput: string,
  prefix = '',
): BranchRequestScope {
  const scope = useRequestScope(JSON.stringify([target, branch, asOfInput, prefix]));
  return React.useMemo<BranchRequestScope>(() => {
    const parsed = parseAsOfMs(asOfInput);
    const hasBranch = Boolean(branch && branch !== 'main');
    const options: ValidatedBranchOptions =
      parsed.kind === 'invalid'
        ? null
        : hasBranch || parsed.kind === 'valid'
          ? {
              ...(hasBranch ? { branchName: branch } : {}),
              ...(parsed.kind === 'valid' ? { asOfMs: parsed.value } : {}),
            }
          : undefined;
    return {
      key: scope.key,
      options,
      optionsForDispatch: () => (scope.isCurrent() ? options : null),
    };
  }, [scope, branch, asOfInput]);
}
