import type {
  AutopilotAskResponse,
  AutopilotContext,
  AutopilotDecideRequest,
  AutopilotDecideResponse,
  AutopilotStatus,
  DecisionAiModeResponse,
  Tier2ApprovalMode,
} from '../types';
import { fetchJson, jsonPost, type RequestOptions } from './client';

// Decision AI (Autopilot Proxy)
export const getAutopilotStatus = (options?: RequestOptions) =>
  fetchJson<AutopilotStatus>('/console/api/autopilot/status', options);

export const setDecisionAiMode = (
  mode: Tier2ApprovalMode,
  csrf: string,
  options?: RequestOptions,
) => jsonPost<DecisionAiModeResponse>('/console/api/autopilot/mode', { mode }, csrf, options);

export const runAutopilotDecide = (
  payload: AutopilotDecideRequest,
  csrf: string,
  options: RequestOptions = {},
) =>
  jsonPost<AutopilotDecideResponse>('/console/api/autopilot/decide', payload, csrf, {
    timeoutMs: 30_000,
    ...options,
  });

export const askAutopilot = (
  question: string,
  csrf: string,
  context: AutopilotContext | string | null = null,
  options: RequestOptions = {},
) => {
  const serializedContext =
    typeof context === 'string'
      ? context.trim() || null
      : context
        ? JSON.stringify(context)
        : null;
  return jsonPost<AutopilotAskResponse>(
    '/console/api/autopilot/ask',
    serializedContext ? { question, context: serializedContext } : { question },
    csrf,
    { timeoutMs: 60_000, ...options },
  );
};

export const approveAutopilotCard = (id: string, csrf: string, options?: RequestOptions) =>
  jsonPost<unknown>(
    `/console/api/autopilot/approvals/${encodeURIComponent(id)}/approve`,
    {},
    csrf,
    options,
  );

export const rejectAutopilotCard = (
  id: string,
  reason: string,
  csrf: string,
  options?: RequestOptions,
) =>
  jsonPost<unknown>(
    `/console/api/autopilot/approvals/${encodeURIComponent(id)}/reject`,
    { reason },
    csrf,
    options,
  );
