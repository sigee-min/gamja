import type { AuthStatus, Session } from '../types';
import { fetchJson, jsonPost, request, type RequestOptions } from './client';

// Session & Authentication (shared across User & Admin consoles)
export const getSession = (options?: RequestOptions) =>
  fetchJson<Session>('/auth/session', options);

export const getAuthStatus = (options?: RequestOptions) =>
  fetchJson<AuthStatus>('/auth/status', options);

export const login = (password: string, options?: RequestOptions) =>
  jsonPost<Session>('/auth/local/login', { username: 'admin', password }, undefined, options);

export const logout = (csrf: string, options?: RequestOptions) =>
  request<null>('/auth/logout', { ...options, method: 'POST', csrf });
