import { withQuery } from './api/client';

export function denialRoute(id: string) {
  return withQuery('#/denials', { request_id: id });
}
