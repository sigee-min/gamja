export function denialRoute(id: string) {
  return '#/denials?' + new URLSearchParams({ request_id: id });
}
