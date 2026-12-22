const host = (endpoint: string) => endpoint.replace(/^https?:\/\//, '');

export const dockerLogin = (endpoint: string) =>
  `echo "$OIDC_TOKEN" | docker login '${host(endpoint)}' -u oauth2 --password-stdin`;

/** Tags follow a colon, digests an at sign. */
export function imageName(endpoint: string, repo: string, reference: string): string {
  return `${host(endpoint)}/${repo}${reference.includes(':') ? '@' : ':'}${reference}`;
}
