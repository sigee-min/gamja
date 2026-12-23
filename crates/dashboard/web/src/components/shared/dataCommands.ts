/**
 * Commands to read data outside the console. They sign with the temporary key from the Credentials
 * page and take key, region and service address from the environment. The shell stops before any
 * request when one of them is missing, so nothing falls back to a cloud default.
 */
const KEY = [': "${AWS_ACCESS_KEY_ID:?}" \\', '  "${AWS_SECRET_ACCESS_KEY:?}" \\', '  "${AWS_SESSION_TOKEN:?}" &&'];

const quote = (value: string) => `'${value.replaceAll("'", "'\\''")}'`;

/** `null` when `aws s3 cp` or a terminal would read the key as something else. */
export function s3DownloadCommand(bucket: string, key: string): string | null {
  // Control characters act on the terminal; "." and ".." parts and a final "/" act on paths.
  if (/\p{Cc}|(^|\/)\.{1,2}(\/|$)|\/$/u.test(key)) return null;
  return [
    ...KEY,
    'aws s3 cp --region "${AWS_REGION:?}" \\',
    '  --endpoint-url "${AWS_ENDPOINT_URL_S3:?}" \\',
    `  ${quote(`s3://${bucket}/${key}`)} .`,
  ].join('\n');
}

const TABLE_CALLS = {
  GetItem: { service: 'dynamodb', target: 'DynamoDB_20120810.GetItem' },
  HybridSearch: { service: 'gamjavector', target: 'GamjaVector_20260101.HybridSearch' },
};

/** The AWS CLI knows neither `BranchName` nor the vector calls, so curl signs both. */
export function tableCommand(call: keyof typeof TABLE_CALLS, body: object): string {
  const { service, target } = TABLE_CALLS[call];
  // JSON.stringify leaves these control characters as they are.
  const json = JSON.stringify(body).replace(/[\x7f-\x9f]/g, (c) => `\\u00${c.charCodeAt(0).toString(16)}`);
  // The key goes in on standard input: arguments are visible to every user of the computer.
  return [
    ...KEY,
    'curl -sS --fail-with-body --config - \\',
    `  --aws-sigv4 "aws:amz:\${AWS_REGION:?}:${service}" \\`,
    '  -H Content-Type:application/json \\',
    `  -H X-Amz-Target:${target} \\`,
    `  --data-raw ${quote(json)} \\`,
    '  --url "${AWS_ENDPOINT_URL_DYNAMODB:?}" <<EOF',
    'user = "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY"',
    'header = "X-Amz-Security-Token: $AWS_SESSION_TOKEN"',
    'EOF',
  ].join('\n');
}
