import { buildApiError } from '../client';

// Only buffer small, fixed-length transfers. Leave larger files to the browser's
// native streaming download after checking the response for an access denial.
const MAX_BLOB_BYTES = 4 * 1024 * 1024;

export async function download(url: string, name: string) {
  const response = await fetch(url, { credentials: 'same-origin', cache: 'no-store' });
  if (!response.ok) throw await buildApiError(response);
  const length = Number(response.headers.get('content-length') ?? NaN);
  const link = document.createElement('a');
  if (length >= 0 && length <= MAX_BLOB_BYTES && !response.headers.has('content-encoding')) {
    const src = URL.createObjectURL(await response.blob());
    link.href = src;
    link.download = name;
    setTimeout(() => URL.revokeObjectURL(src), 30000);
  } else {
    await response.body?.cancel();
    link.href = url;
    link.download = '';
  }
  link.click();
}
