import { fileTypeFromBuffer } from 'file-type';

/** Safe inline media allowlist (F-05): everything else gets Content-Disposition: attachment. */
const INLINE_EXACT = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/avif',
  'image/gif',
  'video/mp4',
  'video/webm',
]);

export function isInlineMime(mime: string): boolean {
  return INLINE_EXACT.has(mime) || mime.startsWith('audio/');
}

/** Canonical extension allowlist for GET /<sha256>.<ext> (F-06). */
export const EXT_ALLOWLIST = new Set([
  'png',
  'jpg',
  'jpeg',
  'webp',
  'avif',
  'gif',
  'mp4',
  'webm',
  'mp3',
  'opus',
  'ogg',
  'wav',
  'flac',
  'pdf',
  'txt',
  'json',
]);

export interface SniffResult {
  mime: string;
  ext: string | null;
}

/** Magic-byte sniff over the first bytes of the body (never trust client headers). */
export async function sniff(head: Buffer): Promise<SniffResult> {
  const ft = await fileTypeFromBuffer(head);
  if (!ft) return { mime: 'application/octet-stream', ext: null };
  const ext = EXT_ALLOWLIST.has(ft.ext) ? ft.ext : null;
  return { mime: ft.mime, ext };
}

export function contentDispositionFor(mime: string): string {
  return isInlineMime(mime) ? 'inline' : 'attachment';
}
