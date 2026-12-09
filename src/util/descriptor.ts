export interface BlobDescriptor {
  url: string;
  sha256: string;
  size: number;
  type: string;
  uploaded: number;
  user: string;
}

/** Content-addressed blob descriptor JSON shape. */
export function buildDescriptor(
  baseUrl: string,
  b: { sha256: string; size: number; mime: string; ext: string | null; uploaded: number; user: string },
): BlobDescriptor {
  const ext = b.ext ? `.${b.ext}` : '';
  return {
    url: `${baseUrl}/${b.sha256}${ext}`,
    sha256: b.sha256,
    size: b.size,
    type: b.mime,
    uploaded: b.uploaded,
    user: b.user,
  };
}
