/** Pinned error table — spec §2.4 (REV 2.1). Every error carries an `hbsp:*` X-Reason. */
export class HttpError extends Error {
  constructor(
    public readonly status: number,
    public readonly reason: string,
    message?: string,
  ) {
    super(message ?? reason);
    this.name = 'HttpError';
  }
}

export const Errors = {
  authRequired: () => new HttpError(401, 'hbsp:hive-auth-required', 'missing Authorization'),
  authInvalid: (m?: string) => new HttpError(401, 'hbsp:auth-invalid', m),
  authExpired: () => new HttpError(401, 'hbsp:auth-expired'),
  authReplayed: () => new HttpError(401, 'hbsp:auth-replayed', 'single-use token already burned'),
  repTooLow: () => new HttpError(403, 'hbsp:reputation-too-low'),
  accountBlacklisted: () => new HttpError(403, 'hbsp:account-blacklisted'),
  blobBlacklisted: () => new HttpError(403, 'hbsp:blob-blacklisted'),
  forbidden: (m?: string) => new HttpError(403, 'hbsp:forbidden', m),
  notFound: (m?: string) => new HttpError(404, 'hbsp:blob-not-found', m),
  methodNotAllowed: () => new HttpError(405, 'hbsp:method-not-allowed'),
  hashMismatch: () => new HttpError(409, 'hbsp:hash-mismatch'),
  blobDeleted: () => new HttpError(410, 'hbsp:blob-deleted'),
  tooLarge: () => new HttpError(413, 'hbsp:payload-too-large'),
  badMime: () => new HttpError(415, 'hbsp:unsupported-media-type'),
  rangeNotSatisfiable: () => new HttpError(416, 'hbsp:range-not-satisfiable'),
  quota: () => new HttpError(429, 'hbsp:quota-exceeded'),
  legal: () => new HttpError(451, 'hbsp:blob-unavailable-legal'),
  upstream: (m?: string) => new HttpError(503, 'hbsp:upstream-unavailable', m),
};
