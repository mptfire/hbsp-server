import { promises as fsp, createReadStream } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { Readable } from 'node:stream';
import {
  S3Client,
  GetObjectCommand,
  PutObjectCommand,
  DeleteObjectCommand,
  HeadObjectCommand,
} from '@aws-sdk/client-s3';

export interface ByteRange {
  start: number;
  end: number;
}

/**
 * Content-addressed blob storage (spec §5). Keys are the lowercase hex sha256.
 * Buckets stay PRIVATE; bytes always stream through the HBSP origin.
 */
export interface BlobStore {
  /** directory for streaming upload temp files (same volume as commit target where possible) */
  tmpDir(): Promise<string>;
  /** atomically move a completed temp file into the store */
  commit(tmpFile: string, key: string): Promise<void>;
  /** null when the object does not exist */
  get(key: string, range?: ByteRange): Promise<ReadableStream<Uint8Array> | null>;
  sizeOf(key: string): Promise<number | null>;
  del(key: string): Promise<void>;
}

export class LocalFsStore implements BlobStore {
  private tmp: string;

  constructor(private dir: string) {
    this.tmp = join(dir, 'tmp');
  }

  private path(key: string): string {
    return join(this.dir, key);
  }

  async tmpDir(): Promise<string> {
    await fsp.mkdir(this.tmp, { recursive: true });
    return this.tmp;
  }

  async commit(tmpFile: string, key: string): Promise<void> {
    await fsp.mkdir(this.dir, { recursive: true });
    await fsp.rename(tmpFile, this.path(key));
  }

  async get(key: string, range?: ByteRange): Promise<ReadableStream<Uint8Array> | null> {
    const p = this.path(key);
    try {
      await fsp.access(p);
    } catch {
      return null;
    }
    const rs = createReadStream(p, range ? { start: range.start, end: range.end } : {});
    return Readable.toWeb(rs) as unknown as ReadableStream<Uint8Array>;
  }

  async sizeOf(key: string): Promise<number | null> {
    try {
      const st = await fsp.stat(this.path(key));
      return st.size;
    } catch {
      return null;
    }
  }

  async del(key: string): Promise<void> {
    await fsp.rm(this.path(key), { force: true });
  }
}

export class S3Store implements BlobStore {
  private client: S3Client;

  constructor(
    cfg: {
      endpoint?: string;
      region: string;
      bucket: string;
      accessKeyId: string;
      secretAccessKey: string;
      forcePathStyle: boolean;
    },
    private tmp: string,
  ) {
    this.client = new S3Client({
      region: cfg.region,
      endpoint: cfg.endpoint || undefined,
      forcePathStyle: cfg.forcePathStyle,
      credentials: {
        accessKeyId: cfg.accessKeyId,
        secretAccessKey: cfg.secretAccessKey,
      },
    });
    this.bucket = cfg.bucket;
  }

  private bucket: string;

  async tmpDir(): Promise<string> {
    return this.tmp; // os.tmpdir() — capped tmpfs in the hardened container
  }

  async commit(tmpFile: string, key: string): Promise<void> {
    try {
      const st = await fsp.stat(tmpFile);
      const Body = createReadStream(tmpFile);
      await this.client.send(
        new PutObjectCommand({ Bucket: this.bucket, Key: key, Body, ContentLength: st.size }),
      );
    } finally {
      await fsp.rm(tmpFile, { force: true });
    }
  }

  async get(key: string, range?: ByteRange): Promise<ReadableStream<Uint8Array> | null> {
    try {
      const res = await this.client.send(
        new GetObjectCommand({
          Bucket: this.bucket,
          Key: key,
          Range: range ? `bytes=${range.start}-${range.end}` : undefined,
        }),
      );
      if (!res.Body) return null;
      if (typeof (res.Body as any).transformToWebStream === 'function') {
        return (res.Body as any).transformToWebStream() as ReadableStream<Uint8Array>;
      }
      return Readable.toWeb(res.Body as Readable) as unknown as ReadableStream<Uint8Array>;
    } catch (e: any) {
      if (e?.name === 'NoSuchKey' || e?.$metadata?.httpStatusCode === 404) return null;
      throw e;
    }
  }

  async sizeOf(key: string): Promise<number | null> {
    try {
      const res = await this.client.send(new HeadObjectCommand({ Bucket: this.bucket, Key: key }));
      return res.ContentLength ?? null;
    } catch (e: any) {
      if (e?.$metadata?.httpStatusCode === 404) return null;
      throw e;
    }
  }

  async del(key: string): Promise<void> {
    try {
      await this.client.send(new DeleteObjectCommand({ Bucket: this.bucket, Key: key }));
    } catch {
      /* delete is best-effort; tombstone already governs serving */
    }
  }
}

export function createStoreFromEnv(
  dataDir: string,
  env: NodeJS.ProcessEnv = process.env,
): { store: BlobStore; kind: 's3' | 'local'; detail: string } {
  if ((env.STORE_BACKEND ?? 'local') === 's3') {
    const bucket = env.S3_BUCKET ?? 'hbsp';
    return {
      kind: 's3',
      detail: bucket,
      store: new S3Store(
        {
          endpoint: env.S3_ENDPOINT || undefined,
          region: env.S3_REGION ?? 'us-east-01',
          bucket,
          accessKeyId: env.S3_ACCESS_KEY_ID ?? '',
          secretAccessKey: env.S3_SECRET_ACCESS_KEY ?? '',
          forcePathStyle: (env.S3_FORCE_PATH_STYLE ?? 'true') === 'true',
        },
        tmpdir(),
      ),
    };
  }
  const dir = join(dataDir, 'store');
  return { kind: 'local', detail: dir, store: new LocalFsStore(dir) };
}
