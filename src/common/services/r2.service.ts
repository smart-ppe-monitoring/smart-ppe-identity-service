import {
  S3Client,
  DeleteObjectCommand,
  DeleteObjectsCommand,
  PutObjectCommand,
  GetObjectCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  ListObjectsV2CommandOutput,
} from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import { r2Config } from "../../config/r2.config";
import { envConfig } from "../../config/env.config";

export interface R2ServiceOptions {
  accountId?: string;
  endpoint?: string;
  publicEndpoint?: string;
  publicBaseUrl?: string;
  bucketName?: string;
  forcePathStyle?: boolean;
  accessKeyId?: string;
  secretAccessKey?: string;
}

function isPlaceholderR2Value(val?: string): boolean {
  if (!val) return true;
  const trimmed = val.trim();
  if (!trimmed) return true;
  const lower = trimmed.toLowerCase();
  return (
    lower.includes("change_in_production") ||
    lower.includes("change_me") ||
    lower.startsWith("your_r2_") ||
    lower.startsWith("your-r2-") ||
    lower.startsWith("<your") ||
    lower.includes("your-public-r2-url")
  );
}

export class R2Service {
  private readonly client: S3Client;
  private readonly presignClient: S3Client;
  private readonly bucketName: string;
  private readonly internalEndpoint: string;
  private readonly publicEndpoint: string;
  private readonly publicBaseUrlOverride: string;

  constructor(options: R2ServiceOptions = {}) {
    const rawExplicitEndpoint =
      options.endpoint ?? process.env.S3_ENDPOINT ?? "";
    const explicitEndpoint = isPlaceholderR2Value(rawExplicitEndpoint)
      ? ""
      : rawExplicitEndpoint.trim().replace(/\/+$/, "");

    const rawAccountId = options.accountId ?? r2Config.accountId;
    const accountId = isPlaceholderR2Value(rawAccountId)
      ? ""
      : rawAccountId.trim();
    const isR2Configured = Boolean(
      !explicitEndpoint && accountId.length > 0,
    );

    const resolvedEndpoint = (
      explicitEndpoint ||
      (isR2Configured
        ? `https://${accountId}.r2.cloudflarestorage.com`
        : envConfig.minio.endpoint || "http://localhost:9000")
    )
      .trim()
      .replace(/\/+$/, "");

    const resolvedPublicEndpoint = (
      options.publicEndpoint ??
      (isR2Configured
        ? resolvedEndpoint
        : envConfig.minio.publicEndpoint || resolvedEndpoint)
    )
      .trim()
      .replace(/\/+$/, "");

    const forcePathStyle =
      options.forcePathStyle ??
      (isR2Configured ? false : envConfig.minio.forcePathStyle);

    const r2AccessKey = isPlaceholderR2Value(r2Config.accessKeyId)
      ? ""
      : r2Config.accessKeyId.trim();
    const r2SecretKey = isPlaceholderR2Value(r2Config.secretAccessKey)
      ? ""
      : r2Config.secretAccessKey.trim();
    const r2Bucket = isPlaceholderR2Value(r2Config.bucketName)
      ? ""
      : r2Config.bucketName.trim();
    const r2PublicBase = isPlaceholderR2Value(r2Config.publicBaseUrl)
      ? ""
      : r2Config.publicBaseUrl.trim();

    const accessKeyId =
      options.accessKeyId ??
      (isR2Configured
        ? r2AccessKey || envConfig.minio.accessKeyId
        : envConfig.minio.accessKeyId || r2AccessKey);
    const secretAccessKey =
      options.secretAccessKey ??
      (isR2Configured
        ? r2SecretKey || envConfig.minio.secretAccessKey
        : envConfig.minio.secretAccessKey || r2SecretKey);

    this.bucketName =
      options.bucketName ||
      (isR2Configured
        ? r2Bucket || envConfig.minio.bucketEvidences
        : envConfig.minio.bucketEvidences || r2Bucket);
    this.internalEndpoint = resolvedEndpoint;
    this.publicEndpoint = resolvedPublicEndpoint;
    this.publicBaseUrlOverride = (
      options.publicBaseUrl ?? (isR2Configured ? r2PublicBase : "")
    )
      .trim()
      .replace(/\/+$/, "");

    const commonConfig = {
      region: isR2Configured ? "auto" : "us-east-1",
      forcePathStyle,
      credentials: {
        accessKeyId,
        secretAccessKey,
      },
    };

    this.client = new S3Client({
      ...commonConfig,
      endpoint: this.internalEndpoint,
    });

    this.presignClient =
      this.publicEndpoint && this.publicEndpoint !== this.internalEndpoint
        ? new S3Client({
            ...commonConfig,
            endpoint: this.publicEndpoint,
          })
        : this.client;
  }

  getEndpoint(): string {
    return this.internalEndpoint;
  }

  getPublicEndpoint(): string {
    return this.publicEndpoint;
  }

  getPublicBaseUrl(): string {
    if (this.publicBaseUrlOverride.length > 0) {
      return this.publicBaseUrlOverride;
    }
    if (!this.publicEndpoint || !this.bucketName) {
      return "";
    }
    return `${this.publicEndpoint}/${this.bucketName}`;
  }

  /**
   * Tạo presigned PUT URL để client upload trực tiếp lên R2/MinIO.
   * @param key     Đường dẫn file trong bucket (VD: avatars/userId/1234.webp)
   * @param contentType  MIME type của file (VD: image/webp)
   * @returns URL có thể dùng để PUT file trong thời gian `presignedUrlExpiresIn` giây
   */
  async getPresignedUploadUrl(
    key: string,
    contentType: string,
    expiresInSeconds: number = r2Config.presignedUrlExpiresIn,
    contentLength?: number,
  ): Promise<string> {
    const command = new PutObjectCommand({
      Bucket: this.bucketName,
      Key: key,
      ContentType: contentType,
      ...(typeof contentLength === "number" &&
      Number.isFinite(contentLength) &&
      contentLength > 0
        ? { ContentLength: Math.floor(contentLength) }
        : {}),
    });

    return getSignedUrl(this.presignClient, command, {
      expiresIn: expiresInSeconds,
    });
  }

  async headObject(
    key: string,
  ): Promise<{ contentLength: number; contentType?: string } | null> {
    try {
      const res = await this.client.send(
        new HeadObjectCommand({
          Bucket: this.bucketName,
          Key: key,
        }),
      );
      return {
        contentLength: Number(res.ContentLength ?? 0),
        contentType: res.ContentType,
      };
    } catch (err: any) {
      if (
        err?.name === "NotFound" ||
        err?.$metadata?.httpStatusCode === 404
      ) {
        return null;
      }
      throw err;
    }
  }

  async readObjectPrefix(key: string, bytes = 64): Promise<Buffer> {
    const command = new GetObjectCommand({
      Bucket: this.bucketName,
      Key: key,
      Range: `bytes=0-${Math.max(0, bytes - 1)}`,
    });
    const response = await this.client.send(command);
    if (!response.Body) {
      return Buffer.alloc(0);
    }
    if (typeof (response.Body as any).transformToByteArray === "function") {
      const byteArray = await (response.Body as any).transformToByteArray();
      return Buffer.from(byteArray);
    }
    const chunks: Buffer[] = [];
    for await (const chunk of response.Body as any) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    return Buffer.concat(chunks);
  }

  extractManagedKey(url: string | null | undefined): string | null {
    if (!url || typeof url !== "string") return null;
    const cleanUrl = url.split(/[?#]/)[0];
    const bases = Array.from(
      new Set(
        [
          (r2Config.publicBaseUrl || "").trim().replace(/\/+$/, ""),
          this.getPublicBaseUrl().trim().replace(/\/+$/, ""),
        ].filter((b) => b.length > 0),
      ),
    );
    const matchedBase = bases.find((b) => cleanUrl.startsWith(`${b}/`));
    if (!matchedBase) return null;
    const key = cleanUrl.slice(matchedBase.length + 1);
    if (!key || /\.\.|\\|%2e|%2f|%5c/i.test(key)) {
      return null;
    }
    return key;
  }

  async resolveAvatarDisplayUrl(
    url: string | null | undefined,
    expiresInSeconds = 3600,
  ): Promise<string | null> {
    if (!url) return null;
    if (this.publicBaseUrlOverride.length > 0) {
      return url;
    }
    const key = this.extractManagedKey(url);
    if (!key || !key.startsWith("avatars/")) {
      return url;
    }
    try {
      return await this.getPresignedDownloadUrl(key, expiresInSeconds);
    } catch {
      return url;
    }
  }

  /**
   * Tạo presigned GET URL để client tải file private an toàn từ R2/MinIO.
   * @param key Đường dẫn file trong bucket
   * @param expiresInSeconds Thời gian hết hạn của URL (mặc định 3600 giây = 1 giờ)
   * @param originalFilename Tên file gốc (nếu truyền, sẽ thiết lập header Content-Disposition)
   */
  async getPresignedDownloadUrl(
    key: string,
    expiresInSeconds: number = 3600,
    originalFilename?: string,
  ): Promise<string> {
    let responseContentDisposition: string | undefined = undefined;
    if (originalFilename) {
      const asciiFallback = originalFilename
        .replace(/[^\x20-\x7E]/g, "_")
        .replace(/["\\]/g, "");
      const utf8Encoded = encodeURIComponent(originalFilename);
      responseContentDisposition = `attachment; filename="${asciiFallback}"; filename*=UTF-8''${utf8Encoded}`;
    }

    const command = new GetObjectCommand({
      Bucket: this.bucketName,
      Key: key,
      ResponseContentDisposition: responseContentDisposition,
    });

    return getSignedUrl(this.presignClient, command, {
      expiresIn: expiresInSeconds,
    });
  }

  /**
   * Lấy URL public truy cập file trên R2/MinIO.
   * @param key Đường dẫn file trong bucket
   */
  getPublicUrl(key: string): string {
    const base = this.getPublicBaseUrl().replace(/\/+$/, "");
    const cleanKey = key.replace(/^\/+/, "");
    return base ? `${base}/${cleanKey}` : `/${cleanKey}`;
  }

  /**
   * Liệt kê TẤT CẢ các đối tượng trong bucket theo tiền tố (Prefix).
   * Sử dụng vòng lặp ContinuationToken để xử lý bucket lớn hơn 1000 objects.
   */
  async listObjects(
    prefix?: string,
  ): Promise<Array<{ key: string; lastModified?: Date; size?: number }>> {
    try {
      const allObjects: Array<{
        key: string;
        lastModified?: Date;
        size?: number;
      }> = [];
      let continuationToken: string | undefined = undefined;

      do {
        const command: ListObjectsV2Command = new ListObjectsV2Command({
          Bucket: this.bucketName,
          Prefix: prefix,
          ContinuationToken: continuationToken,
        });

        const response: ListObjectsV2CommandOutput =
          await this.client.send(command);
        if (response.Contents) {
          for (const obj of response.Contents) {
            if (obj.Key && obj.Key.length > 0) {
              allObjects.push({
                key: obj.Key,
                lastModified: obj.LastModified,
                size: obj.Size,
              });
            }
          }
        }

        continuationToken = response.IsTruncated
          ? response.NextContinuationToken
          : undefined;
      } while (continuationToken);

      return allObjects;
    } catch (err: any) {
      console.error(
        "[R2Service] listObjects failed or bucket not accessible:",
        err?.message || err,
      );
      throw err;
    }
  }

  /**
   * Xóa file khỏi R2.
   * @param key Đường dẫn file trong bucket
   */
  async deleteFile(key: string): Promise<void> {
    const command = new DeleteObjectCommand({
      Bucket: this.bucketName,
      Key: key,
    });
    await this.client.send(command);
  }

  /**
   * Xóa hàng loạt file khỏi R2 theo batch (tối đa 1000 files/lần gọi theo chuẩn S3).
   * Trả về danh sách key đã xóa thành công và key thất bại để tránh báo cáo sai kết quả.
   * @param keys Danh sách đường dẫn file trong bucket
   */
  async deleteFiles(
    keys: string[],
  ): Promise<{ deletedKeys: string[]; failedKeys: string[] }> {
    if (!keys || keys.length === 0) {
      return { deletedKeys: [], failedKeys: [] };
    }

    const deletedKeys: string[] = [];
    const failedKeys: string[] = [];
    const CHUNK_SIZE = 1000;

    for (let i = 0; i < keys.length; i += CHUNK_SIZE) {
      const chunk = keys.slice(i, i + CHUNK_SIZE);
      const command = new DeleteObjectsCommand({
        Bucket: this.bucketName,
        Delete: {
          Objects: chunk.map((key) => ({ Key: key })),
          Quiet: true,
        },
      });
      try {
        const response = await this.client.send(command);
        const chunkErrorKeys = new Set(
          (response?.Errors || [])
            .map((err) => err.Key)
            .filter((k): k is string => typeof k === "string" && k.length > 0),
        );
        for (const key of chunk) {
          if (chunkErrorKeys.has(key)) {
            failedKeys.push(key);
          } else {
            deletedKeys.push(key);
          }
        }
      } catch (err: any) {
        console.warn(
          "[R2Service] deleteFiles chunk failed:",
          err?.message || err,
        );
        failedKeys.push(...chunk);
      }
    }

    return { deletedKeys, failedKeys };
  }

  /**
   * Tải trực tiếp Buffer lên R2/S3 (dùng cho buffer ảnh đã xử lý bởi Sharp).
   * @param key Đường dẫn file trong bucket
   * @param buffer Dữ liệu binary
   * @param contentType MIME type của file
   */
  async uploadBuffer(
    key: string,
    buffer: Buffer,
    contentType: string,
  ): Promise<{ key: string; size: number }> {
    const command = new PutObjectCommand({
      Bucket: this.bucketName,
      Key: key,
      Body: buffer,
      ContentType: contentType,
    });
    await this.client.send(command);
    return { key, size: buffer.length };
  }

  /**
   * Tải Buffer tệp từ R2/S3 về bộ nhớ (dùng để xử lý biến đổi ảnh hoặc kiểm tra).
   * @param key Đường dẫn file trong bucket
   */
  async getObjectBuffer(key: string): Promise<Buffer> {
    const command = new GetObjectCommand({
      Bucket: this.bucketName,
      Key: key,
    });
    const response = await this.client.send(command);
    if (!response.Body) {
      throw new Error(`Object body is empty for key: ${key}`);
    }
    if (typeof (response.Body as any).transformToByteArray === "function") {
      const byteArray = await (response.Body as any).transformToByteArray();
      return Buffer.from(byteArray);
    }
    const chunks: Buffer[] = [];
    for await (const chunk of response.Body as any) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    return Buffer.concat(chunks);
  }
}
