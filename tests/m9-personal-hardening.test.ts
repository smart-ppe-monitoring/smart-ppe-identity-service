import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { AuthService } from "../src/modules/auth/auth.service";
import { AuthRepository } from "../src/modules/auth/auth.repository";
import { R2Service } from "../src/common/services/r2.service";
import { AuditLogSubscriber } from "../src/common/subscribers/audit-log.subscriber";
import { EventBusService } from "../src/common/services/event-bus.service";
import { EVENT_NAMES } from "../src/common/constants/event.constant";
import { ERROR_CODE } from "../src/common/errors/error-code";
import { AppError } from "../src/common/errors/app-error";
import { ROLES } from "../src/common/constants/role.constant";
import { r2Config } from "../src/config/r2.config";
import { tokenRevocationService } from "../src/common/services/token-revocation.service";

const USER_ID = "0199a001-0000-7000-8000-00000000a010";
const R2_BASE = "https://cdn.smartppe.test";
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]);

describe("Mục 9: Identity Personal Hardening (Avatar Magic Bytes, Signed Display, Revocation & Audit Subscriber)", () => {
  const originalBase = r2Config.publicBaseUrl;

  before(() => {
    (r2Config as any).publicBaseUrl = R2_BASE;
  });

  after(() => {
    (r2Config as any).publicBaseUrl = originalBase;
  });

  it("confirmAvatarUpload validates object existence, size <= 5MB, and image magic bytes (deletes invalid files)", async () => {
    const deleted: string[] = [];
    const updated: any[] = [];
    let headResult: { contentLength: number } | null = null;
    let prefixBuffer = Buffer.from("not-an-image-script");

    const r2Mock: any = {
      getPublicUrl: (k: string) => `${R2_BASE}/${k}`,
      getPublicBaseUrl: () => R2_BASE,
      resolveAvatarDisplayUrl: async (u: string) => `${u}?X-Amz-Signature=signed`,
      headObject: async () => headResult,
      readObjectPrefix: async () => prefixBuffer,
      deleteFile: async (k: string) => {
        deleted.push(k);
      },
    };

    const repo: Partial<AuthRepository> = {
      findById: async () =>
        ({ id: USER_ID, email: "u@ppe.local", avatarUrl: null, isActive: true, role: { name: ROLES.USER } }) as any,
      updateProfile: async (_id: string, payload: any) => {
        updated.push(payload);
        return {} as any;
      },
    };

    const service = new AuthService(
      repo as AuthRepository,
      undefined,
      r2Mock,
      undefined,
      { notify: async () => {} } as any,
      { publish: async () => {} } as any,
    );

    const key = `avatars/${USER_ID}/1700000000.png`;

    // 1. Missing file in storage -> 400
    headResult = null;
    await assert.rejects(
      () => service.confirmAvatarUpload(USER_ID, { key }),
      (e: any) => e instanceof AppError && e.statusCode === 400 && e.code === ERROR_CODE.VALIDATION_ERROR,
    );

    // 2. Oversized file (>5MB) -> 400 + delete
    headResult = { contentLength: 6 * 1024 * 1024 };
    await assert.rejects(
      () => service.confirmAvatarUpload(USER_ID, { key }),
      (e: any) => e instanceof AppError && e.statusCode === 400,
    );
    assert.deepEqual(deleted, [key]);
    deleted.length = 0;

    // 3. Invalid magic bytes (fake HTML/text) -> 400 + delete
    headResult = { contentLength: 1024 };
    prefixBuffer = Buffer.from("<script>alert(1)</script>");
    await assert.rejects(
      () => service.confirmAvatarUpload(USER_ID, { key }),
      (e: any) => e instanceof AppError && e.statusCode === 400,
    );
    assert.deepEqual(deleted, [key]);
    assert.equal(updated.length, 0);

    // 4. Valid PNG -> stores canonical unsigned URL in DB & returns presigned GET display URL
    prefixBuffer = PNG_MAGIC;
    const displayUrl = await service.confirmAvatarUpload(USER_ID, { key });
    assert.equal(updated.length, 1);
    assert.equal(updated[0].avatarUrl, `${R2_BASE}/${key}`);
    assert.equal(displayUrl, `${R2_BASE}/${key}?X-Amz-Signature=signed`);
  });

  it("R2Service.resolveAvatarDisplayUrl presigns avatars/ only for private MinIO mode and skips external/public CDN URLs", async () => {
    const privateR2 = new R2Service({
      accountId: "",
      endpoint: "http://ppe-minio:9000",
      publicEndpoint: "http://localhost:9000",
      bucketName: "ppe-evidences",
      accessKeyId: "minio_admin",
      secretAccessKey: "minio_admin_secret",
    });

    const unsignedMinio = `http://localhost:9000/ppe-evidences/avatars/${USER_ID}/1700000001.webp`;
    const signedMinio = await privateR2.resolveAvatarDisplayUrl(unsignedMinio);
    assert.ok(signedMinio && signedMinio.includes("X-Amz-Signature="));

    const externalGoogle = "https://lh3.googleusercontent.com/a/photo";
    assert.equal(await privateR2.resolveAvatarDisplayUrl(externalGoogle), externalGoogle);
  });

  it("confirmDeactivate calls tokenRevocationService.revokeUserAccess immediately", async () => {
    const origRevoke = tokenRevocationService.revokeUserAccess;
    const revokedUsers: string[] = [];
    (tokenRevocationService as any).revokeUserAccess = async (uid: string) => {
      revokedUsers.push(uid);
    };

    try {
      const repo: Partial<AuthRepository> = {
        findDeactivationToken: async () =>
          ({
            id: "dtok-1",
            userId: USER_ID,
            expiresAt: new Date(Date.now() + 60_000),
            user: {
              id: USER_ID,
              email: "u@ppe.local",
              avatarUrl: null,
              isActive: true,
              deletedAt: null,
              role: { name: ROLES.USER },
            },
          }) as any,
        deactivateUserAndRevokeSessions: async () => [] as any,
        createAuditLog: async () => ({}) as any,
      };

      const service = new AuthService(
        repo as AuthRepository,
        undefined,
        new R2Service(),
        undefined,
        { notify: async () => {} } as any,
        { publish: async () => {} } as any,
      );
      await service.confirmDeactivate({ token: "tok" });
      assert.deepEqual(revokedUsers, [USER_ID]);
    } finally {
      (tokenRevocationService as any).revokeUserAccess = origRevoke;
    }
  });

  it("AuditLogSubscriber persists valid audit.action.created events via prisma.auditLog.create", async () => {
    const bus = new EventBusService();
    const created: any[] = [];
    const mockDb: any = {
      auditLog: {
        create: async (args: any) => {
          created.push(args.data);
          return args.data;
        },
      },
    };
    const sub = new AuditLogSubscriber(bus, mockDb);
    sub.register();

    await bus.dispatchDirectly({
      id: "0199a001-0000-7000-8000-00000000e001",
      name: EVENT_NAMES.AUDIT_ACTION_CREATED,
      timestamp: Date.now(),
      source: "notification-service",
      payload: {
        userId: USER_ID,
        action: "CREATE_NOTIFICATION_TEMPLATE",
        targetType: "NOTIFICATION_TEMPLATE",
        targetId: "0199a001-0000-7000-8000-00000000f001",
        details: { code: "TEST_TPL" },
      },
    });

    assert.equal(created.length, 1);
    assert.equal(created[0].actorId, USER_ID);
    assert.equal(created[0].action, "CREATE_NOTIFICATION_TEMPLATE");
    await bus.close();
  });
});
