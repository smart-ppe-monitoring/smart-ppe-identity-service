import { openapiRegistry } from "../../config/openapi/openapi.registry";
import {
  findAllUserSchema,
  createUserSchema,
  updateUserSchema,
  userIdParamSchema,
  assignUserSitesSchema,
  userSessionParamsSchema,
  userDeviceParamsSchema,
  adminResetPasswordSchema,
  siteStaffQuerySchema,
} from "./user.validation";
import { z } from "zod";

export function registerUserOpenApi(): void {
  openapiRegistry.register("CreateUserRequest", createUserSchema);
  openapiRegistry.register("UpdateUserRequest", updateUserSchema);

  // GET /users
  openapiRegistry.registerPath({
    method: "get",
    path: "/users",
    tags: ["Users"],
    summary: "Danh sách người dùng (Phân trang, tìm kiếm & lọc)",
    description:
      "Lấy danh sách người dùng có hỗ trợ phân trang, tìm kiếm toàn văn và lọc theo siteId (nhân sự thuộc công trường), excludeSiteId (nhân sự chưa thuộc công trường), twoFactorEnabled (trạng thái 2FA TOTP) và isLocked (tài khoản bị vô hiệu hóa hoặc đang trong thời gian khóa).",
    security: [{ BearerAuth: [] }],
    request: {
      query: findAllUserSchema,
    },
    responses: {
      200: {
        description: "Lấy danh sách thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              data: z.array(
                z.object({
                  id: z.string().uuid(),
                  email: z.string().email(),
                  fullName: z.string().nullable(),
                  phoneNumber: z.string().nullable(),
                  avatarUrl: z.string().nullable(),
                  siteIds: z.array(z.string().uuid()),
                  isActive: z.boolean(),
                  twoFactorEnabled: z.boolean(),
                  mustChangePassword: z.boolean(),
                  role: z.object({
                    id: z.string().uuid(),
                    name: z.string(),
                  }),
                  createdAt: z.string().datetime(),
                }),
              ),
              meta: z.object({
                total: z.number(),
                page: z.number(),
                limit: z.number(),
                totalPages: z.number(),
              }),
            }),
          },
        },
      },
      403: { description: "Không có quyền USER_READ" },
      422: {
        description:
          "Tham số truy vấn không hợp lệ (ví dụ: siteId hoặc excludeSiteId không đúng định dạng UUID)",
      },
    },
  });

  // GET /users/summary
  openapiRegistry.registerPath({
    method: "get",
    path: "/users/summary",
    tags: ["Users"],
    summary: "Thống kê tổng hợp người dùng (KPI Summary)",
    description:
      "Tổng hợp số liệu KPI người dùng chưa bị xóa mềm trực tiếp trên database: total, active, twoFactor, locked (!isActive hoặc lockedUntil > now) và phân bổ theo vai trò byRole.",
    security: [{ BearerAuth: [] }],
    responses: {
      200: {
        description: "Lấy thống kê tổng hợp thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              data: z.object({
                total: z.number().int(),
                active: z.number().int(),
                twoFactor: z.number().int(),
                locked: z.number().int(),
                byRole: z.record(z.string(), z.number().int()),
              }),
            }),
          },
        },
      },
      401: { description: "Chưa xác thực" },
      403: { description: "Không có quyền USER_READ" },
    },
  });

  // GET /users/site-staff
  openapiRegistry.registerPath({
    method: "get",
    path: "/users/site-staff",
    tags: ["Users"],
    summary:
      "Danh sách nhân sự vận hành an toàn của công trường (Điều phối sự cố)",
    description:
      "Lấy danh sách nhân sự đang hoạt động (không bị xóa mềm, không thuộc vai trò USER hoặc ADMIN) thuộc công trường chỉ định theo siteId. Yêu cầu một trong các quyền PPE_INCIDENT_MANAGE, PPE_INCIDENT_REVIEW hoặc USER_READ; người dùng không phải ADMIN chỉ được truy vấn công trường nằm trong siteIds của mình.",
    security: [{ BearerAuth: [] }],
    request: {
      query: siteStaffQuerySchema,
    },
    responses: {
      200: {
        description: "Lấy danh sách nhân sự công trường thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              data: z.array(
                z.object({
                  id: z.string().uuid(),
                  fullName: z.string().nullable(),
                  email: z.string().email().nullable(),
                  phoneNumber: z.string().nullable(),
                  role: z.object({
                    name: z.string(),
                  }),
                  siteIds: z.array(z.string().uuid()),
                  isActive: z.boolean(),
                }),
              ),
            }),
          },
        },
      },
      401: { description: "Chưa xác thực" },
      403: {
        description:
          "Không đủ quyền hoặc truy vấn công trường ngoài phạm vi siteIds",
      },
      422: {
        description: "Thiếu siteId hoặc siteId không đúng định dạng UUID",
      },
    },
  });

  // GET /users/:id
  openapiRegistry.registerPath({
    method: "get",
    path: "/users/{id}",
    tags: ["Users"],
    summary: "Chi tiết thông tin người dùng theo ID",
    security: [{ BearerAuth: [] }],
    request: {
      params: userIdParamSchema,
    },
    responses: {
      200: {
        description: "Lấy chi tiết thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              data: z.object({
                id: z.string().uuid(),
                email: z.string().email(),
                fullName: z.string().nullable(),
                phoneNumber: z.string().nullable(),
                avatarUrl: z.string().nullable(),
                siteIds: z.array(z.string().uuid()),
                isActive: z.boolean(),
                emailVerifiedAt: z.string().datetime().nullable(),
                twoFactorEnabled: z.boolean(),
                mustChangePassword: z.boolean(),
                role: z.object({
                  id: z.string().uuid(),
                  name: z.string(),
                }),
                createdAt: z.string().datetime(),
              }),
            }),
          },
        },
      },
      404: { description: "Không tìm thấy người dùng" },
    },
  });

  // POST /users
  openapiRegistry.registerPath({
    method: "post",
    path: "/users",
    tags: ["Users"],
    summary: "Tạo tài khoản người dùng mới (Dành cho Quản trị viên)",
    security: [{ BearerAuth: [] }],
    request: {
      body: {
        content: {
          "application/json": { schema: createUserSchema },
        },
      },
    },
    responses: {
      201: {
        description: "Tạo người dùng thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              data: z.object({
                id: z.string().uuid(),
                email: z.string().email(),
                fullName: z.string().nullable(),
                roleId: z.string().uuid(),
                isActive: z.boolean(),
              }),
            }),
          },
        },
      },
      400: { description: "Dữ liệu không hợp lệ hoặc Email đã tồn tại" },
    },
  });

  // PUT /users/:id
  openapiRegistry.registerPath({
    method: "put",
    path: "/users/{id}",
    tags: ["Users"],
    summary: "Cập nhật thông tin người dùng theo ID",
    security: [{ BearerAuth: [] }],
    request: {
      params: userIdParamSchema,
      body: {
        content: {
          "application/json": { schema: updateUserSchema },
        },
      },
    },
    responses: {
      200: {
        description: "Cập nhật thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              data: z.object({
                id: z.string().uuid(),
                email: z.string().email(),
                fullName: z.string().nullable(),
                phoneNumber: z.string().nullable(),
                avatarUrl: z.string().nullable(),
                isActive: z.boolean(),
              }),
            }),
          },
        },
      },
      404: { description: "Không tìm thấy người dùng" },
    },
  });

  // PUT /users/:id/sites
  openapiRegistry.registerPath({
    method: "put",
    path: "/users/{id}/sites",
    tags: ["Users"],
    summary: "Phân công danh sách công trường cho người dùng (Admin)",
    security: [{ BearerAuth: [] }],
    request: {
      params: userIdParamSchema,
      body: {
        content: {
          "application/json": { schema: assignUserSitesSchema },
        },
      },
    },
    responses: {
      200: {
        description: "Cập nhật công trường thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              data: z.object({
                id: z.string().uuid(),
                siteIds: z.array(z.string().uuid()),
              }),
            }),
          },
        },
      },
      403: { description: "Chỉ Quản trị viên mới có quyền phân công công trường" },
      404: { description: "Không tìm thấy người dùng" },
    },
  });

  // DELETE /users/:id
  openapiRegistry.registerPath({
    method: "delete",
    path: "/users/{id}",
    tags: ["Users"],
    summary: "Xóa mềm người dùng (Soft delete & vô hiệu hóa phiên đăng nhập)",
    security: [{ BearerAuth: [] }],
    request: {
      params: userIdParamSchema,
    },
    responses: {
      200: {
        description: "Xóa người dùng thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              message: z
                .string()
                .openapi({ example: "Xóa người dùng thành công" }),
            }),
          },
        },
      },
      404: { description: "Không tìm thấy người dùng" },
    },
  });

  // POST /users/:id/restore
  openapiRegistry.registerPath({
    method: "post",
    path: "/users/{id}/restore",
    tags: ["Users"],
    summary: "Khôi phục tài khoản người dùng đã bị xóa mềm (Admin)",
    security: [{ BearerAuth: [] }],
    request: {
      params: userIdParamSchema,
    },
    responses: {
      200: {
        description: "Khôi phục người dùng thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              message: z
                .string()
                .openapi({ example: "User restored successfully" }),
              data: z.object({
                id: z.string().uuid(),
                email: z.string().email(),
                isActive: z.boolean(),
              }),
            }),
          },
        },
      },
      400: { description: "Người dùng không ở trạng thái bị xóa" },
      403: { description: "Không có quyền khôi phục tài khoản" },
      404: { description: "Không tìm thấy người dùng" },
    },
  });

  // POST /users/:id/reset-password
  openapiRegistry.registerPath({
    method: "post",
    path: "/users/{id}/reset-password",
    tags: ["Users"],
    summary: "Quản trị viên đặt lại mật khẩu người dùng (Admin Reset Password)",
    security: [{ BearerAuth: [] }],
    request: {
      params: userIdParamSchema,
      body: {
        content: {
          "application/json": { schema: adminResetPasswordSchema },
        },
      },
    },
    responses: {
      200: {
        description: "Đặt lại mật khẩu thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              message: z
                .string()
                .openapi({ example: "Đặt lại mật khẩu người dùng thành công" }),
              data: z.object({
                id: z.string().uuid(),
                email: z.string().email(),
                mustChangePassword: z.boolean(),
                temporaryPassword: z.string().optional(),
              }),
            }),
          },
        },
      },
      403: { description: "Không có quyền đặt lại mật khẩu cho quản trị viên" },
      404: { description: "Không tìm thấy người dùng" },
    },
  });

  // ── User Sessions & Devices Management ──────────────────────────────────────

  // GET /users/:id/sessions
  openapiRegistry.registerPath({
    method: "get",
    path: "/users/{id}/sessions",
    tags: ["Users"],
    summary: "Danh sách các phiên đăng nhập hoạt động của người dùng (Admin)",
    security: [{ BearerAuth: [] }],
    request: { params: userIdParamSchema },
    responses: {
      200: {
        description: "Lấy danh sách phiên đăng nhập thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              data: z.array(
                z.object({
                  id: z.string().uuid(),
                  deviceName: z.string().nullable(),
                  ipAddress: z.string().nullable(),
                  createdAt: z.string().datetime(),
                  expiresAt: z.string().datetime(),
                }),
              ),
            }),
          },
        },
      },
      403: { description: "Không có quyền USER_READ" },
      404: { description: "Không tìm thấy người dùng" },
    },
  });

  // PUT /users/:id/sites
  openapiRegistry.registerPath({
    method: "put",
    path: "/users/{id}/sites",
    tags: ["Users"],
    summary: "Phân công danh sách công trường cho người dùng (Admin)",
    security: [{ BearerAuth: [] }],
    request: {
      params: userIdParamSchema,
      body: {
        content: {
          "application/json": { schema: assignUserSitesSchema },
        },
      },
    },
    responses: {
      200: {
        description: "Cập nhật công trường thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              data: z.object({
                id: z.string().uuid(),
                siteIds: z.array(z.string().uuid()),
              }),
            }),
          },
        },
      },
      403: { description: "Chỉ Quản trị viên mới có quyền phân công công trường" },
      404: { description: "Không tìm thấy người dùng" },
    },
  });

  // DELETE /users/:id/sessions/:sessionId
  openapiRegistry.registerPath({
    method: "delete",
    path: "/users/{id}/sessions/{sessionId}",
    tags: ["Users"],
    summary: "Thu hồi một phiên đăng nhập cụ thể của người dùng (Admin)",
    security: [{ BearerAuth: [] }],
    request: { params: userSessionParamsSchema },
    responses: {
      200: {
        description: "Thu hồi phiên đăng nhập thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              message: z
                .string()
                .openapi({ example: "Phiên đăng nhập đã được thu hồi" }),
            }),
          },
        },
      },
      403: { description: "Không có quyền USER_UPDATE" },
      404: { description: "Không tìm thấy người dùng hoặc phiên đăng nhập" },
    },
  });

  // PUT /users/:id/sites
  openapiRegistry.registerPath({
    method: "put",
    path: "/users/{id}/sites",
    tags: ["Users"],
    summary: "Phân công danh sách công trường cho người dùng (Admin)",
    security: [{ BearerAuth: [] }],
    request: {
      params: userIdParamSchema,
      body: {
        content: {
          "application/json": { schema: assignUserSitesSchema },
        },
      },
    },
    responses: {
      200: {
        description: "Cập nhật công trường thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              data: z.object({
                id: z.string().uuid(),
                siteIds: z.array(z.string().uuid()),
              }),
            }),
          },
        },
      },
      403: { description: "Chỉ Quản trị viên mới có quyền phân công công trường" },
      404: { description: "Không tìm thấy người dùng" },
    },
  });

  // DELETE /users/:id/sessions
  openapiRegistry.registerPath({
    method: "delete",
    path: "/users/{id}/sessions",
    tags: ["Users"],
    summary: "Thu hồi toàn bộ phiên đăng nhập của người dùng (Admin)",
    security: [{ BearerAuth: [] }],
    request: { params: userIdParamSchema },
    responses: {
      200: {
        description: "Thu hồi tất cả phiên đăng nhập thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              message: z
                .string()
                .openapi({ example: "Đã thu hồi 3 phiên đăng nhập" }),
              data: z.object({ count: z.number() }),
            }),
          },
        },
      },
      403: { description: "Không có quyền USER_UPDATE" },
      404: { description: "Không tìm thấy người dùng" },
    },
  });

  // GET /users/:id/devices
  openapiRegistry.registerPath({
    method: "get",
    path: "/users/{id}/devices",
    tags: ["Users"],
    summary: "Danh sách thiết bị đã đăng nhập của người dùng (Admin)",
    security: [{ BearerAuth: [] }],
    request: { params: userIdParamSchema },
    responses: {
      200: {
        description: "Lấy danh sách thiết bị thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              data: z.array(
                z.object({
                  id: z.string().uuid(),
                  deviceName: z.string().nullable(),
                  ipAddress: z.string().nullable(),
                  lastLoginAt: z.string().datetime(),
                  createdAt: z.string().datetime(),
                }),
              ),
            }),
          },
        },
      },
      403: { description: "Không có quyền USER_READ" },
      404: { description: "Không tìm thấy người dùng" },
    },
  });

  // PUT /users/:id/sites
  openapiRegistry.registerPath({
    method: "put",
    path: "/users/{id}/sites",
    tags: ["Users"],
    summary: "Phân công danh sách công trường cho người dùng (Admin)",
    security: [{ BearerAuth: [] }],
    request: {
      params: userIdParamSchema,
      body: {
        content: {
          "application/json": { schema: assignUserSitesSchema },
        },
      },
    },
    responses: {
      200: {
        description: "Cập nhật công trường thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              data: z.object({
                id: z.string().uuid(),
                siteIds: z.array(z.string().uuid()),
              }),
            }),
          },
        },
      },
      403: { description: "Chỉ Quản trị viên mới có quyền phân công công trường" },
      404: { description: "Không tìm thấy người dùng" },
    },
  });

  // DELETE /users/:id/devices/:deviceId
  openapiRegistry.registerPath({
    method: "delete",
    path: "/users/{id}/devices/{deviceId}",
    tags: ["Users"],
    summary: "Xóa một thiết bị khỏi tài khoản người dùng (Admin)",
    security: [{ BearerAuth: [] }],
    request: { params: userDeviceParamsSchema },
    responses: {
      200: {
        description: "Xóa thiết bị thành công",
        content: {
          "application/json": {
            schema: z.object({
              success: z.boolean().openapi({ example: true }),
              message: z
                .string()
                .openapi({ example: "Thiết bị đã được xóa khỏi tài khoản" }),
            }),
          },
        },
      },
      403: { description: "Không có quyền USER_UPDATE" },
      404: { description: "Không tìm thấy người dùng hoặc thiết bị" },
    },
  });
}
