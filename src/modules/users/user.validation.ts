import { z } from "zod";

export const findAllUserSchema = z.object({
  search: z
    .string()
    .trim()
    .max(100, "Từ khóa tìm kiếm tối đa 100 ký tự")
    .optional(),
  email: z.string().trim().max(150, "Email tối đa 150 ký tự").optional(),
  fullName: z.string().trim().max(100, "Họ tên tối đa 100 ký tự").optional(),
  roleName: z.string().trim().max(50, "Tên vai trò tối đa 50 ký tự").optional(),
  siteId: z
    .string()
    .uuid("ID công trường siteId phải là UUID hợp lệ")
    .optional()
    .describe("Lọc người dùng thuộc công trường theo siteId (UUID)"),
  excludeSiteId: z
    .string()
    .uuid("ID công trường excludeSiteId phải là UUID hợp lệ")
    .optional()
    .describe("Loại trừ người dùng đã thuộc công trường theo excludeSiteId (UUID)"),
  isActive: z
    .enum(["true", "false"])
    .transform((v) => v === "true")
    .optional(),
  isDeleted: z
    .enum(["true", "false"])
    .transform((v) => v === "true")
    .optional(),
  twoFactorEnabled: z
    .enum(["true", "false"])
    .transform((v) => v === "true")
    .optional()
    .describe("Lọc người dùng theo trạng thái bật/tắt xác thực hai bước (2FA TOTP)"),
  isLocked: z
    .enum(["true", "false"])
    .transform((v) => v === "true")
    .optional()
    .describe("Lọc người dùng theo trạng thái bị khóa (!isActive hoặc lockedUntil > now)"),

  sortBy: z.enum(["createdAt", "email", "fullName"]).optional(),
  order: z.enum(["asc", "desc"]).optional(),

  page: z.coerce.number().int().positive().optional().default(1),
  limit: z.coerce.number().int().min(1).max(100).optional().default(20),
});

export const userIdParamSchema = z.object({
  id: z.string().uuid("Invalid user ID format"),
});

export const createUserSchema = z.object({
  email: z
    .string()
    .trim()
    .min(1, "Email is required")
    .email("Invalid email format")
    .transform((v) => v.toLowerCase()),
  password: z
    .string()
    .min(8, "Password must be at least 8 characters")
    .max(128, "Password must not exceed 128 characters")
    .regex(/[a-z]/, "Password must contain at least one lowercase letter")
    .regex(/[A-Z]/, "Password must contain at least one uppercase letter")
    .regex(/[0-9]/, "Password must contain at least one number")
    .regex(
      /[^a-zA-Z0-9]/,
      "Password must contain at least one special character",
    ),
  roleId: z.string().uuid("Invalid roleId format"),
  fullName: z.string().trim().min(1).max(100).optional(),
  phoneNumber: z
    .string()
    .regex(/^[0-9]{10,11}$/, "Invalid phone number format")
    .optional(),
  siteIds: z
    .array(z.string().uuid("ID công trường phải là UUID hợp lệ"))
    .max(100, "Tối đa 100 công trường")
    .optional(),
  mustChangePassword: z.boolean().optional(),
});

export const adminResetPasswordSchema = z.object({
  newPassword: z
    .string()
    .min(8, "Password must be at least 8 characters")
    .max(128, "Password must not exceed 128 characters")
    .regex(/[a-z]/, "Password must contain at least one lowercase letter")
    .regex(/[A-Z]/, "Password must contain at least one uppercase letter")
    .regex(/[0-9]/, "Password must contain at least one number")
    .regex(
      /[^a-zA-Z0-9]/,
      "Password must contain at least one special character",
    )
    .optional(),
  mustChangePassword: z.boolean().default(true),
});

export const updateUserSchema = z
  .object({
    isActive: z.boolean().optional(),
    fullName: z.string().trim().min(1).max(100).optional(),
    phoneNumber: z
      .string()
      .trim()
      .refine(
        (val) => val === "" || /^[0-9]{10,11}$/.test(val),
        "Invalid phone number format",
      )
      .nullable()
      .optional(),
    siteIds: z
      .array(z.string().uuid("ID công trường phải là UUID hợp lệ"))
      .max(100, "Tối đa 100 công trường")
      .optional(),
  })
  .refine(
    (data) => Object.keys(data).length > 0,
    "Ít nhất một trường cần được cung cấp để cập nhật",
  );

export const assignUserSitesSchema = z.object({
  siteIds: z
    .array(z.string().uuid("ID công trường phải là UUID hợp lệ"))
    .max(100, "Tối đa 100 công trường"),
});

export const userSessionParamsSchema = z.object({
  id: z.string().uuid("ID người dùng phải là UUID hợp lệ"),
  sessionId: z.string().uuid("ID phiên đăng nhập phải là UUID hợp lệ"),
});

export const userDeviceParamsSchema = z.object({
  id: z.string().uuid("ID người dùng phải là UUID hợp lệ"),
  deviceId: z.string().uuid("ID thiết bị phải là UUID hợp lệ"),
});

export const internalIncidentRecipientsQuerySchema = z.object({
  siteId: z.string().uuid("ID công trường siteId phải là UUID hợp lệ").optional(),
});

export const internalActiveRecipientIdsQuerySchema = z.object({
  cursor: z.string().uuid("cursor phải là UUID hợp lệ").optional(),
  limit: z
    .preprocess(
      (v) => (v === "" || v === undefined ? undefined : v),
      z.coerce
        .number()
        .int("limit phải là số nguyên")
        .min(1, "limit tối thiểu là 1")
        .max(1000, "limit tối đa là 1000"),
    )
    .optional(),
});

export const siteStaffQuerySchema = z.object({
  siteId: z
    .string({ required_error: "ID công trường siteId là bắt buộc" })
    .uuid("ID công trường siteId phải là UUID hợp lệ")
    .describe("ID công trường cần lấy danh sách nhân sự an toàn (UUID bắt buộc)"),
});

export const internalUnassignSiteParamSchema = z.object({
  siteId: z.string().uuid("ID công trường siteId phải là UUID hợp lệ"),
});
