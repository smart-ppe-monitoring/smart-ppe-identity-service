import { Prisma, PrismaClient } from "@prisma/client";
import bcrypt from "bcryptjs";
import { DEFAULT_SYSTEM_CONFIGS } from "../src/common/constants/system-config.constant";

const prisma = new PrismaClient();

const SYSTEM_PERMISSIONS = [
  // User Management
  {
    name: "USER_READ",
    resource: "USER",
    action: "READ",
    description: "Xem danh sách và chi tiết người dùng",
  },
  {
    name: "USER_CREATE",
    resource: "USER",
    action: "CREATE",
    description: "Tạo tài khoản người dùng mới",
  },
  {
    name: "USER_UPDATE",
    resource: "USER",
    action: "UPDATE",
    description: "Cập nhật trạng thái và thông tin người dùng",
  },
  {
    name: "USER_DELETE",
    resource: "USER",
    action: "DELETE",
    description: "Xóa mềm người dùng",
  },
  {
    name: "USER_RESTORE",
    resource: "USER",
    action: "RESTORE",
    description: "Khôi phục tài khoản người dùng đã bị xóa mềm",
  },
  {
    name: "USER_ROLE_ASSIGN",
    resource: "USER",
    action: "ASSIGN_ROLE",
    description: "Phân vai trò cho người dùng",
  },

  // Role & Permission Management
  {
    name: "ROLE_READ",
    resource: "ROLE",
    action: "READ",
    description: "Xem danh sách vai trò và phân quyền",
  },
  {
    name: "ROLE_CREATE",
    resource: "ROLE",
    action: "CREATE",
    description: "Tạo vai trò mới",
  },
  {
    name: "ROLE_UPDATE",
    resource: "ROLE",
    action: "UPDATE",
    description: "Chỉnh sửa thông tin vai trò",
  },
  {
    name: "ROLE_DELETE",
    resource: "ROLE",
    action: "DELETE",
    description: "Xóa vai trò",
  },
  {
    name: "PERMISSION_READ",
    resource: "PERMISSION",
    action: "READ",
    description: "Xem danh mục quyền hệ thống",
  },
  {
    name: "ROLE_PERMISSION_ASSIGN",
    resource: "ROLE_PERMISSION",
    action: "ASSIGN",
    description: "Gán và thu hồi quyền của vai trò",
  },

  // Notifications & Emails
  {
    name: "NOTIFICATION_READ",
    resource: "NOTIFICATION",
    action: "READ",
    description: "Xem danh sách và lịch sử email/thông báo hệ thống",
  },
  {
    name: "NOTIFICATION_CREATE",
    resource: "NOTIFICATION",
    action: "CREATE",
    description: "Tạo và bắn thông báo tới người dùng / toàn hệ thống",
  },
  {
    name: "NOTIFICATION_UPDATE",
    resource: "NOTIFICATION",
    action: "UPDATE",
    description: "Kích hoạt retry gửi lại email bị lỗi",
  },
  {
    name: "NOTIFICATION_DELETE",
    resource: "NOTIFICATION",
    action: "DELETE",
    description: "Xóa thông báo và nhật ký email",
  },
  {
    name: "NOTIFICATION_TEMPLATE_READ",
    resource: "NOTIFICATION_TEMPLATE",
    action: "READ",
    description: "Xem danh sách và chi tiết mẫu thông báo/email",
  },
  {
    name: "NOTIFICATION_TEMPLATE_MANAGE",
    resource: "NOTIFICATION_TEMPLATE",
    action: "MANAGE",
    description: "Quản lý, tạo mới, cập nhật và test mẫu thông báo",
  },

  // Audit Logs
  {
    name: "AUDIT_LOG_READ",
    resource: "AUDIT_LOG",
    action: "READ",
    description: "Xem nhật ký kiểm toán hệ thống",
  },
  {
    name: "AUDIT_LOG_EXPORT",
    resource: "AUDIT_LOG",
    action: "EXPORT",
    description: "Xuất nhật ký kiểm toán hệ thống (CSV/JSON)",
  },

  // System Maintenance
  {
    name: "MAINTENANCE_READ",
    resource: "MAINTENANCE",
    action: "READ",
    description: "Xem trạng thái và cấu hình bảo trì hệ thống",
  },
  {
    name: "MAINTENANCE_MANAGE",
    resource: "MAINTENANCE",
    action: "MANAGE",
    description: "Bật/tắt và quản lý lịch bảo trì hệ thống",
  },
  {
    name: "MAINTENANCE_BYPASS",
    resource: "MAINTENANCE",
    action: "BYPASS",
    description: "Truy cập hệ thống khi đang bật chế độ bảo trì",
  },

  // API Keys & Integrations
  {
    name: "API_KEY_READ",
    resource: "API_KEY",
    action: "READ",
    description: "Xem danh sách và chi tiết API Keys",
  },
  {
    name: "API_KEY_MANAGE",
    resource: "API_KEY",
    action: "MANAGE",
    description: "Tạo, thu hồi và quản lý API Keys",
  },

  // Webhooks
  {
    name: "WEBHOOK_READ",
    resource: "WEBHOOK",
    action: "READ",
    description: "Xem danh sách Webhook Endpoints và lịch sử giao nhận",
  },
  {
    name: "WEBHOOK_MANAGE",
    resource: "WEBHOOK",
    action: "MANAGE",
    description: "Đăng ký, cấu hình và kích hoạt retry Webhook deliveries",
  },

  // System Configuration & Feature Flags
  {
    name: "SYSTEM_CONFIG_READ",
    resource: "SYSTEM_CONFIG",
    action: "READ",
    description: "Xem cấu hình hệ thống và feature flags",
  },
  {
    name: "SYSTEM_CONFIG_MANAGE",
    resource: "SYSTEM_CONFIG",
    action: "MANAGE",
    description: "Cập nhật, thay đổi và quản lý cấu hình hệ thống",
  },

  // Scheduled / Cron Jobs Management
  {
    name: "CRON_JOB_READ",
    resource: "CRON_JOB",
    action: "READ",
    description: "Xem trạng thái và lịch sử thực thi các tác vụ định kỳ",
  },
  {
    name: "CRON_JOB_MANAGE",
    resource: "CRON_JOB",
    action: "MANAGE",
    description: "Kích hoạt thủ công hoặc thay đổi cấu hình tác vụ định kỳ",
  },

  // Files & Media Storage
  {
    name: "FILE_READ",
    resource: "FILE",
    action: "READ",
    description: "Xem và tải tệp tin trong hệ thống",
  },
  {
    name: "FILE_UPLOAD",
    resource: "FILE",
    action: "UPLOAD",
    description: "Tải tệp tin mới lên hệ thống lưu trữ",
  },
  {
    name: "FILE_DELETE",
    resource: "FILE",
    action: "DELETE",
    description: "Xóa tệp tin khỏi hệ thống lưu trữ",
  },
  {
    name: "FILE_MANAGE",
    resource: "FILE",
    action: "MANAGE",
    description:
      "Toàn quyền quản trị tất cả tệp tin của người dùng trong hệ thống",
  },

  // PPE Domain Permissions (Sites, Zones, Cameras, Safety Config, Incidents, Reporting, AI Models)
  {
    name: "PPE_SITE_READ",
    resource: "PPE_SITE",
    action: "READ",
    description: "Xem danh sách và chi tiết công trường",
  },
  {
    name: "PPE_SITE_MANAGE",
    resource: "PPE_SITE",
    action: "MANAGE",
    description: "Quản trị tạo mới, cập nhật, xóa công trường",
  },
  {
    name: "PPE_ZONE_READ",
    resource: "PPE_ZONE",
    action: "READ",
    description: "Xem danh sách và chi tiết khu vực/zone",
  },
  {
    name: "PPE_ZONE_MANAGE",
    resource: "PPE_ZONE",
    action: "MANAGE",
    description: "Quản trị tạo mới, cập nhật, xóa khu vực",
  },
  {
    name: "PPE_RESTRICTED_AREA_READ",
    resource: "PPE_RESTRICTED_AREA",
    action: "READ",
    description: "Xem cấu hình vùng hạn chế nguy hiểm",
  },
  {
    name: "PPE_RESTRICTED_AREA_MANAGE",
    resource: "PPE_RESTRICTED_AREA",
    action: "MANAGE",
    description: "Khai báo, vẽ và cấu hình vùng hạn chế trên camera",
  },
  {
    name: "PPE_CAMERA_READ",
    resource: "PPE_CAMERA",
    action: "READ",
    description: "Xem danh sách camera, luồng RTSP và trạng thái",
  },
  {
    name: "PPE_CAMERA_MANAGE",
    resource: "PPE_CAMERA",
    action: "MANAGE",
    description: "Thêm mới, cấu hình luồng RTSP và quản lý camera",
  },
  {
    name: "PPE_SAFETY_CONFIG_READ",
    resource: "PPE_SAFETY_CONFIG",
    action: "READ",
    description: "Xem cấu hình ngưỡng an toàn và quy tắc phát hiện vi phạm",
  },
  {
    name: "PPE_SAFETY_CONFIG_MANAGE",
    resource: "PPE_SAFETY_CONFIG",
    action: "MANAGE",
    description: "Cập nhật ngưỡng confidence, thời gian xác nhận và cooldown",
  },
  {
    name: "PPE_INCIDENT_READ",
    resource: "PPE_INCIDENT",
    action: "READ",
    description: "Tra cứu danh sách sự cố vi phạm PPE và bằng chứng",
  },
  {
    name: "PPE_INCIDENT_REVIEW",
    resource: "PPE_INCIDENT",
    action: "REVIEW",
    description: "Xác nhận vi phạm: True Violation hoặc False Alarm",
  },
  {
    name: "PPE_INCIDENT_UPDATE",
    resource: "PPE_INCIDENT",
    action: "UPDATE",
    description: "Ghi chú xử lý, phân công và đóng sự cố vi phạm",
  },
  {
    name: "PPE_INCIDENT_DELETE",
    resource: "PPE_INCIDENT",
    action: "DELETE",
    description: "Xóa bản ghi sự cố vi phạm",
  },
  {
    name: "PPE_INCIDENT_MANAGE",
    resource: "PPE_INCIDENT",
    action: "MANAGE",
    description: "Toàn quyền quản trị sự cố vi phạm PPE",
  },
  {
    name: "PPE_REPORTING_READ",
    resource: "PPE_REPORTING",
    action: "READ",
    description: "Xem dashboard tổng hợp, thống kê vi phạm an toàn",
  },
  {
    name: "PPE_REPORTING_EXPORT",
    resource: "PPE_REPORTING",
    action: "EXPORT",
    description: "Xuất báo cáo vi phạm an toàn (PDF/Excel)",
  },
  {
    name: "PPE_AI_METRICS_READ",
    resource: "PPE_REPORTING",
    action: "READ_METRICS",
    description: "Theo dõi False Alert Rate và hiệu quả hệ thống AI",
  },
  {
    name: "PPE_MODEL_READ",
    resource: "PPE_MODEL",
    action: "READ",
    description: "Xem danh sách và thông tin phiên bản mô hình AI (YOLO)",
  },
  {
    name: "PPE_MODEL_MANAGE",
    resource: "PPE_MODEL",
    action: "MANAGE",
    description: "Quản lý triển khai, cập nhật mô hình AI",
  },

  // Message Broker & Event Ingestion
  {
    name: "PPE_BROKER_PUBLISH",
    resource: "PPE_BROKER",
    action: "PUBLISH",
    description: "Phát hành sự kiện vào Message Broker (Kafka/EventBus)",
  },
  {
    name: "PPE_BROKER_MANAGE",
    resource: "PPE_BROKER",
    action: "MANAGE",
    description: "Quản lý cấu hình Message Broker và Dead-Letter Queue",
  },

  // Reliability, Idempotency & Fault Tolerance
  {
    name: "PPE_RELIABILITY_READ",
    resource: "PPE_RELIABILITY",
    action: "READ",
    description: "Xem trạng thái Outbox, Retry và Idempotency",
  },
  {
    name: "PPE_RELIABILITY_MANAGE",
    resource: "PPE_RELIABILITY",
    action: "MANAGE",
    description: "Quản lý tái xử lý Outbox và phục hồi sự cố hệ thống",
  },
];

const USER_BASE_PERMISSIONS: string[] = [
  "NOTIFICATION_READ",
  "FILE_READ",
  "FILE_UPLOAD",
  "FILE_DELETE",
];

const SAFETY_MANAGER_PERMISSIONS: string[] = [
  "USER_READ",
  "PPE_SITE_READ",
  "PPE_SITE_MANAGE",
  "PPE_ZONE_READ",
  "PPE_ZONE_MANAGE",
  "PPE_RESTRICTED_AREA_READ",
  "PPE_RESTRICTED_AREA_MANAGE",
  "PPE_CAMERA_READ",
  "PPE_CAMERA_MANAGE",
  "PPE_SAFETY_CONFIG_READ",
  "PPE_SAFETY_CONFIG_MANAGE",
  "PPE_INCIDENT_READ",
  "PPE_INCIDENT_REVIEW",
  "PPE_INCIDENT_UPDATE",
  "PPE_INCIDENT_MANAGE",
  "PPE_REPORTING_READ",
  "PPE_REPORTING_EXPORT",
  "PPE_AI_METRICS_READ",
  "PPE_MODEL_READ",
  "NOTIFICATION_READ",
  "FILE_READ",
  "FILE_UPLOAD",
];

const SAFETY_OFFICER_PERMISSIONS: string[] = [
  "PPE_INCIDENT_READ",
  "PPE_INCIDENT_REVIEW",
  "PPE_INCIDENT_UPDATE",
  "PPE_CAMERA_READ",
  "PPE_SITE_READ",
  "PPE_ZONE_READ",
  "PPE_RESTRICTED_AREA_READ",
  "PPE_SAFETY_CONFIG_READ",
  "NOTIFICATION_READ",
  "FILE_READ",
];

const MANAGER_PERMISSIONS: string[] = [
  "USER_READ",
  "USER_RESTORE",
  "ROLE_READ",
  "PERMISSION_READ",
  "NOTIFICATION_READ",
  "NOTIFICATION_CREATE",
  "NOTIFICATION_UPDATE",
  "NOTIFICATION_TEMPLATE_READ",
  "MAINTENANCE_READ",
  "AUDIT_LOG_READ",
  "API_KEY_READ",
  "WEBHOOK_READ",
  "SYSTEM_CONFIG_READ",
  "CRON_JOB_READ",
  "FILE_READ",
  "FILE_UPLOAD",
  "FILE_MANAGE",
];

async function main() {
  // SEC-12 Fix: Chặn thực thi seed trên môi trường Production để bảo vệ dữ liệu và thông tin xác thực
  if (process.env.NODE_ENV === "production" && !process.env.FORCE_SEED) {
    console.warn(
      "[SECURITY ALERT] Seeding is strictly disabled in production to protect credentials and system state. Exiting safely.",
    );
    return;
  }

  console.log("Starting Dynamic RBAC Seeding...");

  // 1. Seed Permissions
  const permissionMap: Record<string, string> = {};
  for (const perm of SYSTEM_PERMISSIONS) {
    const record = await prisma.permission.upsert({
      where: { name: perm.name },
      update: {
        description: perm.description,
        resource: perm.resource,
        action: perm.action,
        isSystem: true,
      },
      create: {
        name: perm.name,
        description: perm.description,
        resource: perm.resource,
        action: perm.action,
        isSystem: true,
      },
    });
    permissionMap[perm.name] = record.id;
  }
  console.log(
    `Upserted ${Object.keys(permissionMap).length} system permissions`,
  );

  // 2. Seed System Roles
  const roles = [
    {
      name: "ADMIN",
      description: "Quản trị viên toàn quyền hệ thống",
      isSystem: true,
    },
    {
      name: "SAFETY_MANAGER",
      description: "Quản lý an toàn công trường (Công trường, Camera, Cấu hình AI, Báo cáo)",
      isSystem: true,
    },
    {
      name: "SAFETY_OFFICER",
      description: "Cán bộ an toàn trực ban (Giám sát cảnh báo, Duyệt True/False Alarm, Xử lý sự cố)",
      isSystem: true,
    },
    {
      name: "MANAGER",
      description: "Quản lý vận hành và nhân sự",
      isSystem: true,
    },
    { name: "USER", description: "Người dùng thông thường", isSystem: true },
  ];

  const roleMap: Record<string, string> = {};
  for (const r of roles) {
    const role = await prisma.role.upsert({
      where: { name: r.name },
      update: {
        description: r.description,
        isSystem: r.isSystem,
      },
      create: {
        name: r.name,
        description: r.description,
        isSystem: r.isSystem,
      },
    });
    roleMap[r.name] = role.id;
    console.log(`Role ${r.name} upserted with ID ${role.id}`);
  }

  // 3. Seed Role-Permissions Mapping
  const rolePermissionAssignments: Record<string, string[]> = {
    ADMIN: SYSTEM_PERMISSIONS.map((p) => p.name),
    SAFETY_MANAGER: SAFETY_MANAGER_PERMISSIONS,
    SAFETY_OFFICER: SAFETY_OFFICER_PERMISSIONS,
    MANAGER: MANAGER_PERMISSIONS,
    USER: USER_BASE_PERMISSIONS,
  };

  for (const [roleName, permList] of Object.entries(
    rolePermissionAssignments,
  )) {
    const roleId = roleMap[roleName];
    for (const permName of permList) {
      const permissionId = permissionMap[permName];
      if (roleId && permissionId) {
        await prisma.rolePermission.upsert({
          where: {
            roleId_permissionId: {
              roleId,
              permissionId,
            },
          },
          update: {},
          create: {
            roleId,
            permissionId,
          },
        });
      }
    }
    console.log(`Mapped ${permList.length} permissions to role ${roleName}`);
  }

  // 4. Seed Standard Users
  const adminPassword = await bcrypt.hash("Admin@123456", 10);
  const managerPassword = await bcrypt.hash("Manager@123456", 10);
  const officerPassword = await bcrypt.hash("Officer@123456", 10);
  const userPassword = await bcrypt.hash("User@123456", 10);

  // 4.1 PPE Standard Accounts (D08.pdf specifications)
  const DEMO_PRIMARY_SITE_ID =
    process.env.DEMO_SITE_ID || "01950000-0000-7000-8000-000000000001";

  const ppeUsers = [
    {
      email: "admin@ppe.local",
      password: adminPassword,
      fullName: "Quản trị viên hệ thống",
      role: "ADMIN",
      defaultSiteIds: [] as string[],
    },
    {
      email: "manager@ppe.local",
      password: managerPassword,
      fullName: "Nguyễn Văn Quản Lý",
      role: "SAFETY_MANAGER",
      defaultSiteIds: [DEMO_PRIMARY_SITE_ID],
    },
    {
      email: "officer@ppe.local",
      password: officerPassword,
      fullName: "Trần Thị An Toàn",
      role: "SAFETY_OFFICER",
      defaultSiteIds: [DEMO_PRIMARY_SITE_ID],
    },
    {
      email: "user@ppe.local",
      password: userPassword,
      fullName: "Nguyễn Văn Công Nhân",
      role: "USER",
      defaultSiteIds: [] as string[],
    },
  ];

  for (const u of ppeUsers) {
    const existingUser = await prisma.user.findUnique({
      where: { email: u.email },
      select: { id: true, siteIds: true },
    });

    if (!existingUser) {
      await prisma.user.create({
        data: {
          email: u.email,
          password: u.password,
          fullName: u.fullName,
          roleId: roleMap[u.role],
          siteIds: u.defaultSiteIds,
          isActive: true,
          emailVerifiedAt: new Date(),
        },
      });
    } else {
      await prisma.user.update({
        where: { email: u.email },
        data: {
          fullName: u.fullName,
          roleId: roleMap[u.role],
          ...((existingUser.siteIds?.length ?? 0) === 0 &&
          u.defaultSiteIds.length > 0
            ? { siteIds: u.defaultSiteIds }
            : {}),
          // SEC-12 Fix: Tuyệt đối KHÔNG ghi đè password hoặc isActive nếu tài khoản đã tồn tại
          // Tránh reset mật khẩu quản trị viên về mặc định (Admin@123456) hoặc tự ý kích hoạt lại tài khoản đã bị khóa
        },
      });
    }
    console.log(`User ${u.email} upserted with role ${u.role}`);
  }

  // 5. Seed Default Maintenance Configuration
  await prisma.maintenanceConfig.upsert({
    where: { key: "DEFAULT" },
    update: {},
    create: {
      key: "DEFAULT",
      enabled: false,
      status: "ONLINE",
      title: "Hệ thống đang bảo trì",
      message:
        "Hệ thống đang được bảo trì để nâng cấp dịch vụ. Vui lòng quay lại sau.",
      bypassPermissions: ["MAINTENANCE_MANAGE", "MAINTENANCE_BYPASS"],
      bypassRoles: ["ADMIN"],
      bypassIps: [],
    },
  });
  console.log("MaintenanceConfig default seeded");

  // 6. Seed/Upgrade Default System Configs & Feature Flags (without overwriting existing values)
  for (const item of DEFAULT_SYSTEM_CONFIGS) {
    const existingConfig = await prisma.systemConfig.findUnique({
      where: { key: item.key },
    });
    if (!existingConfig) {
      await prisma.systemConfig.create({
        data: {
          key: item.key,
          value: item.value as unknown as Prisma.InputJsonValue,
          description: item.description,
          category: item.category,
          isPublic: item.isPublic,
        },
      });
    } else {
      const isStaleBoilerplate =
        (item.key === "app.name" &&
          existingConfig.value === "Backend Template Platform") ||
        (item.key === "app.support_email" &&
          existingConfig.value === "support@example.com");

      if (isStaleBoilerplate || (item.isPublic && !existingConfig.isPublic)) {
        await prisma.systemConfig.update({
          where: { key: item.key },
          data: {
            ...(isStaleBoilerplate
              ? { value: item.value as unknown as Prisma.InputJsonValue }
              : {}),
            ...(item.isPublic && !existingConfig.isPublic
              ? { isPublic: true }
              : {}),
          },
        });
      }
    }
  }
  console.log("Default system configurations & feature flags synced");

  // 7. Notification templates đã được chuyển sang smart-ppe-notification-service (ppe_notification_db)
  console.log("Seed completed successfully");
}

main()
  .catch((error) => {
    console.error(error);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
