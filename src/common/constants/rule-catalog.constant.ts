/**
 * Dynamic Safety Rule Catalog, 3-Tier Rule Configs, and AI Model Capability Contracts.
 *
 * Dùng chung cho toàn bộ hệ sinh thái Smart PPE Monitoring:
 * - site-service (Source of Truth cho SafetyRuleCatalog & Site/Zone/Camera policies)
 * - reporting-service (ModelCapability manifest & dynamic breakdown metadata)
 * - incident-service (Dynamic violation code validation & ruleCategory tagging)
 */

export const RULE_CATEGORY = {
  PPE: "PPE",
  ZONE: "ZONE",
  HAZARD: "HAZARD",
  BEHAVIOR: "BEHAVIOR",
} as const;

export type RuleCategory = (typeof RULE_CATEGORY)[keyof typeof RULE_CATEGORY];

export const RULE_CATEGORY_VALUES = Object.values(RULE_CATEGORY) as [
  RuleCategory,
  ...RuleCategory[],
];

export const AI_STRATEGY_TYPE = {
  PPE_BODY_REGION: "PPE_BODY_REGION",
  POLYGON_ROI: "POLYGON_ROI",
  STANDALONE_EVENT: "STANDALONE_EVENT",
  POSE_BEHAVIOR: "POSE_BEHAVIOR",
} as const;

export type AiStrategyType =
  (typeof AI_STRATEGY_TYPE)[keyof typeof AI_STRATEGY_TYPE];

export const AI_STRATEGY_TYPE_VALUES = Object.values(AI_STRATEGY_TYPE) as [
  AiStrategyType,
  ...AiStrategyType[],
];

export const RULE_PRESENCE_MODE = {
  ABSENCE: "ABSENCE",
  PRESENCE: "PRESENCE",
} as const;

export type RulePresenceMode =
  (typeof RULE_PRESENCE_MODE)[keyof typeof RULE_PRESENCE_MODE];

export const RULE_CODE_REGEX = /^[A-Z][A-Z0-9_]{1,63}$/;

export const RULE_CATALOG_REDIS_CHANNELS = {
  CATALOG_UPDATED: "ppe.catalog.updated",
  RULES_UPDATED: "ppe.rules.updated",
} as const;

export const RULE_CONFIG_SOURCE = {
  CATALOG_DEFAULT: "CATALOG_DEFAULT",
  SITE_LEVEL: "SITE_LEVEL",
  ZONE_OVERRIDE: "ZONE_OVERRIDE",
  CAMERA_OVERRIDE: "CAMERA_OVERRIDE",
} as const;

export type RuleConfigSource =
  (typeof RULE_CONFIG_SOURCE)[keyof typeof RULE_CONFIG_SOURCE];

/**
 * Bản đồ chuẩn hóa alias cũ sang mã chuẩn trong SafetyRuleCatalog.
 */
export const LEGACY_VIOLATION_ALIASES: Readonly<Record<string, string>> = {
  NO_HARDHAT: "NO_HELMET",
  NO_HARD_HAT: "NO_HELMET",
  HELMET: "NO_HELMET",
  HARD_HAT: "NO_HELMET",
  SAFETY_VEST: "NO_VEST",
  VEST: "NO_VEST",
  UNAUTHORIZED_ZONE: "RESTRICTED_AREA",
  RESTRICT: "RESTRICTED_AREA",
  NO_GLOVE: "NO_GLOVES",
  GLOVES: "NO_GLOVES",
  SAFETY_GLOVES: "NO_GLOVES",
  NO_GOGGLE: "NO_GOGGLES",
  GOGGLES: "NO_GOGGLES",
  SAFETY_GOGGLES: "NO_GOGGLES",
  NO_BOOT: "NO_BOOTS",
  BOOTS: "NO_BOOTS",
  SAFETY_BOOTS: "NO_BOOTS",
  HARNESS: "NO_HARNESS",
  SAFETY_HARNESS: "NO_HARNESS",
} as const;

export function normalizeRuleCode(rawCode: string): string {
  const upper = rawCode.trim().toUpperCase();
  return LEGACY_VIOLATION_ALIASES[upper] ?? upper;
}

export interface RuleScheduleItem {
  daysOfWeek: number[]; // 0 (Sunday) .. 6 (Saturday)
  startTime: string; // HH:mm
  endTime: string; // HH:mm
  timezone: string; // IANA timezone, default "Asia/Ho_Chi_Minh"
}

export interface RuleAiMetadata {
  targetClass?: string;
  aliases?: string[];
  bodyRegion?: "head" | "face" | "torso" | "hands" | "feet" | "full_body" | "none";
  iouMin?: number;
  xMargin?: number;
  yMin?: number;
  yMax?: number;
  presenceMode?: RulePresenceMode;
  [key: string]: unknown;
}

export interface RuleDefaultParams {
  enabled: boolean;
  confirmationSeconds: number;
  cooldownSeconds: number;
  minConfidence: number;
  graceSeconds?: number;
  [key: string]: unknown;
}

export interface RuleConfigItem {
  code: string;
  enabled?: boolean | null;
  confirmationSeconds?: number | null;
  cooldownSeconds?: number | null;
  minConfidence?: number | null;
  severityOverride?: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | null;
  schedules?: RuleScheduleItem[] | null;
  extraParams?: Record<string, unknown> | null;
}

export interface EffectiveRuleConfigItem {
  code: string;
  category: RuleCategory;
  displayNameVi: string;
  displayNameEn: string;
  icon: string;
  colorHex: string;
  defaultSeverity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  enabled: boolean;
  confirmationSeconds: number;
  cooldownSeconds: number;
  minConfidence: number;
  severityOverride: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL" | null;
  effectiveSeverity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  schedules: RuleScheduleItem[];
  extraParams: Record<string, unknown>;
  effectiveSource: RuleConfigSource;
  modelSupported: boolean;
  isArchived: boolean;
  sortOrder: number;
}

export interface SafetyRuleCatalogItem {
  id?: string;
  code: string;
  category: RuleCategory;
  displayNameVi: string;
  displayNameEn: string;
  icon: string;
  colorHex: string;
  defaultSeverity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  alertTemplateVi: string;
  aiStrategyType: AiStrategyType;
  aiRuleMetadata: RuleAiMetadata;
  defaultParams: RuleDefaultParams;
  isArchived: boolean;
  sortOrder: number;
  createdAt?: string;
  updatedAt?: string;
}

export interface ModelCapabilityManifest {
  modelFamily: string;
  task: "OBJECT_DETECTION" | "TRACKING" | "CLASSIFICATION" | "POSE" | "SEGMENTATION" | string;
  supportedClasses: string[];
  supportedRuleCodes: string[];
}

export const DEFAULT_MODEL_CAPABILITIES: ModelCapabilityManifest = {
  modelFamily: "YOLO11",
  task: "OBJECT_DETECTION",
  supportedClasses: ["person", "helmet", "safety_vest"],
  supportedRuleCodes: ["NO_HELMET", "NO_VEST", "RESTRICTED_AREA"],
};

/**
 * Danh mục khởi tạo mặc định (3 quy tắc lõi hoạt động + 4 quy tắc PPE mở rộng mẫu disabled).
 */
export const DEFAULT_SEED_RULE_CATALOG: readonly SafetyRuleCatalogItem[] = [
  {
    code: "NO_HELMET",
    category: RULE_CATEGORY.PPE,
    displayNameVi: "Thiếu mũ bảo hộ",
    displayNameEn: "No Helmet",
    icon: "HardHat",
    colorHex: "#ef4444",
    defaultSeverity: "HIGH",
    alertTemplateVi:
      "Phát hiện {displayName} tại camera {cameraName} ({zoneName})",
    aiStrategyType: AI_STRATEGY_TYPE.PPE_BODY_REGION,
    aiRuleMetadata: {
      targetClass: "helmet",
      aliases: ["hardhat", "hard_hat", "safety_helmet", "no_hardhat"],
      bodyRegion: "head",
      presenceMode: RULE_PRESENCE_MODE.ABSENCE,
      xMargin: 0.2,
      yMin: 0,
      yMax: 0.35,
      iouMin: 0.1,
    },
    defaultParams: {
      enabled: true,
      confirmationSeconds: 2,
      cooldownSeconds: 30,
      minConfidence: 0.8,
      graceSeconds: 0.5,
    },
    isArchived: false,
    sortOrder: 10,
  },
  {
    code: "NO_VEST",
    category: RULE_CATEGORY.PPE,
    displayNameVi: "Thiếu áo phản quang",
    displayNameEn: "No Safety Vest",
    icon: "Shirt",
    colorHex: "#f59e0b",
    defaultSeverity: "HIGH",
    alertTemplateVi:
      "Phát hiện {displayName} tại camera {cameraName} ({zoneName})",
    aiStrategyType: AI_STRATEGY_TYPE.PPE_BODY_REGION,
    aiRuleMetadata: {
      targetClass: "safety_vest",
      aliases: ["vest", "reflective_vest", "no_vest"],
      bodyRegion: "torso",
      presenceMode: RULE_PRESENCE_MODE.ABSENCE,
      xMargin: 0.15,
      yMin: 0.15,
      yMax: 0.7,
      iouMin: 0.1,
    },
    defaultParams: {
      enabled: true,
      confirmationSeconds: 4,
      cooldownSeconds: 30,
      minConfidence: 0.8,
      graceSeconds: 0.5,
    },
    isArchived: false,
    sortOrder: 20,
  },
  {
    code: "RESTRICTED_AREA",
    category: RULE_CATEGORY.ZONE,
    displayNameVi: "Xâm nhập vùng cấm",
    displayNameEn: "Restricted Area Intrusion",
    icon: "AlertOctagon",
    colorHex: "#dc2626",
    defaultSeverity: "CRITICAL",
    alertTemplateVi:
      "Phát hiện {displayName} tại camera {cameraName} ({zoneName})",
    aiStrategyType: AI_STRATEGY_TYPE.POLYGON_ROI,
    aiRuleMetadata: {
      targetClass: "person",
      aliases: ["unauthorized_zone", "restrict"],
      bodyRegion: "feet",
      presenceMode: RULE_PRESENCE_MODE.PRESENCE,
    },
    defaultParams: {
      enabled: true,
      confirmationSeconds: 2,
      cooldownSeconds: 30,
      minConfidence: 0.65,
      graceSeconds: 0.5,
    },
    isArchived: false,
    sortOrder: 30,
  },
  {
    code: "NO_GLOVES",
    category: RULE_CATEGORY.PPE,
    displayNameVi: "Thiếu găng tay bảo hộ",
    displayNameEn: "No Safety Gloves",
    icon: "Hand",
    colorHex: "#8b5cf6",
    defaultSeverity: "MEDIUM",
    alertTemplateVi:
      "Phát hiện {displayName} tại camera {cameraName} ({zoneName})",
    aiStrategyType: AI_STRATEGY_TYPE.PPE_BODY_REGION,
    aiRuleMetadata: {
      targetClass: "safety_gloves",
      aliases: ["gloves", "glove", "no_glove", "no_gloves"],
      bodyRegion: "hands",
      presenceMode: RULE_PRESENCE_MODE.ABSENCE,
      xMargin: 0.25,
      yMin: 0.3,
      yMax: 0.85,
      iouMin: 0.05,
    },
    defaultParams: {
      enabled: false,
      confirmationSeconds: 3,
      cooldownSeconds: 45,
      minConfidence: 0.45,
      graceSeconds: 0.5,
    },
    isArchived: false,
    sortOrder: 40,
  },
  {
    code: "NO_GOGGLES",
    category: RULE_CATEGORY.PPE,
    displayNameVi: "Thiếu kính bảo hộ",
    displayNameEn: "No Safety Goggles",
    icon: "Glasses",
    colorHex: "#06b6d4",
    defaultSeverity: "MEDIUM",
    alertTemplateVi:
      "Phát hiện {displayName} tại camera {cameraName} ({zoneName})",
    aiStrategyType: AI_STRATEGY_TYPE.PPE_BODY_REGION,
    aiRuleMetadata: {
      targetClass: "safety_goggles",
      aliases: ["goggles", "glasses", "eye_protection", "no_goggles"],
      bodyRegion: "face",
      presenceMode: RULE_PRESENCE_MODE.ABSENCE,
      xMargin: 0.15,
      yMin: 0.05,
      yMax: 0.3,
      iouMin: 0.05,
    },
    defaultParams: {
      enabled: false,
      confirmationSeconds: 3,
      cooldownSeconds: 45,
      minConfidence: 0.45,
      graceSeconds: 0.5,
    },
    isArchived: false,
    sortOrder: 50,
  },
  {
    code: "NO_BOOTS",
    category: RULE_CATEGORY.PPE,
    displayNameVi: "Thiếu giày bảo hộ",
    displayNameEn: "No Safety Boots",
    icon: "Footprints",
    colorHex: "#0ea5e9",
    defaultSeverity: "MEDIUM",
    alertTemplateVi:
      "Phát hiện {displayName} tại camera {cameraName} ({zoneName})",
    aiStrategyType: AI_STRATEGY_TYPE.PPE_BODY_REGION,
    aiRuleMetadata: {
      targetClass: "safety_boots",
      aliases: ["boots", "shoes", "safety_shoes", "no_boots"],
      bodyRegion: "feet",
      presenceMode: RULE_PRESENCE_MODE.ABSENCE,
      xMargin: 0.15,
      yMin: 0.7,
      yMax: 1.05,
      iouMin: 0.05,
    },
    defaultParams: {
      enabled: false,
      confirmationSeconds: 3,
      cooldownSeconds: 45,
      minConfidence: 0.5,
      graceSeconds: 0.5,
    },
    isArchived: false,
    sortOrder: 60,
  },
  {
    code: "NO_HARNESS",
    category: RULE_CATEGORY.PPE,
    displayNameVi: "Thiếu dây đai an toàn",
    displayNameEn: "No Safety Harness",
    icon: "ShieldAlert",
    colorHex: "#ec4899",
    defaultSeverity: "CRITICAL",
    alertTemplateVi:
      "Phát hiện {displayName} tại camera {cameraName} ({zoneName})",
    aiStrategyType: AI_STRATEGY_TYPE.PPE_BODY_REGION,
    aiRuleMetadata: {
      targetClass: "safety_harness",
      aliases: ["harness", "safety_belt", "no_harness"],
      bodyRegion: "torso",
      presenceMode: RULE_PRESENCE_MODE.ABSENCE,
      xMargin: 0.15,
      yMin: 0.15,
      yMax: 0.75,
      iouMin: 0.05,
    },
    defaultParams: {
      enabled: false,
      confirmationSeconds: 2,
      cooldownSeconds: 30,
      minConfidence: 0.55,
      graceSeconds: 0.5,
    },
    isArchived: false,
    sortOrder: 70,
  },
] as const;

export const CORE_RULE_CODES = ["NO_HELMET", "NO_VEST", "RESTRICTED_AREA"] as const;
