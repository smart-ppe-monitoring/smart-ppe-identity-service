import { Request, Response, NextFunction } from "express";
import {
  systemConfigService,
  SystemConfigService,
} from "./system-config.service";
import {
  CreateSystemConfigDto,
  UpdateSystemConfigDto,
  ToggleFeatureFlagDto,
  SystemConfigQueryDto,
} from "./system-config.dto";
import { ROLES } from "../../common/constants/role.constant";
import { PERMISSIONS } from "../../common/constants/permission.constant";
import { permissionCacheService } from "../../common/services/permission-cache.service";

export class SystemConfigController {
  constructor(
    private readonly service: SystemConfigService = systemConfigService,
  ) {}

  private async canViewSensitiveConfigs(req: Request): Promise<boolean> {
    if (!req.user) {
      return false;
    }
    if (req.user.role === ROLES.ADMIN || req.user.role === "ADMIN") {
      return true;
    }
    if (Array.isArray(req.user.permissions)) {
      return req.user.permissions.includes(PERMISSIONS.SYSTEM_CONFIG_MANAGE);
    }
    if (req.user.roleId) {
      try {
        const rolePerms = await permissionCacheService.getRolePermissions(
          req.user.roleId,
        );
        return rolePerms.has(PERMISSIONS.SYSTEM_CONFIG_MANAGE);
      } catch {
        return false;
      }
    }
    return false;
  }

  getPublicConfigs = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    try {
      const data = await this.service.getPublicConfigs();
      res.json({
        success: true,
        data,
      });
    } catch (error) {
      next(error);
    }
  };

  findAll = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    try {
      const query = req.query as unknown as SystemConfigQueryDto;
      const canViewSensitive = await this.canViewSensitiveConfigs(req);
      const result = canViewSensitive
        ? await this.service.findAll(query)
        : await this.service.findAll(query, { canViewSensitive: false });
      if (Array.isArray(result)) {
        res.json({
          success: true,
          data: result,
        });
      } else {
        res.json({
          success: true,
          ...result,
        });
      }
    } catch (error) {
      next(error);
    }
  };

  findByKey = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    try {
      const { key } = req.params;
      const canViewSensitive = await this.canViewSensitiveConfigs(req);
      const data = canViewSensitive
        ? await this.service.findByKey(key)
        : await this.service.findByKey(key, { canViewSensitive: false });
      res.json({
        success: true,
        data,
      });
    } catch (error) {
      next(error);
    }
  };

  create = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    try {
      const body = req.body as CreateSystemConfigDto;
      const context = {
        actorId: req.user?.id,
        ipAddress: req.ip || req.socket.remoteAddress,
        userAgent: req.headers["user-agent"],
      };

      const data = await this.service.create(body, context);
      res.status(201).json({
        success: true,
        data,
      });
    } catch (error) {
      next(error);
    }
  };

  update = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    try {
      const { key } = req.params;
      const body = req.body as UpdateSystemConfigDto;
      const context = {
        actorId: req.user?.id,
        ipAddress: req.ip || req.socket.remoteAddress,
        userAgent: req.headers["user-agent"],
      };

      const data = await this.service.update(key, body, context);
      res.json({
        success: true,
        data,
      });
    } catch (error) {
      next(error);
    }
  };

  toggleFeatureFlag = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    try {
      const { key } = req.params;
      const body = req.body as ToggleFeatureFlagDto;
      const context = {
        actorId: req.user?.id,
        ipAddress: req.ip || req.socket.remoteAddress,
        userAgent: req.headers["user-agent"],
      };

      const data = await this.service.toggleFeatureFlag(key, body, context);
      res.json({
        success: true,
        message: `Feature flag '${key}' updated successfully`,
        data,
      });
    } catch (error) {
      next(error);
    }
  };

  delete = async (
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    try {
      const { key } = req.params;
      const context = {
        actorId: req.user?.id,
        ipAddress: req.ip || req.socket.remoteAddress,
        userAgent: req.headers["user-agent"],
      };

      await this.service.delete(key, context);
      res.json({
        success: true,
        message: `Configuration '${key}' deleted successfully`,
      });
    } catch (error) {
      next(error);
    }
  };
}

export const systemConfigController = new SystemConfigController();
