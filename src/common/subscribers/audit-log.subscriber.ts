import { Prisma } from "@prisma/client";
import { prisma } from "../../database/prisma.client";
import { EVENT_NAMES } from "../constants/event.constant";
import { eventBus, EventBusService } from "../services/event-bus.service";
import { AuditActionCreatedPayload, EventEnvelope } from "../types/event.type";
import { isUuid } from "../helpers/uuid.helper";

export class AuditLogSubscriber {
  private readonly bus: EventBusService;
  private readonly db: typeof prisma;

  constructor(bus?: EventBusService, db?: typeof prisma) {
    this.bus = bus || eventBus;
    this.db = db || prisma;
  }

  public register(): void {
    this.bus.subscribe(
      EVENT_NAMES.AUDIT_ACTION_CREATED,
      async (envelope: EventEnvelope<AuditActionCreatedPayload>) => {
        const p = envelope.payload;
        if (!p || !isUuid(p.userId) || !p.action || !p.targetType) {
          return;
        }
        await this.db.auditLog.create({
          data: {
            actorId: p.userId,
            action: String(p.action).slice(0, 100),
            targetType: String(p.targetType).slice(0, 100),
            targetId: p.targetId ? String(p.targetId).slice(0, 100) : p.userId,
            details: (p.details ?? {}) as Prisma.InputJsonValue,
            ipAddress: p.ipAddress ? String(p.ipAddress).slice(0, 100) : null,
            userAgent: p.userAgent ? String(p.userAgent).slice(0, 500) : null,
          },
        });
      },
    );
  }
}

export const auditLogSubscriber = new AuditLogSubscriber();
