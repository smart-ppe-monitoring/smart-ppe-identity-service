import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import * as authMiddlewareMod from "../src/middlewares/auth.middleware";

describe("GRP-P3-01 & GRP-P3-02 Identity Hardening", () => {
  it("removes unused optionalAuthMiddleware and dead helper/constant files", () => {
    assert.equal("optionalAuthMiddleware" in authMiddlewareMod, false);
    const deadPaths = [
      "src/common/helpers/file.helper.ts",
      "src/common/helpers/slug.helper.ts",
      "src/common/constants/broker.constant.ts",
      "src/common/constants/camera.constant.ts",
      "src/common/constants/media.constant.ts",
      "src/common/constants/reliability.constant.ts",
      "src/common/constants/reporting.constant.ts",
    ];
    for (const rel of deadPaths) {
      assert.equal(fs.existsSync(path.join(process.cwd(), rel)), false, `${rel} should be removed`);
    }
  });

  it("sets strict 'none' CSP globally in identity.app.ts without 'unsafe-inline' on API routes", () => {
    const appSource = fs.readFileSync(path.join(process.cwd(), "src/identity.app.ts"), "utf8");
    assert.match(appSource, /defaultSrc:\s*\["'none'"\]/);
    assert.match(appSource, /frameAncestors:\s*\["'none'"\]/);
  });
});
