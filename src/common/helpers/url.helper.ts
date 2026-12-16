import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { AppError } from "../errors/app-error";
import { ERROR_CODE } from "../errors/error-code";

/**
 * URL & SSRF Helper
 *
 * Cung cấp các tiện ích kiểm tra URL, phát hiện Private IP / Loopback / Cloud Metadata,
 * phân giải DNS kiểm tra IP thật sự đằng sau domain (chống DNS Rebinding),
 * và kiểm tra chuỗi chuyển hướng HTTP redirect (chống SSRF qua redirect chaining).
 */

/**
 * Mở rộng địa chỉ IPv6 (đã bỏ dấu ngoặc vuông) thành mảng 8 hextet 16-bit (0..65535).
 * Hỗ trợ dạng nén `::` lẫn IPv4-embedded cuối chuỗi (vd: `::ffff:127.0.0.1`).
 */
function parseIpv6Hextets(raw: string): number[] | null {
  let addr = raw.split("%")[0].toLowerCase();
  if (!addr.includes(":")) return null;

  // Nếu phần cuối chứa IPv4 chấm (vd `64:ff9b::127.0.0.1`), chuyển 4 octet thành 2 hextet
  const lastColon = addr.lastIndexOf(":");
  const tail = addr.slice(lastColon + 1);
  if (tail.includes(".")) {
    const octets = tail.split(".");
    if (octets.length !== 4 || !octets.every((o) => /^\d+$/.test(o))) {
      return null;
    }
    const nums = octets.map(Number);
    if (nums.some((n) => n < 0 || n > 255)) return null;
    const h1 = ((nums[0] << 8) | nums[1]).toString(16);
    const h2 = ((nums[2] << 8) | nums[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${h1}:${h2}`;
  }

  const halves = addr.split("::");
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(":").filter(Boolean) : [];
  const right =
    halves.length === 2 && halves[1] ? halves[1].split(":").filter(Boolean) : [];
  const totalProvided = left.length + right.length;

  if (halves.length === 1 && totalProvided !== 8) return null;
  if (halves.length === 2 && totalProvided >= 8) return null;

  const missingZeros = halves.length === 2 ? 8 - totalProvided : 0;
  const parts = [...left, ...Array(missingZeros).fill("0"), ...right];
  if (parts.length !== 8 || !parts.every((p) => /^[0-9a-f]{1,4}$/.test(p))) {
    return null;
  }
  return parts.map((p) => parseInt(p, 16));
}

function hextetsToIpv4(h1: number, h2: number): string {
  return `${(h1 >> 8) & 0xff}.${h1 & 0xff}.${(h2 >> 8) & 0xff}.${h2 & 0xff}`;
}

/**
 * Trích xuất địa chỉ IPv4 nhúng từ các tiền tố IPv6 transition:
 * - IPv4-mapped `::ffff:0:0/96`
 * - IPv4-translated / SIIT `::ffff:0:0:0/96`
 * - IPv4-compatible `::/96` (trừ `::` và `::1`)
 * - NAT64 `64:ff9b::/96` và `64:ff9b:1::/48`
 * - 6to4 `2002::/16`
 */
function extractEmbeddedIpv4(ip: string): string | null {
  const h = parseIpv6Hextets(ip);
  if (!h) return null;

  const isZeroFirst5 =
    h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0;
  const isZeroFirst4 = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0;

  // ::ffff:x.x.x.x
  if (isZeroFirst5 && h[5] === 0xffff) {
    return hextetsToIpv4(h[6], h[7]);
  }
  // ::ffff:0:x.x.x.x (SIIT / IPv4-translated)
  if (isZeroFirst4 && h[4] === 0xffff && h[5] === 0) {
    return hextetsToIpv4(h[6], h[7]);
  }
  // ::x.x.x.x (IPv4-compatible, excluding :: and ::1)
  if (isZeroFirst5 && h[5] === 0 && (h[6] !== 0 || h[7] > 1)) {
    return hextetsToIpv4(h[6], h[7]);
  }
  // NAT64 well-known prefix 64:ff9b::/96 or local-use 64:ff9b:1::/48
  if (
    h[0] === 0x0064 &&
    h[1] === 0xff9b &&
    ((h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) || h[2] === 1)
  ) {
    return hextetsToIpv4(h[6], h[7]);
  }
  // 6to4 2002::/16 -> embeds IPv4 in h[1], h[2]
  if (h[0] === 0x2002) {
    return hextetsToIpv4(h[1], h[2]);
  }

  return null;
}

/**
 * Kiểm tra xem một địa chỉ IP (IPv4 hoặc IPv6) có thuộc dải private, loopback,
 * link-local, multicast, cloud metadata hoặc reserved hay không.
 */
export function isPrivateOrReservedIp(ip: string): boolean {
  if (!ip || typeof ip !== "string") return true;

  let trimmed = ip.trim().toLowerCase();

  // Loại bỏ cặp ngoặc vuông bao quanh IPv6 nếu có: "[::1]" -> "::1"
  if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
    trimmed = trimmed.slice(1, -1);
  }

  // ── Xử lý IPv4-mapped / SIIT / NAT64 / 6to4 / IPv4-compatible ──
  const embeddedIpv4 = extractEmbeddedIpv4(trimmed);
  if (embeddedIpv4) {
    return isPrivateOrReservedIp(embeddedIpv4);
  }

  // ── IPv4 Check ──
  const ipv4Parts = trimmed.split(".");
  if (ipv4Parts.length === 4 && ipv4Parts.every((p) => /^\d+$/.test(p))) {
    const [a, b, c, d] = ipv4Parts.map(Number);
    if (
      [a, b, c, d].some((octet) => octet < 0 || octet > 255 || isNaN(octet))
    ) {
      return true;
    }

    // 0.0.0.0/8 — Unspecified / "This host on this network"
    if (a === 0) return true;
    // 10.0.0.0/8 — Private Class A
    if (a === 10) return true;
    // 100.64.0.0/10 — Carrier-grade NAT (CGN)
    if (a === 100 && b >= 64 && b <= 127) return true;
    // 127.0.0.0/8 — Loopback
    if (a === 127) return true;
    // 169.254.0.0/16 — Link-local / Cloud Provider Instance Metadata (AWS, GCP, Azure, DO, etc.)
    if (a === 169 && b === 254) return true;
    // 172.16.0.0/12 — Private Class B (172.16.0.0 – 172.31.255.255)
    if (a === 172 && b >= 16 && b <= 31) return true;
    // 192.0.0.0/24 — IETF Protocol Assignments
    if (a === 192 && b === 0 && c === 0) return true;
    // 192.0.2.0/24 — TEST-NET-1
    if (a === 192 && b === 0 && c === 2) return true;
    // 192.168.0.0/16 — Private Class C
    if (a === 192 && b === 168) return true;
    // 198.18.0.0/15 — Network benchmark tests
    if (a === 198 && (b === 18 || b === 19)) return true;
    // 198.51.100.0/24 — TEST-NET-2
    if (a === 198 && b === 51 && c === 100) return true;
    // 203.0.113.0/24 — TEST-NET-3
    if (a === 203 && b === 0 && c === 113) return true;
    // 224.0.0.0/4 — Multicast (224.0.0.0 – 239.255.255.255)
    if (a >= 224 && a <= 239) return true;
    // 240.0.0.0/4 — Reserved for future use & 255.255.255.255 Broadcast
    if (a >= 240) return true;

    return false;
  }

  // ── IPv6 Check (dựa trên hextets đã chuẩn hóa đầy đủ 8 nhóm) ──
  if (trimmed.includes(":")) {
    const h = parseIpv6Hextets(trimmed);
    if (!h) return true; // IPv6 không hợp lệ -> fail-closed

    const allZeroExceptLast =
      h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0 && h[6] === 0;
    // Unspecified :: (0:0:0:0:0:0:0:0) or Loopback ::1 (0:0:0:0:0:0:0:1)
    if (allZeroExceptLast && (h[7] === 0 || h[7] === 1)) return true;
    // ULA fc00::/7
    if ((h[0] & 0xfe00) === 0xfc00) return true;
    // Link-local fe80::/10
    if ((h[0] & 0xffc0) === 0xfe80) return true;
    // Deprecated site-local fec0::/10
    if ((h[0] & 0xffc0) === 0xfec0) return true;
    // Multicast ff00::/8
    if ((h[0] & 0xff00) === 0xff00) return true;
    // Teredo 2001::/32, Benchmarking 2001:2::/48 & IETF Protocol Assignments 2001:0000::/23
    if (h[0] === 0x2001 && h[1] <= 0x01ff) return true;
    // Documentation 2001:db8::/32
    if (h[0] === 0x2001 && h[1] === 0x0db8) return true;
    // Discard-Only 100::/64
    if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true;

    return false;
  }

  return true;
}

/**
 * Kiểm tra xem hostname có thuộc dải private / loopback / reserved hay không.
 */
export function isPrivateOrReservedHost(hostname: string): boolean {
  if (!hostname) return true;

  // Chuẩn hóa loại bỏ khoảng trắng, chữ hoa và dấu chấm gốc FQDN (chống bypass SEC-03)
  const host = hostname.toLowerCase().trim().replace(/\.+$/, "");
  if (!host) return true;

  // Loopback and well-known local names
  if (host === "localhost" || host === "0.0.0.0") return true;

  // Bare hostname with no dot = intranet (e.g. "intranet", "myserver", "backend")
  if (!host.includes(".") && !host.startsWith("[")) return true;

  // .local / .internal / .localhost / .lan TLD
  if (/\.(local|internal|localhost|lan)$/.test(host)) return true;

  // Nếu hostname là IP trực tiếp (IPv4 hoặc IPv6)
  const isIp =
    /^\d+\.\d+\.\d+\.\d+$/.test(host) ||
    host.includes(":") ||
    (host.startsWith("[") && host.endsWith("]"));
  if (isIp) {
    return isPrivateOrReservedIp(host);
  }

  return false;
}

export interface IsPublicHttpUrlOptions {
  /**
   * Nếu `true`, cho phép private IP / loopback (chủ động opt-in cho local dev/test).
   * Mặc định: `false` (fail-closed ở mọi môi trường).
   */
  allowPrivate?: boolean;
}

export interface SafeEvidenceUrlOptions extends SafeRedirectOptions {
  /** Endpoint MinIO nội bộ được cấu hình (vd: http://ppe-minio:9000 hoặc http://localhost:9000). */
  minioEndpoint?: string;
  /** Bucket chứa ảnh bằng chứng được phép truy cập (mặc định ppe-evidences). */
  bucketName?: string;
}

const INTERNAL_EVIDENCE_DOWNLOAD_PATH_REGEX =
  /^\/api\/v1\/(?:incidents\/evidences|evidences)\/([A-Za-z0-9_-]{8,128})\/download(?:-url)?$/;

/**
 * Kiểm tra đường dẫn tương đối tới API tải bằng chứng nội bộ của chính Gateway/Incident Service.
 * Không chứa host, query string hay path traversal (`..`, `//`) nên hoàn toàn miễn nhiễm SSRF.
 */
export function isSafeInternalEvidencePath(urlString: string): boolean {
  if (!urlString || typeof urlString !== "string") return false;
  const trimmed = urlString.trim();
  if (!trimmed.startsWith("/") || trimmed.startsWith("//")) return false;
  if (trimmed.includes("..") || trimmed.includes("\\")) return false;
  return INTERNAL_EVIDENCE_DOWNLOAD_PATH_REGEX.test(trimmed);
}

/**
 * Trích xuất evidenceId từ đường dẫn tải bằng chứng nội bộ hợp lệ (`/api/v1/evidences/:id/download-url` hoặc `/download`).
 */
export function extractInternalEvidenceId(urlString: string): string | null {
  if (!isSafeInternalEvidencePath(urlString)) return null;
  const match = INTERNAL_EVIDENCE_DOWNLOAD_PATH_REGEX.exec(urlString.trim());
  return match?.[1] || null;
}

/**
 * Kiểm tra URL trỏ chính xác về MinIO endpoint & bucket chứa ảnh bằng chứng đã cấu hình.
 */
export function isTrustedMinioEvidenceUrl(
  urlString: string,
  minioEndpoint?: string,
  bucketName?: string,
): boolean {
  if (!urlString || !minioEndpoint || !bucketName) return false;
  try {
    const target = new URL(urlString);
    const trustedBase = new URL(minioEndpoint);
    if (!["http:", "https:"].includes(target.protocol)) return false;
    if (target.origin !== trustedBase.origin) return false;
    const cleanBucket = bucketName.replace(/^\/+|\/+$/g, "");
    if (!cleanBucket) return false;
    if (target.pathname.includes("..")) return false;
    return target.pathname.startsWith(`/${cleanBucket}/`);
  } catch {
    return false;
  }
}

/**
 * Kiểm tra hợp lệ URL bằng chứng PPE (tương đối nội bộ, MinIO đã cấu hình hoặc Public HTTP/HTTPS URL).
 */
export function isSafeEvidenceUrl(
  urlString: string,
  options: SafeEvidenceUrlOptions = {},
): boolean {
  if (!urlString || typeof urlString !== "string") return false;
  if (isSafeInternalEvidencePath(urlString)) return true;
  if (
    isTrustedMinioEvidenceUrl(
      urlString,
      options.minioEndpoint,
      options.bucketName,
    )
  ) {
    return true;
  }
  return isPublicHttpUrl(urlString, options);
}

/**
 * Kiểm tra URL có phải là public HTTP/HTTPS URL hợp lệ (Static Syntax Check).
 */
export function isPublicHttpUrl(
  urlString: string,
  options: IsPublicHttpUrlOptions = {},
): boolean {
  if (!urlString || typeof urlString !== "string") return false;
  try {
    const parsed = new URL(urlString);
    if (!["http:", "https:"].includes(parsed.protocol)) return false;
    if (parsed.username || parsed.password) return false;

    const allowPrivate = options.allowPrivate ?? false;
    if (allowPrivate) return true;

    return !isPrivateOrReservedHost(parsed.hostname);
  } catch {
    return false;
  }
}

/**
 * Kiểm tra URL có scheme http/https hợp lệ (backward-compatible, không chặn private IP).
 */
export function isValidHttpUrl(urlString: string): boolean {
  try {
    const parsed = new URL(urlString);
    return ["http:", "https:"].includes(parsed.protocol);
  } catch {
    return false;
  }
}

/**
 * Trích xuất hostname từ URL. Trả về chuỗi rỗng nếu URL không hợp lệ.
 */
export function extractDomain(url: string): string {
  try {
    const parsed = new URL(url);
    return parsed.hostname;
  } catch {
    return "";
  }
}

export interface DnsValidationOptions {
  /**
   * Cho phép IP private (dùng cho môi trường development / unit test)
   */
  allowPrivate?: boolean;
  /**
   * Mock resolver phục vụ kiểm thử unit test độc lập
   */
  dnsLookup?: (
    hostname: string,
    options: { all: boolean },
  ) => Promise<Array<{ address: string; family: number }>>;
}

export interface DnsValidationResult {
  isValid: boolean;
  ips: string[];
  reason?: string;
}

/**
 * Phân giải toàn bộ bản ghi DNS (IPv4 & IPv6) của domain và xác minh không có IP nào trỏ về Private/Loopback/Metadata IP.
 * Chống kỹ thuật tấn công DNS Rebinding / Public domain trỏ về IP nội bộ.
 */
export async function resolveAndValidateDns(
  hostname: string,
  options: DnsValidationOptions = {},
): Promise<DnsValidationResult> {
  const allowPrivate = options.allowPrivate ?? false;
  const cleanHost = hostname.trim().replace(/^\[|\]$/g, "");

  // 1. Nếu hostname là cú pháp IP thô hoặc localhost
  if (isPrivateOrReservedHost(hostname)) {
    if (!allowPrivate) {
      return {
        isValid: false,
        ips: [hostname],
        reason: `Hostname '${hostname}' is a private, loopback, or reserved address`,
      };
    }
    if (net.isIP(cleanHost) !== 0) {
      return { isValid: true, ips: [cleanHost] };
    }
  }

  // 2. Thực hiện DNS resolution lấy tất cả A và AAAA records
  try {
    const lookupFn =
      options.dnsLookup ?? ((host, opts) => dns.promises.lookup(host, opts));
    const rawRecords = await lookupFn(hostname, { all: true });
    const records: Array<{ address: string; family?: number }> = Array.isArray(
      rawRecords,
    )
      ? rawRecords
      : rawRecords
        ? [rawRecords]
        : [];

    if (records.length === 0) {
      return {
        isValid: false,
        ips: [],
        reason: `No DNS records found for host '${hostname}'`,
      };
    }

    const ips = records.map(
      (r: { address: string; family?: number }) => r.address,
    );

    // 3. Kiểm tra từng IP đã phân giải được
    for (const ip of ips) {
      if (isPrivateOrReservedIp(ip)) {
        if (!allowPrivate) {
          return {
            isValid: false,
            ips,
            reason: `Host '${hostname}' resolved to private/reserved IP: ${ip}`,
          };
        }
      }
    }

    return { isValid: true, ips };
  } catch (error: any) {
    return {
      isValid: false,
      ips: [],
      reason: `DNS resolution failed for '${hostname}': ${error?.message || "Lookup error"}`,
    };
  }
}

export interface SafeRedirectOptions extends DnsValidationOptions {
  /**
   * Số lần chuyển hướng (redirect) tối đa được phép. Mặc định: 5
   */
  maxRedirects?: number;
  /**
   * Thời gian chờ tối đa (ms). Mặc định: 5000ms
   */
  timeoutMs?: number;
  /**
   * Custom HTTP fetcher phục vụ kiểm thử unit test giả lập HTTP redirect
   */
  httpFetcher?: (url: string) => Promise<{
    status: number;
    headers: Record<string, string | string[] | undefined>;
  }>;
}

export interface SafeRedirectResult {
  isValid: boolean;
  initialUrl: string;
  finalUrl: string;
  redirectCount: number;
  redirectChain: string[];
  ips: string[];
  reason?: string;
}

/**
 * Kiểm tra an toàn toàn diện chuỗi URL và các bước chuyển hướng HTTP Redirect.
 *
 * Quy trình:
 * 1. Validate cú pháp URL ban đầu và resolve DNS
 * 2. Theo dõi các HTTP 301/302/303/307/308 redirect từng bước
 * 3. Tại MỖI bước redirect:
 *    - Xác thực scheme phải là http: hoặc https: (chặn redirect sang file:, ftp:, gopher:, javascript:, data:)
 *    - Kiểm tra hostname đích
 *    - Phân giải DNS của hostname đích và kiểm tra tất cả IP
 *    - Phát hiện redirect vòng lặp vô tận (cycle detection)
 * 4. Trả về kết quả an toàn và URL cuối cùng
 */
export async function resolveSafeRedirectChain(
  urlString: string,
  options: SafeRedirectOptions = {},
): Promise<SafeRedirectResult> {
  const maxRedirects = options.maxRedirects ?? 5;
  const timeoutMs = options.timeoutMs ?? 5000;
  const redirectChain: string[] = [urlString];
  let currentUrl = urlString;
  let redirectCount = 0;
  let allIps: string[] = [];

  const visitedUrls = new Set<string>();

  while (redirectCount <= maxRedirects) {
    // A. Parse URL
    let parsed: URL;
    try {
      parsed = new URL(currentUrl);
    } catch {
      return {
        isValid: false,
        initialUrl: urlString,
        finalUrl: currentUrl,
        redirectCount,
        redirectChain,
        ips: allIps,
        reason: `Invalid URL format: '${currentUrl}'`,
      };
    }

    // B. Kiểm tra Protocol
    if (!["http:", "https:"].includes(parsed.protocol)) {
      return {
        isValid: false,
        initialUrl: urlString,
        finalUrl: currentUrl,
        redirectCount,
        redirectChain,
        ips: allIps,
        reason: `Disallowed protocol '${parsed.protocol}'. Only http: and https: are permitted.`,
      };
    }

    // C. Chống Redirect Loop
    if (visitedUrls.has(currentUrl)) {
      return {
        isValid: false,
        initialUrl: urlString,
        finalUrl: currentUrl,
        redirectCount,
        redirectChain,
        ips: allIps,
        reason: `Circular redirect loop detected at '${currentUrl}'`,
      };
    }
    visitedUrls.add(currentUrl);

    // D. Phân giải DNS & kiểm tra Private IP ở bước hiện tại
    const dnsResult = await resolveAndValidateDns(parsed.hostname, options);
    allIps = Array.from(new Set([...allIps, ...dnsResult.ips]));

    if (!dnsResult.isValid) {
      return {
        isValid: false,
        initialUrl: urlString,
        finalUrl: currentUrl,
        redirectCount,
        redirectChain,
        ips: allIps,
        reason: dnsResult.reason,
      };
    }

    // E. Thực hiện request HEAD / GET không follow redirect tự động (Socket IP Pinning chống DNS Rebinding SEC-02)
    let status: number;
    let locationHeader: string | undefined;

    try {
      if (options.httpFetcher) {
        const res = await options.httpFetcher(currentUrl);
        status = res.status;
        const loc = res.headers["location"] || res.headers["Location"];
        locationHeader = Array.isArray(loc) ? loc[0] : loc;
      } else {
        const pinnedAddresses = dnsResult.ips
          .map((ip) => ip.trim().replace(/^\[|\]$/g, ""))
          .map((ip) => ({ address: ip, family: net.isIP(ip) }))
          .filter(
            (entry): entry is { address: string; family: 4 | 6 } =>
              entry.family === 4 || entry.family === 6,
          );

        if (pinnedAddresses.length === 0) {
          throw new Error(
            `No valid numeric IP resolved for '${parsed.hostname}'`,
          );
        }
        // Prefer IPv4 first on dual-stack localhost while retaining IPv6 for autoSelectFamily fallback
        pinnedAddresses.sort((a, b) => a.family - b.family);

        const client = parsed.protocol === "https:" ? https : http;
        const cleanHostname = parsed.hostname.replace(/^\[|\]$/g, "");
        const isHttps = parsed.protocol === "https:";

        const { status: fetchedStatus, location: fetchedLocation } =
          await new Promise<{ status: number; location?: string }>(
            (resolve, reject) => {
              const req = client.request(
                {
                  protocol: parsed.protocol,
                  hostname: cleanHostname,
                  port: parsed.port || (isHttps ? 443 : 80),
                  path: `${parsed.pathname}${parsed.search}`,
                  method: "HEAD",
                  headers: {
                    Host: parsed.host,
                  },
                  ...(pinnedAddresses.length > 1
                    ? ({ autoSelectFamily: true } as Record<string, unknown>)
                    : {}),
                  ...(isHttps ? { servername: cleanHostname } : {}),
                  lookup: (_hostname, lookupOpts: any, cb?: any) => {
                    const callback =
                      typeof lookupOpts === "function" ? lookupOpts : cb;
                    if (!callback) return;
                    if (lookupOpts && typeof lookupOpts === "object" && lookupOpts.all) {
                      callback(null, pinnedAddresses);
                      return;
                    }
                    const reqFamily =
                      lookupOpts && typeof lookupOpts === "object"
                        ? lookupOpts.family
                        : 0;
                    const chosen =
                      (reqFamily === 4 || reqFamily === 6
                        ? pinnedAddresses.find((entry) => entry.family === reqFamily)
                        : undefined) ?? pinnedAddresses[0];
                    callback(null, chosen.address, chosen.family);
                  },
                },
                (res) => {
                  const loc =
                    res.headers["location"] || res.headers["Location"];
                  const location = Array.isArray(loc) ? loc[0] : loc;
                  res.resume();
                  resolve({
                    status: res.statusCode || 0,
                    location,
                  });
                },
              );

              req.setTimeout(timeoutMs, () => {
                req.destroy(new Error(`Request timeout after ${timeoutMs}ms`));
              });

              req.on("error", (err) => {
                reject(err);
              });

              req.end();
            },
          );

        status = fetchedStatus;
        locationHeader = fetchedLocation;
      }
    } catch (err: any) {
      return {
        isValid: false,
        initialUrl: urlString,
        finalUrl: currentUrl,
        redirectCount,
        redirectChain,
        ips: allIps,
        reason: `Network fetch failed at '${currentUrl}': ${err?.message || "Request error"}`,
      };
    }

    // F. Kiểm tra xem có Redirect không
    const isRedirect = [301, 302, 303, 307, 308].includes(status);

    if (!isRedirect || !locationHeader) {
      // Đã tới URL cuối cùng hợp lệ
      return {
        isValid: true,
        initialUrl: urlString,
        finalUrl: currentUrl,
        redirectCount,
        redirectChain,
        ips: allIps,
      };
    }

    // G. Chuyển sang URL chuyển hướng mới
    redirectCount++;
    if (redirectCount > maxRedirects) {
      return {
        isValid: false,
        initialUrl: urlString,
        finalUrl: currentUrl,
        redirectCount,
        redirectChain,
        ips: allIps,
        reason: `Maximum redirect limit (${maxRedirects}) exceeded`,
      };
    }

    try {
      // Hỗ trợ cả absolute URL và relative URL (e.g. "/path/to/target")
      const resolvedLocation = new URL(locationHeader, currentUrl).toString();
      redirectChain.push(resolvedLocation);
      currentUrl = resolvedLocation;
    } catch {
      return {
        isValid: false,
        initialUrl: urlString,
        finalUrl: currentUrl,
        redirectCount,
        redirectChain,
        ips: allIps,
        reason: `Invalid redirect Location header '${locationHeader}'`,
      };
    }
  }

  return {
    isValid: false,
    initialUrl: urlString,
    finalUrl: currentUrl,
    redirectCount,
    redirectChain,
    ips: allIps,
    reason: `Maximum redirect limit (${maxRedirects}) exceeded`,
  };
}

/**
 * SEC-31: Xác thực URL an toàn chống tấn công SSRF:
 * 1. Kiểm tra cú pháp tĩnh (isPublicHttpUrl)
 * 2. Phân giải DNS tại runtime (resolveAndValidateDns) chống DNS Rebinding
 * 3. Kiểm tra chuỗi redirect HTTP 30x (resolveSafeRedirectChain) chống redirect về IP nội bộ / Cloud Metadata
 */
export async function assertSafePublicUrl(
  urlStr: string,
  options: SafeRedirectOptions = {},
): Promise<void> {
  if (!urlStr || typeof urlStr !== "string") {
    throw new AppError(
      "URL không hợp lệ hoặc bị trống",
      400,
      ERROR_CODE.VALIDATION_ERROR,
    );
  }

  const allowPrivate = options.allowPrivate ?? false;

  if (!isPublicHttpUrl(urlStr, { allowPrivate })) {
    throw new AppError(
      "URL không hợp lệ hoặc trỏ về địa chỉ IP nội bộ bị chặn (SSRF)",
      400,
      ERROR_CODE.VALIDATION_ERROR,
    );
  }

  if (!allowPrivate) {
    const result = await resolveSafeRedirectChain(urlStr, options);
    if (!result.isValid) {
      throw new AppError(
        `Phát hiện rủi ro SSRF: ${result.reason || "Địa chỉ đích không phải IP công khai an toàn"}`,
        400,
        ERROR_CODE.VALIDATION_ERROR,
      );
    }
  }
}

/**
 * SEC-31 (PPE Evidence Extension):
 * Cho phép đường dẫn tải ảnh nội bộ (`/api/v1/incidents/evidences/:id/download`) và URL MinIO đã whitelist,
 * đồng thời giữ nguyên toàn bộ hàng rào SSRF & DNS Rebinding với mọi URL ngoài phạm vi tin cậy.
 */
export async function assertSafeEvidenceUrl(
  urlStr: string,
  options: SafeEvidenceUrlOptions = {},
): Promise<void> {
  if (!urlStr || typeof urlStr !== "string") {
    throw new AppError(
      "URL không hợp lệ hoặc bị trống",
      400,
      ERROR_CODE.VALIDATION_ERROR,
    );
  }
  if (isSafeInternalEvidencePath(urlStr)) {
    return;
  }
  if (
    isTrustedMinioEvidenceUrl(
      urlStr,
      options.minioEndpoint,
      options.bucketName,
    )
  ) {
    return;
  }
  await assertSafePublicUrl(urlStr, options);
}
