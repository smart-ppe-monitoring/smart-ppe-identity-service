/**
 * Helper thay thế an toàn các biến placeholder dạng {{variableName}} trong chuỗi template.
 * @param template Chuỗi mẫu (ví dụ: "Chào {{fullName}}, mã xác thực là {{token}}")
 * @param variables Object chứa các giá trị biến (ví dụ: { fullName: "Nguyễn Văn A", token: "123456" })
 * @returns Chuỗi sau khi đã thay thế các biến
 */
export function renderTemplateString(
  template: string,
  variables: Record<string, unknown> = {},
  options: { escapeHtml?: boolean } = { escapeHtml: true },
): string {
  if (!template || typeof template !== "string") return "";
  const safeVariables =
    variables && typeof variables === "object" ? variables : {};

  const shouldEscape = options?.escapeHtml ?? true;

  return template.replace(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g, (_match, key) => {
    if (!Object.prototype.hasOwnProperty.call(safeVariables, key)) {
      return "";
    }
    const value = safeVariables[key];
    if (value === undefined || value === null) {
      return "";
    }
    const strVal = String(value);
    return shouldEscape ? escapeHtml(strVal) : strVal;
  });
}

/**
 * Escape các ký tự đặc biệt HTML để chống tấn công XSS / HTML Injection
 * trong nội dung email hoặc bất kỳ đầu ra HTML nào nhận dữ liệu từ người dùng.
 */
export function escapeHtml(str: string | undefined | null): string {
  if (!str) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function decodeHtmlEntitiesForSchemeCheck(raw: string): string {
  return raw
    .replace(/&#x([0-9a-f]+);?/gi, (_m, hex) => {
      const cp = parseInt(hex, 16);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff
        ? String.fromCodePoint(cp)
        : "";
    })
    .replace(/&#(\d+);?/g, (_m, dec) => {
      const cp = parseInt(dec, 10);
      return Number.isFinite(cp) && cp > 0 && cp <= 0x10ffff
        ? String.fromCodePoint(cp)
        : "";
    })
    .replace(/[\u0000-\u0020]+/g, "")
    .toLowerCase();
}

/**
 * Loại bỏ các thẻ/thuộc tính HTML nguy hiểm (<script>, <style>, <iframe>, <object>, <embed>, on*=, javascript:)
 * cho mẫu thông báo HTML do quản trị viên soạn thảo.
 */
export function sanitizeBasicHtml(html: string | undefined | null): string {
  if (!html) return "";
  let cleaned = String(html)
    .replace(
      /<\s*(script|style|iframe|object|embed|svg|math|form)\b[^>]*>[\s\S]*?<\s*\/\s*\1\s*>/gi,
      "",
    )
    .replace(
      /<\s*(script|style|iframe|object|embed|svg|math|form|meta|base|link)\b[^>]*\/?>/gi,
      "",
    )
    .replace(/<[^>]+>/g, (tag) => {
      // Strip inline event handlers even when separated by '/' instead of whitespace (e.g. <img/onerror=...>)
      let safeTag = tag.replace(
        /(?:[\s/"']+)on[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi,
        (match) => (match.startsWith('"') || match.startsWith("'") ? match[0] : ""),
      );
      // Neutralize javascript:/vbscript:/data: URIs across quoted & unquoted attributes and HTML entities
      safeTag = safeTag.replace(
        /\b(href|src|action|formaction|xlink:href)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/gi,
        (full, attr, dqVal, sqVal, uqVal) => {
          const rawVal = dqVal ?? sqVal ?? uqVal ?? "";
          const normalized = decodeHtmlEntitiesForSchemeCheck(rawVal);
          if (
            normalized.startsWith("javascript:") ||
            normalized.startsWith("vbscript:") ||
            normalized.startsWith("data:")
          ) {
            return `${attr}="#"`;
          }
          return full;
        },
      );
      return safeTag;
    });

  return cleaned;
}

/**
 * Che bớt địa chỉ email khi ghi log vận hành (giảm rò rỉ PII).
 */
export function maskEmail(email: string | undefined | null): string {
  if (!email || typeof email !== "string") return "";
  const atIdx = email.indexOf("@");
  if (atIdx <= 0) return "***";
  const local = email.slice(0, atIdx);
  const domain = email.slice(atIdx + 1);
  const visible = local.length <= 2 ? local[0] || "*" : local.slice(0, 2);
  return `${visible}***@${domain}`;
}
