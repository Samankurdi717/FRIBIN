const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json",
};

function reply(body: Record<string, unknown>, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: corsHeaders });
}

function normalizePhone(value: unknown): string {
  let digits = String(value ?? "").replace(/\D/g, "");
  if (digits.startsWith("964")) digits = digits.slice(3);
  if (digits.startsWith("0")) digits = digits.slice(1);
  return digits.slice(-10);
}

const encoder = new TextEncoder();
function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function fromBase64url(value: string): Uint8Array {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - normalized.length % 4) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}
async function tokenKey(secret: string) {
  return crypto.subtle.importKey("raw", encoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
async function makeOwnerToken(phone: string, secret: string): Promise<string> {
  const payload = base64url(encoder.encode(JSON.stringify({ phone, exp: Date.now() + 30 * 24 * 60 * 60 * 1000 })));
  const signature = new Uint8Array(await crypto.subtle.sign("HMAC", await tokenKey(secret), encoder.encode(payload)));
  return payload + "." + base64url(signature);
}
async function isValidOwnerToken(token: string, secret: string, ownerPhone: string): Promise<boolean> {
  try {
    const [payload, signature, extra] = token.split(".");
    if (!payload || !signature || extra) return false;
    const data = JSON.parse(new TextDecoder().decode(fromBase64url(payload)));
    if (data.phone !== ownerPhone || typeof data.exp !== "number" || data.exp < Date.now()) return false;
    return await crypto.subtle.verify("HMAC", await tokenKey(secret), fromBase64url(signature), encoder.encode(payload));
  } catch {
    return false;
  }
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return reply({ error: "Method not allowed" }, 405);

  const ownerPhone = normalizePhone(Deno.env.get("FRIBIN_OWNER_PHONE"));
  const panelPassword = Deno.env.get("FRIBIN_OWNER_PANEL_PASSWORD") ?? "";
  if (!ownerPhone || panelPassword.length < 8) {
    return reply({ error: "پاراستنی خاوەن ئەپ هێشتا لە سێرڤەر ڕێک نەخراوە." }, 503);
  }

  let body: { action?: string; phone?: string; password?: string; base64?: string; mimeType?: string };
  try {
    body = await req.json();
  } catch {
    return reply({ error: "داواکاری دروست نییە." }, 400);
  }

  if (body.action === "verify") {
    const authHeader = req.headers.get("Authorization") ?? "";
    const token = authHeader.replace(/^Bearer\s+/i, "").trim();
    const valid = await isValidOwnerToken(token, panelPassword, ownerPhone);
    return reply({ owner: valid });
  }

  if (body.action === "upload_listing_image") {
    const authHeader = req.headers.get("Authorization") ?? "";
    const token = authHeader.replace(/^Bearer\s+/i, "").trim();
    if (!(await isValidOwnerToken(token, panelPassword, ownerPhone))) {
      return reply({ error: "دەسەڵاتی خاوەن ئەپ پشتڕاست نەکرایەوە." }, 401);
    }
    const supabaseUrl = Deno.env.get("SUPABASE_URL") ?? "";
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
    const mimeType = String(body.mimeType ?? "");
    const base64 = String(body.base64 ?? "");
    if (!supabaseUrl || !serviceKey) return reply({ error: "ڕێکخستنی Storage لە سێرڤەر تەواو نییە." }, 503);
    if (!["image/jpeg", "image/png", "image/webp"].includes(mimeType) || !base64 || base64.length > 5_600_000) {
      return reply({ error: "وێنەکە دەبێت JPG، PNG یان WEBP بێت و قەبارەی گونجاوی هەبێت." }, 400);
    }
    try {
      const bytes = Uint8Array.from(atob(base64), (char) => char.charCodeAt(0));
      if (bytes.byteLength > 4 * 1024 * 1024) return reply({ error: "قەبارەی وێنەکە زۆرە. وێنەیەکی بچووکتر هەڵبژێرە." }, 400);
      const headers = { apikey: serviceKey, Authorization: `Bearer ${serviceKey}`, "Content-Type": "application/json" };
      const bucketResponse = await fetch(`${supabaseUrl}/storage/v1/bucket`, {
        method: "POST", headers,
        body: JSON.stringify({ id: "fribin-listing-images", name: "fribin-listing-images", public: true, file_size_limit: 4194304, allowed_mime_types: ["image/jpeg", "image/png", "image/webp"] }),
      });
      if (!bucketResponse.ok && bucketResponse.status !== 409) {
        const detail = await bucketResponse.text();
        if (!detail.toLowerCase().includes("already exists")) throw new Error("دروستکردنی شوێنی وێنەکان سەرکەوتوو نەبوو.");
      }
      const ext = mimeType === "image/png" ? "png" : mimeType === "image/webp" ? "webp" : "jpg";
      const objectPath = `${crypto.randomUUID()}.${ext}`;
      const uploadResponse = await fetch(`${supabaseUrl}/storage/v1/object/fribin-listing-images/${objectPath}`, {
        method: "POST",
        headers: { apikey: serviceKey, Authorization: `Bearer ${serviceKey}`, "Content-Type": mimeType, "x-upsert": "false" },
        body: bytes,
      });
      if (!uploadResponse.ok) throw new Error("بارکردنی وێنە سەرکەوتوو نەبوو.");
      return reply({ ok: true, imageUrl: `${supabaseUrl}/storage/v1/object/public/fribin-listing-images/${objectPath}` });
    } catch (error) {
      return reply({ error: error instanceof Error ? error.message : "بارکردنی وێنە سەرکەوتوو نەبوو." }, 500);
    }
  }

  if (body.action !== "login") return reply({ error: "کردار ناسراوە." }, 400);

  const enteredPhone = normalizePhone(body.phone);
  const enteredPassword = String(body.password ?? "");
  if (!enteredPhone || enteredPhone !== ownerPhone || enteredPassword !== panelPassword) {
    return reply({ error: "ژمارەی مۆبایل یان پاسۆردی پانێڵ هەڵەیە." });
  }

  const token = await makeOwnerToken(ownerPhone, panelPassword);
  return reply({ owner: true, token, expiresIn: 28800 });
});
