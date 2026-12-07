import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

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
  let digits = String(value ?? "").replace(/\\D/g, "");
  if (digits.startsWith("964")) digits = digits.slice(3);
  if (digits.startsWith("0")) digits = digits.slice(1);
  return digits.slice(-10);
}

const encoder = new TextEncoder();
function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/g, "");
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
  const payload = base64url(encoder.encode(JSON.stringify({ phone, exp: Date.now() + 8 * 60 * 60 * 1000 })));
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

  const url = Deno.env.get("SUPABASE_URL");
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const ownerPhone = normalizePhone(Deno.env.get("FRIBIN_OWNER_PHONE"));
  const panelPassword = Deno.env.get("FRIBIN_OWNER_PANEL_PASSWORD") ?? "";

  if (!url || !serviceKey || !ownerPhone || panelPassword.length < 8) {
    return reply({ error: "پاراستنی خاوەن ئەپ هێشتا لە سێرڤەر ڕێک نەخراوە." }, 503);
  }

  const admin = createClient(url, serviceKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });

  let body: { action?: string; phone?: string; password?: string };
  try {
    body = await req.json();
  } catch {
    return reply({ error: "داواکاری دروست نییە." }, 400);
  }

  if (body.action === "verify") {
    const authHeader = req.headers.get("Authorization") ?? "";
    const token = authHeader.replace(/^Bearer\\s+/i, "").trim();
    const valid = await isValidOwnerToken(token, panelPassword, ownerPhone);
    return reply({ owner: valid });
  }

  if (body.action !== "login") return reply({ error: "کردار ناسراوە." }, 400);

  const enteredPhone = normalizePhone(body.phone);
  const enteredPassword = String(body.password ?? "");
  if (!enteredPhone || enteredPhone !== ownerPhone || enteredPassword !== panelPassword) {
    return reply({ error: "ژمارەی مۆبایل یان پاسۆردی پانێڵ هەڵەیە." });
  }

  const { data: profiles, error: profileError } = await admin
    .from("profiles")
    .select("id,mobile")
    .limit(5000);

  if (profileError) return reply({ error: "کێشەی پەیوەندی بە سێرڤەر هەیە." });

  const ownerProfiles = (profiles ?? []).filter(
    (profile) => normalizePhone(profile.mobile) === ownerPhone,
  );
  if (ownerProfiles.length !== 1) {
    return reply({ error: "هەژماری خاوەن ئەپ بە دروستی نەدۆزرایەوە." });
  }

  const token = await makeOwnerToken(ownerPhone, panelPassword);
  return reply({ owner: true, token, expiresIn: 28800 });
});
