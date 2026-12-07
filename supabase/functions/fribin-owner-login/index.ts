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
  let digits = String(value ?? "").replace(/\D/g, "");
  if (digits.startsWith("964")) digits = digits.slice(3);
  if (digits.startsWith("0")) digits = digits.slice(1);
  return digits.slice(-10);
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return reply({ error: "Method not allowed" }, 405);

  const url = Deno.env.get("SUPABASE_URL");
  const anonKey = Deno.env.get("SUPABASE_ANON_KEY");
  const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  const ownerPhone = normalizePhone(Deno.env.get("FRIBIN_OWNER_PHONE"));

  if (!url || !anonKey || !serviceKey || !ownerPhone) {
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
    const token = authHeader.replace(/^Bearer\s+/i, "").trim();
    if (!token) return reply({ owner: false }, 401);

    const userClient = createClient(url, anonKey, {
      auth: { autoRefreshToken: false, persistSession: false },
    });
    const { data, error } = await userClient.auth.getUser(token);
    if (error || !data.user) return reply({ owner: false }, 401);

    const { data: profile } = await admin
      .from("profiles")
      .select("id,mobile")
      .eq("id", data.user.id)
      .maybeSingle();

    const isOwner = !!profile && normalizePhone(profile.mobile) === ownerPhone;
    return reply({ owner: isOwner }, isOwner ? 200 : 403);
  }

  if (body.action !== "login") return reply({ error: "کردار ناسراوە." }, 400);

  const enteredPhone = normalizePhone(body.phone);
  const password = String(body.password ?? "");
  if (!enteredPhone || enteredPhone !== ownerPhone || password.length < 6 || password.length > 128) {
    return reply({ error: "ژمارەی مۆبایل یان پاسۆرد هەڵەیە." }, 401);
  }

  const { data: profiles, error: profileError } = await admin
    .from("profiles")
    .select("id,mobile")
    .limit(5000);

  if (profileError) return reply({ error: "کێشەی پەیوەندی بە سێرڤەر هەیە." }, 500);

  const ownerProfiles = (profiles ?? []).filter(
    (profile) => normalizePhone(profile.mobile) === ownerPhone,
  );
  if (ownerProfiles.length !== 1) {
    return reply({ error: "هەژماری خاوەن ئەپ بە دروستی نەدۆزرایەوە." }, 401);
  }

  const { data: authData, error: userError } = await admin.auth.admin.getUserById(ownerProfiles[0].id);
  const email = authData?.user?.email;
  if (userError || !email) return reply({ error: "هەژماری خاوەن ئەپ ئامادە نییە." }, 401);

  const authClient = createClient(url, anonKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });
  const { data: signInData, error: signInError } = await authClient.auth.signInWithPassword({
    email,
    password,
  });

  if (signInError || !signInData.session || signInData.user?.id !== ownerProfiles[0].id) {
    return reply({ error: "ژمارەی مۆبایل یان پاسۆرد هەڵەیە." }, 401);
  }

  return reply({ owner: true, session: signInData.session });
});
