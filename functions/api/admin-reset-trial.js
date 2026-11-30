const encoder = new TextEncoder();
const TRIAL_DURATION_MS = 3 * 24 * 60 * 60 * 1000;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff"
    }
  });
}

async function safeEqual(a, b) {
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(a)),
    crypto.subtle.digest("SHA-256", encoder.encode(b))
  ]);

  const x = new Uint8Array(ha);
  const y = new Uint8Array(hb);
  let diff = 0;

  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];

  return diff === 0;
}

export async function onRequestPost({ request, env }) {
  try {
    if (!env.DB) throw new Error("Base de données indisponible.");

    if (!env.ADMIN_KEY || env.ADMIN_KEY.length < 16) {
      return json({ success: false, message: "Accès administrateur non configuré." }, 503);
    }

    const origin = request.headers.get("Origin");
    if (!origin || origin !== new URL(request.url).origin) {
      return json({ success: false, message: "Requête non autorisée." }, 403);
    }

    const raw = await request.text();
    if (raw.length > 4096) {
      return json({ success: false, message: "Requête trop volumineuse." }, 413);
    }

    let body;
    try { body = JSON.parse(raw); } catch {
      return json({ success: false, message: "Données invalides." }, 400);
    }

    const key = String(body?.key || "");
    if (!key || !(await safeEqual(key, env.ADMIN_KEY))) {
      return json({ success: false, message: "Accès refusé." }, 401);
    }

    const publicId = String(body?.public_id || "").trim().toUpperCase();
    const mode = String(body?.mode || "");

    if (!/^KT-\d{6}$/.test(publicId)) {
      return json({ success: false, message: "Identifiant invalide (format KT-000001)." }, 400);
    }

    if (mode !== "restart" && mode !== "pending") {
      return json({ success: false, message: "Mode invalide." }, 400);
    }

    const target = await env.DB.prepare(`
      SELECT sh.id AS shop_id, u.first_name, u.last_name
      FROM users u
      JOIN shops sh ON sh.user_id = u.id
      WHERE u.public_id = ?
      LIMIT 1
    `).bind(publicId).first();

    if (!target) {
      return json({ success: false, message: "Aucun utilisateur avec cet identifiant." }, 404);
    }

    const trialEnd = mode === "restart"
      ? new Date(Date.now() + TRIAL_DURATION_MS).toISOString()
      : null;

    await env.DB.prepare(`
      UPDATE subscriptions
      SET status = 'trial', plan = 'trial', trial_ends_at = ?
      WHERE shop_id = ?
    `).bind(trialEnd, target.shop_id).run();

    return json({
      success: true,
      message: mode === "restart"
        ? "Essai relancé pour 3 jours."
        : "Essai remis en attente (il démarrera au prochain produit ajouté).",
      user: `${target.first_name} ${target.last_name}`,
      trial_ends_at: trialEnd
    });
  } catch (error) {
    console.error("Erreur admin-reset-trial:", error?.message || error);
    return json({ success: false, message: "Erreur lors de la réinitialisation." }, 500);
  }
}
