const encoder = new TextEncoder();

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

// Comparaison à temps constant (via hash pour égaliser les longueurs)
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
      return json({
        success: false,
        message: "Accès administrateur non configuré."
      }, 503);
    }

    const origin = request.headers.get("Origin");
    if (!origin || origin !== new URL(request.url).origin) {
      return json({ success: false, message: "Requête non autorisée." }, 403);
    }

    let body;
    try {
      body = JSON.parse(await request.text());
    } catch {
      return json({ success: false, message: "Données invalides." }, 400);
    }

    const key = String(body?.key || "");

    if (!key || !(await safeEqual(key, env.ADMIN_KEY))) {
      return json({ success: false, message: "Accès refusé." }, 401);
    }

    const rows = await env.DB.prepare(`
      SELECT
        u.id,
        u.public_id,
        u.first_name,
        u.last_name,
        u.created_at,
        s.status,
        s.trial_ends_at,
        s.expires_at,
        (SELECT COUNT(*) FROM products p WHERE p.shop_id = sh.id) AS nb_produits,
        (SELECT COUNT(*) FROM sales v WHERE v.shop_id = sh.id) AS nb_ventes
      FROM users u
      LEFT JOIN shops sh ON sh.user_id = u.id
      LEFT JOIN subscriptions s ON s.shop_id = sh.id
      ORDER BY u.id DESC
    `).all();

    return json({
      success: true,
      total: (rows.results || []).length,
      users: rows.results || []
    });

  } catch (error) {
    console.error("Erreur admin-users:", error?.message || error);
    return json({ success: false, message: "Erreur de chargement." }, 500);
  }
}
