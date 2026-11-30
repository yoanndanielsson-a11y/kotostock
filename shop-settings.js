import { getAuthenticatedUser } from "./_utils/auth.js";

const RESERVED = [
  "admin", "api", "b", "www", "app", "login", "register", "boutique",
  "kotostock", "support", "aide", "static", "assets", "images"
];

function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" }
  });
}

function checkOrigin(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return false;
  try { return origin === new URL(request.url).origin; } catch { return false; }
}

function clean(value, max) {
  const text = typeof value === "string" ? value.trim() : "";
  return text.length > max ? null : text;
}

export async function onRequestGet({ request, env }) {
  try {
    const user = await getAuthenticatedUser(request, env);
    if (!user) return json({ success: false, message: "Connexion requise." }, 401);

    const shop = await env.DB.prepare(`
      SELECT id, name, slug, description, city, contact_phone
      FROM shops WHERE id = ? LIMIT 1
    `).bind(user.shop_id).first();

    return json({ success: true, shop: shop || null });
  } catch (error) {
    console.error("Erreur lecture boutique:", error?.message || error);
    return json({ success: false, message: "Erreur de chargement." }, 500);
  }
}

export async function onRequestPut({ request, env }) {
  try {
    if (!checkOrigin(request)) {
      return json({ success: false, message: "Requête non autorisée." }, 403);
    }

    const user = await getAuthenticatedUser(request, env);
    if (!user) return json({ success: false, message: "Connexion requise." }, 401);

    const raw = await request.text();
    if (raw.length > 8192) {
      return json({ success: false, message: "Requête trop volumineuse." }, 413);
    }

    let body;
    try { body = JSON.parse(raw); } catch {
      return json({ success: false, message: "Données invalides." }, 400);
    }

    const name = clean(body?.name, 80);
    const description = clean(body?.description, 500);
    const city = clean(body?.city, 80);
    const phone = clean(body?.contact_phone, 20);
    const slug = String(body?.slug || "").trim().toLowerCase();

    if (!name || description === null || city === null || phone === null) {
      return json({ success: false, message: "Informations invalides ou trop longues." }, 400);
    }

    if (phone && !/^\+?[0-9 ]{8,15}$/.test(phone)) {
      return json({ success: false, message: "Numéro de contact invalide." }, 400);
    }

    if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(slug) || slug.length < 3 || slug.length > 40) {
      return json({
        success: false,
        message: "Adresse invalide : 3 à 40 caractères, lettres minuscules, chiffres et tirets."
      }, 400);
    }

    if (RESERVED.includes(slug)) {
      return json({ success: false, message: "Cette adresse n'est pas disponible." }, 409);
    }

    try {
      await env.DB.prepare(`
        UPDATE shops
        SET name = ?, slug = ?, description = ?, city = ?, contact_phone = ?
        WHERE id = ?
      `).bind(name, slug, description || null, city || null, phone || null, user.shop_id).run();
    } catch (error) {
      if (String(error?.message || "").includes("UNIQUE")) {
        return json({ success: false, message: "Cette adresse est déjà prise." }, 409);
      }
      throw error;
    }

    return json({ success: true, message: "Boutique enregistrée.", slug });
  } catch (error) {
    console.error("Erreur modification boutique:", error?.message || error);
    return json({ success: false, message: "Erreur lors de l'enregistrement." }, 500);
  }
}
