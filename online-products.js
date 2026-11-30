import { getAuthenticatedUser } from "./_utils/auth.js";

const CATEGORIES = [
  "vetements", "chaussures", "accessoires", "beaute", "maison",
  "electronique", "telephones", "sport", "enfants", "papeterie"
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

    const id = Number(body?.id);
    if (!Number.isSafeInteger(id) || id <= 0) {
      return json({ success: false, message: "Produit invalide." }, 400);
    }

    const product = await env.DB.prepare(`
      SELECT id, sale_price FROM products WHERE id = ? AND shop_id = ? LIMIT 1
    `).bind(id, user.shop_id).first();

    if (!product) return json({ success: false, message: "Produit introuvable." }, 404);

    // Retirer de la boutique en ligne
    if (!body.is_online) {
      await env.DB.prepare(`
        UPDATE products SET is_online = 0 WHERE id = ? AND shop_id = ?
      `).bind(id, user.shop_id).run();

      return json({ success: true, message: "Produit retiré de la boutique en ligne." });
    }

    // Publier : toutes les conditions doivent être remplies
    const shop = await env.DB.prepare(`
      SELECT slug FROM shops WHERE id = ? LIMIT 1
    `).bind(user.shop_id).first();

    if (!shop?.slug) {
      return json({
        success: false,
        message: "Choisissez d'abord l'adresse de votre boutique en ligne."
      }, 400);
    }

    const category = String(body.online_category || "");
    if (!CATEGORIES.includes(category)) {
      return json({ success: false, message: "Choisissez une catégorie dans la liste." }, 400);
    }

    if (body.not_food !== true) {
      return json({
        success: false,
        message: "Vous devez confirmer que ce produit n'est ni un aliment ni une boisson."
      }, 400);
    }

    const description = typeof body.description === "string" ? body.description.trim() : "";
    if (description.length < 10 || description.length > 1000) {
      return json({
        success: false,
        message: "La description doit contenir entre 10 et 1000 caractères."
      }, 400);
    }

    if (!(Number(product.sale_price) > 0)) {
      return json({ success: false, message: "Le prix de vente doit être supérieur à 0." }, 400);
    }

    await env.DB.prepare(`
      UPDATE products
      SET is_online = 1, online_category = ?, description = ?
      WHERE id = ? AND shop_id = ?
    `).bind(category, description, id, user.shop_id).run();

    return json({ success: true, message: "Produit publié en ligne." });
  } catch (error) {
    console.error("Erreur publication produit:", error?.message || error);
    return json({ success: false, message: "Erreur lors de la publication." }, 500);
  }
}
