function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "public, max-age=30",
      "X-Content-Type-Options": "nosniff"
    }
  });
}

export async function onRequestGet({ request, env }) {
  try {
    const slug = (new URL(request.url).searchParams.get("slug") || "")
      .trim()
      .toLowerCase();

    if (!/^[a-z0-9]+(-[a-z0-9]+)*$/.test(slug) || slug.length < 3 || slug.length > 40) {
      return json({ success: false, message: "Boutique introuvable." }, 404);
    }

    const shop = await env.DB.prepare(`
      SELECT id, name, slug, description, city, contact_phone
      FROM shops
      WHERE slug = ?
      LIMIT 1
    `).bind(slug).first();

    if (!shop) {
      return json({ success: false, message: "Boutique introuvable." }, 404);
    }

    // La boutique n'est visible que si son abonnement est actif
    const sub = await env.DB.prepare(`
      SELECT status, trial_ends_at, expires_at
      FROM subscriptions
      WHERE shop_id = ?
      LIMIT 1
    `).bind(shop.id).first();

    const now = Date.now();
    let active = false;

    if (sub?.status === "trial") {
      active = !sub.trial_ends_at || Date.parse(sub.trial_ends_at) > now;
    } else if (sub?.status === "active") {
      active = Date.parse(sub.expires_at || "") > now;
    }

    if (!active) {
      return json({
        success: false,
        message: "Cette boutique est momentanément indisponible."
      }, 404);
    }

    const products = await env.DB.prepare(`
      SELECT id, name, description, online_category, sale_price, quantity
      FROM products
      WHERE shop_id = ? AND is_online = 1
      ORDER BY id DESC
      LIMIT 200
    `).bind(shop.id).all();

    return json({
      success: true,
      shop: {
        name: shop.name,
        slug: shop.slug,
        description: shop.description,
        city: shop.city,
        contact_phone: shop.contact_phone
      },
      products: (products.results || []).map(p => ({
        id: p.id,
        name: p.name,
        description: p.description,
        category: p.online_category,
        price: p.sale_price,
        in_stock: Number(p.quantity) > 0
      }))
    });
  } catch (error) {
    console.error("Erreur boutique publique:", error?.message || error);
    return json({ success: false, message: "Erreur de chargement." }, 500);
  }
}
