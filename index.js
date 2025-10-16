import express from "express";
import crypto from "crypto";
import { Pool } from "pg";

const {
  PORT = 8080,
  DATABASE_URL,
  SHOPIFY_WEBHOOK_SECRET   // from your Shopify admin (the long hex string in your screenshot)
} = process.env;

if (!DATABASE_URL || !SHOPIFY_WEBHOOK_SECRET) {
  console.error("Missing env: DATABASE_URL or SHOPIFY_WEBHOOK_SECRET");
  process.exit(1);
}

const pool = new Pool({ connectionString: DATABASE_URL });
const app = express();

// Use RAW body on this route so HMAC matches
app.use("/webhooks/shopify", express.raw({ type: "application/json" }));

function verifyShopifyHmac(req) {
  const hmacHeader = req.get("x-shopify-hmac-sha256") || "";
  const digest = crypto
    .createHmac("sha256", SHOPIFY_WEBHOOK_SECRET)
    .update(req.body, "utf8")
    .digest("base64");
  try {
    return crypto.timingSafeEqual(Buffer.from(digest), Buffer.from(hmacHeader));
  } catch {
    return false;
  }
}

app.post("/webhooks/shopify", async (req, res) => {
  if (!verifyShopifyHmac(req)) return res.status(401).send("Invalid HMAC");

  const o = JSON.parse(req.body.toString("utf8"));
  const client = await pool.connect();
  
  try {
    
    await client.query("BEGIN");

    // Upsert customer (if present)
    if (o.customer?.id) {
      const customerPhone =
        o.customer?.phone
        ?? o.customer?.default_address?.phone
        ?? o.shipping_address?.phone
        ?? o.billing_address?.phone
        ?? null;
      await client.query(`
        INSERT INTO customers_whook (id, admin_graphql_api_id, first_name, last_name, email, phone, state,
          currency, verified_email, created_at, updated_at, raw)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
        ON CONFLICT (id) DO UPDATE SET
          admin_graphql_api_id=EXCLUDED.admin_graphql_api_id,
          first_name=EXCLUDED.first_name,
          last_name=EXCLUDED.last_name,
          email=EXCLUDED.email,
          phone=EXCLUDED.phone,
          state=EXCLUDED.state,
          currency=EXCLUDED.currency,
          verified_email=EXCLUDED.verified_email,
          created_at=EXCLUDED.created_at,
          updated_at=EXCLUDED.updated_at,
          raw=EXCLUDED.raw;
      `, [
        o.customer.id,
        o.customer.admin_graphql_api_id,
        o.customer.first_name,
        o.customer.last_name,
        o.customer.email,
        customerPhone,
        o.customer.state,
        o.customer.currency,
        !!o.customer.verified_email,
        o.customer.created_at ? new Date(o.customer.created_at) : null,
        o.customer.updated_at ? new Date(o.customer.updated_at) : null,
        o.customer
      ]);
    }

    // Upsert order
    await client.query(`
      INSERT INTO orders_whook (
        id, admin_graphql_api_id, name, order_number, confirmation_number,
        email, contact_email, currency, presentment_currency, financial_status,
        fulfillment_status, source_name, processed_at, created_at, updated_at,
        subtotal_price, total_price, total_tax, total_discounts, total_shipping_price,
        total_outstanding, taxes_included, duties_included, buyer_accepts_marketing,
        customer_id, browser_ip, landing_site, order_status_url, test, raw
      ) VALUES (
        $1,$2,$3,$4,$5,
        $6,$7,$8,$9,$10,
        $11,$12,$13,$14,$15,
        $16,$17,$18,$19,$20,
        $21,$22,$23,$24,
        $25,$26,$27,$28,$29,$30
      )
      ON CONFLICT (id) DO UPDATE SET
        admin_graphql_api_id=EXCLUDED.admin_graphql_api_id,
        name=EXCLUDED.name,
        order_number=EXCLUDED.order_number,
        confirmation_number=EXCLUDED.confirmation_number,
        email=EXCLUDED.email,
        contact_email=EXCLUDED.contact_email,
        currency=EXCLUDED.currency,
        presentment_currency=EXCLUDED.presentment_currency,
        financial_status=EXCLUDED.financial_status,
        fulfillment_status=EXCLUDED.fulfillment_status,
        source_name=EXCLUDED.source_name,
        processed_at=EXCLUDED.processed_at,
        created_at=EXCLUDED.created_at,
        updated_at=EXCLUDED.updated_at,
        subtotal_price=EXCLUDED.subtotal_price,
        total_price=EXCLUDED.total_price,
        total_tax=EXCLUDED.total_tax,
        total_discounts=EXCLUDED.total_discounts,
        total_shipping_price=EXCLUDED.total_shipping_price,
        total_outstanding=EXCLUDED.total_outstanding,
        taxes_included=EXCLUDED.taxes_included,
        duties_included=EXCLUDED.duties_included,
        buyer_accepts_marketing=EXCLUDED.buyer_accepts_marketing,
        customer_id=EXCLUDED.customer_id,
        browser_ip=EXCLUDED.browser_ip,
        landing_site=EXCLUDED.landing_site,
        order_status_url=EXCLUDED.order_status_url,
        test=EXCLUDED.test,
        raw=EXCLUDED.raw;
    `, [
      o.id, o.admin_graphql_api_id, o.name, o.order_number, o.confirmation_number,
      o.email, o.contact_email, o.currency, o.presentment_currency, o.financial_status,
      o.fulfillment_status, o.source_name,
      o.processed_at ? new Date(o.processed_at) : null,
      o.created_at ? new Date(o.created_at) : null,
      o.updated_at ? new Date(o.updated_at) : null,
      o.subtotal_price ? Number(o.subtotal_price) : null,
      o.total_price ? Number(o.total_price) : null,
      o.total_tax ? Number(o.total_tax) : null,
      o.total_discounts ? Number(o.total_discounts) : null,
      o.total_shipping_price_set?.shop_money?.amount ? Number(o.total_shipping_price_set.shop_money.amount) : null,
      o.total_outstanding ? Number(o.total_outstanding) : null,
      !!o.taxes_included, !!o.duties_included, !!o.buyer_accepts_marketing,
      o.customer?.id ?? null,
      o.browser_ip ?? null,
      o.landing_site ?? null,
      o.order_status_url ?? null,
      !!o.test,
      o
    ]);

    // Addresses
    for (const kind of ["billing","shipping"]) {
      const a = kind === "billing" ? o.billing_address : o.shipping_address;
      if (!a) continue;
      await client.query(`
        INSERT INTO order_addresses (
          order_id, kind, first_name, last_name, phone, address1, address2, city,
          province, province_code, zip, country, country_code, latitude, longitude, name
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
        ON CONFLICT (order_id, kind) DO UPDATE SET
          first_name=EXCLUDED.first_name, last_name=EXCLUDED.last_name, phone=EXCLUDED.phone,
          address1=EXCLUDED.address1, address2=EXCLUDED.address2, city=EXCLUDED.city,
          province=EXCLUDED.province, province_code=EXCLUDED.province_code, zip=EXCLUDED.zip,
          country=EXCLUDED.country, country_code=EXCLUDED.country_code,
          latitude=EXCLUDED.latitude, longitude=EXCLUDED.longitude, name=EXCLUDED.name;
      `, [
        o.id, kind,
        a.first_name, a.last_name, a.phone, a.address1, a.address2, a.city,
        a.province, a.province_code, a.zip, a.country, a.country_code,
        a.latitude ?? null, a.longitude ?? null, a.name
      ]);
    }

    // Line items
    for (const li of o.line_items || []) {
      await client.query(`
        INSERT INTO order_line_items (
          id, order_id, product_id, variant_id, sku, title, variant_title,
          quantity, price, total_discount, requires_shipping, taxable, vendor,
          fulfillment_status, raw
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
        ON CONFLICT (id) DO UPDATE SET
          order_id=EXCLUDED.order_id, product_id=EXCLUDED.product_id, variant_id=EXCLUDED.variant_id,
          sku=EXCLUDED.sku, title=EXCLUDED.title, variant_title=EXCLUDED.variant_title,
          quantity=EXCLUDED.quantity, price=EXCLUDED.price, total_discount=EXCLUDED.total_discount,
          requires_shipping=EXCLUDED.requires_shipping, taxable=EXCLUDED.taxable, vendor=EXCLUDED.vendor,
          fulfillment_status=EXCLUDED.fulfillment_status, raw=EXCLUDED.raw;
      `, [
        li.id, o.id, li.product_id, li.variant_id, li.sku,
        li.title, li.variant_title, li.quantity,
        li.price ? Number(li.price) : null,
        li.total_discount ? Number(li.total_discount) : 0,
        !!li.requires_shipping, !!li.taxable, li.vendor ?? null,
        li.fulfillment_status, li
      ]);
    }

    // Shipping lines
    for (const sl of o.shipping_lines || []) {
      await client.query(`
        INSERT INTO order_shipping_lines (
          id, order_id, title, code, source, price, discounted_price, raw
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
        ON CONFLICT (id) DO UPDATE SET
          order_id=EXCLUDED.order_id, title=EXCLUDED.title, code=EXCLUDED.code,
          source=EXCLUDED.source, price=EXCLUDED.price, discounted_price=EXCLUDED.discounted_price, raw=EXCLUDED.raw;
      `, [
        sl.id, o.id, sl.title, sl.code, sl.source,
        sl.price ? Number(sl.price) : 0,
        sl.discounted_price ? Number(sl.discounted_price) : 0,
        sl
      ]);
    }

    // Discount applications
    (o.discount_applications || []).forEach(async (d, i) => {
      await client.query(`
        INSERT INTO order_discounts (
          order_id, index_in_payload, title, type, target_type, value_type, value, allocation_method
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
        ON CONFLICT (order_id, index_in_payload) DO UPDATE SET
          title=EXCLUDED.title, type=EXCLUDED.type, target_type=EXCLUDED.target_type,
          value_type=EXCLUDED.value_type, value=EXCLUDED.value, allocation_method=EXCLUDED.allocation_method;
      `, [o.id, i, d.title, d.type, d.target_type, d.value_type, d.value ? Number(d.value) : null, d.allocation_method]);
    });

    await client.query("COMMIT");
    res.status(200).send("ok");
  } catch (e) {
    await client.query("ROLLBACK");
    console.error(e);
    res.status(500).send("error");
  } finally {
    client.release();
  }
});

app.get("/healthz", (_req, res) => res.send("ok"));
app.listen(PORT, () => console.log(`listening on :${PORT}`));
