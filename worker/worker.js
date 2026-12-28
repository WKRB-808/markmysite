// worker/worker.js — MarkMySite Final Cloudflare Worker
// KV bindings: ENTITLEMENTS (required), EVENTS (recommended)
// Secrets (wrangler secret put): STRIPE_WEBHOOK_SECRET, ENTITLEMENT_SIGNING_SECRET, ADMIN_AUDIT_TOKEN
// Vars (wrangler.toml [vars]): STRIPE_PAYMENT_LINK_URL

const DOH_ENDPOINTS = [
  'https://cloudflare-dns.com/dns-query',
  'https://dns.google/resolve'
];

const DKIM_SELECTORS = [
  'google', 'selector1', 'selector2', 'k1', 's1', 's2', 'default', 'resend', 'mailchimp', 'dkim'
];

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, X-Entitlement-Proof, Authorization',
  'Content-Type': 'application/json; charset=utf-8'
};

const encoder = new TextEncoder();

function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function hmacSha256Hex(secret, payload) {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(payload));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function normalizeDomain(input) {
  return String(input || '')
    .trim()
    .replace(/^https?:\/\//i, '')
    .replace(/[/?#].*$/, '')
    .replace(/^www\./i, '')
    .replace(/:\d+$/, '')
    .toLowerCase();
}

function isValidDomain(domain) {
  return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(domain);
}

async function timedFetch(url, options = {}, timeoutMs = 4500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...options,
      signal: controller.signal,
      headers: {
        'User-Agent': 'MarkMySite-AuditAgent/1.0 (+https://markmysite.ai)',
        Accept: options.headers?.Accept || 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8',
        ...(options.headers || {})
      }
    });
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function queryDns(name, type = 'TXT') {
  for (const endpoint of DOH_ENDPOINTS) {
    const res = await timedFetch(
      `${endpoint}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`,
      { headers: { Accept: 'application/dns-json' } },
      2800
    );
    if (!res || !res.ok) continue;
    const data = await res.json().catch(() => null);
    if (data && Array.isArray(data.Answer)) {
      return data.Answer
        .filter((a) => !type || a.type === undefined || Number.isInteger(a.type))
        .map((a) => String(a.data || '').replace(/^"|"$/g, '').replace(/"\s*"/g, ''));
    }
  }
  return [];
}

async function evaluateSpf(domain) {
  const rootTxt = await queryDns(domain, 'TXT');
  const spfRecords = rootTxt.filter((r) => r.toLowerCase().startsWith('v=spf1'));
  if (spfRecords.length === 0) {
    return { exists: false, multipleRecords: false, lookups: 0, unsafeAll: false, raw: null };
  }

  const spf = spfRecords[0];
  const parseMechanisms = (record) => {
    const tokens = record.split(/\s+/).slice(1);
    let lookups = 0;
    const includes = [];
    for (const token of tokens) {
      const clean = token.replace(/^[+\-~?]/, '').toLowerCase();
      if (clean.startsWith('include:')) {
        lookups += 1;
        includes.push(clean.slice(8));
      } else if (
        clean === 'a' || clean.startsWith('a:') || clean.startsWith('a/') ||
        clean === 'mx' || clean.startsWith('mx:') || clean.startsWith('mx/') ||
        clean.startsWith('ptr') || clean.startsWith('exists:') || clean.startsWith('redirect=')
      ) {
        lookups += 1;
      }
    }
    return { lookups, includes };
  };

  const rootParsed = parseMechanisms(spf);
  let totalLookups = rootParsed.lookups;

  const nestedResults = await Promise.all(
    rootParsed.includes.slice(0, 5).map((inc) => queryDns(inc, 'TXT'))
  );
  for (const recs of nestedResults) {
    const subSpf = recs.find((r) => r.toLowerCase().startsWith('v=spf1'));
    if (subSpf) totalLookups += parseMechanisms(subSpf).lookups;
  }

  return {
    exists: true,
    multipleRecords: spfRecords.length > 1,
    lookups: totalLookups,
    unsafeAll: /\+all\b/i.test(spf),
    raw: spf
  };
}

async function analyzeHtmlStream(response, domain) {
  const state = {
    title: '',
    h1Count: 0,
    h2h3Count: 0,
    scriptCount: 0,
    externalScriptsNoSri: 0,
    mixedContentCount: 0,
    externalOrigins: new Set(),
    firstPartyBundles: [],
    discoveredRoutes: new Map(),
    pdfTrapLinks: 0,
    jsonLdChunks: [],
    currentJsonLd: null,
    textSample: ''
  };

  const rewriter = new HTMLRewriter()
    .on('title', {
      text(chunk) {
        if (state.title.length < 160) state.title += chunk.text;
      }
    })
    .on('h1', { element() { state.h1Count += 1; } })
    .on('h2, h3', { element() { state.h2h3Count += 1; } })
    .on('script', {
      element(el) {
        const type = (el.getAttribute('type') || '').toLowerCase();
        const src = el.getAttribute('src');
        if (type === 'application/ld+json') {
          state.currentJsonLd = '';
          el.onEndTag(() => {
            if (state.currentJsonLd && state.currentJsonLd.trim()) {
              state.jsonLdChunks.push(state.currentJsonLd);
            }
            state.currentJsonLd = null;
          });
        }
        if (src) {
          state.scriptCount += 1;
          if (src.startsWith('http://')) state.mixedContentCount += 1;
          try {
            const u = new URL(src, `https://${domain}`);
            if (u.hostname !== domain && !u.hostname.endsWith(`.${domain}`)) {
              state.externalOrigins.add(u.origin);
              if (!el.getAttribute('integrity')) state.externalScriptsNoSri += 1;
            } else if (state.firstPartyBundles.length < 2) {
              state.firstPartyBundles.push(u.href);
            }
          } catch {}
        }
      },
      text(chunk) {
        if (state.currentJsonLd !== null && state.currentJsonLd.length < 25000) {
          state.currentJsonLd += chunk.text;
        }
      }
    })
    .on('iframe, img, link', {
      element(el) {
        const raw = el.getAttribute('src') || el.getAttribute('href') || '';
        if (raw.startsWith('http://') && el.tagName !== 'link') state.mixedContentCount += 1;
        if (raw.startsWith('https://')) {
          try {
            const u = new URL(raw);
            if (u.hostname !== domain && !u.hostname.endsWith(`.${domain}`)) {
              state.externalOrigins.add(u.origin);
            }
          } catch {}
        }
      }
    })
    .on('a[href]', {
      element(el) {
        const href = el.getAttribute('href') || '';
        if (/\.pdf(\?|$)/i.test(href) && /(price|pricing|rate|quote|terms|policy|refund)/i.test(href)) {
          state.pdfTrapLinks += 1;
        }
        try {
          const u = new URL(href, `https://${domain}`);
          if (u.hostname === domain || u.hostname === `www.${domain}`) {
            const p = u.pathname.toLowerCase();
            if (!state.discoveredRoutes.has('pricing') && /\/(pricing|plans|rates|packages)\b/.test(p)) {
              state.discoveredRoutes.set('pricing', u.href);
            } else if (!state.discoveredRoutes.has('policy') && /\/(terms|refund|cancellation|returns|policies|privacy)\b/.test(p)) {
              state.discoveredRoutes.set('policy', u.href);
            } else if (!state.discoveredRoutes.has('about') && /\/(about|contact|company)\b/.test(p)) {
              state.discoveredRoutes.set('about', u.href);
            }
          }
        } catch {}
      }
    })
    .on('body', {
      text(chunk) {
        if (state.textSample.length < 18000) {
          state.textSample += ' ' + chunk.text;
        }
      }
    });

  await rewriter.transform(response).arrayBuffer();
  state.title = state.title.replace(/\s+/g, ' ').trim();
  state.textSample = state.textSample.replace(/\s+/g, ' ').trim();
  return state;
}

function detectStack(headers, htmlText) {
  const server = (headers['server'] || '').toLowerCase();
  let host = 'Custom Edge / Origin';
  if (headers['x-vercel-id']) host = 'Vercel';
  else if (headers['x-nf-request-id'] || server.includes('netlify')) host = 'Netlify';
  else if (headers['cf-ray']) host = 'Cloudflare';
  else if (server.includes('nginx')) host = 'Nginx';

  let framework = 'Static HTML / Edge';
  if (headers['x-nextjs-cache'] || /__next_data__|_next\/static/i.test(htmlText)) framework = 'Next.js';
  else if (/astro-island|\/_astro\//i.test(htmlText)) framework = 'Astro';
  else if (/wp-content|wp-includes/i.test(htmlText)) framework = 'WordPress';
  else if (/id=["']root["']|vite/i.test(htmlText)) framework = 'SPA (React / Vite)';

  return { host, framework };
}

function detectMailProvider(mxRecords, spfRaw) {
  const combined = `${mxRecords.join(' ')} ${spfRaw || ''}`.toLowerCase();
  if (combined.includes('google') || combined.includes('aspmx')) return 'Google Workspace';
  if (combined.includes('outlook') || combined.includes('protection.outlook.com')) return 'Microsoft 365';
  if (combined.includes('protonmail')) return 'Proton Mail';
  if (combined.includes('resend')) return 'Resend';
  if (mxRecords.length > 0) return 'Custom MX';
  return 'No Inbound Mail';
}

function evaluateB2AiFacts(combinedText, jsonLdObjects, pdfTrapLinks) {
  const pricingMatches =
    combinedText.match(
      /(?:(?:\$|€|£|R|ZAR|USD|EUR|GBP)\s?\d[\d,.]*(?:\s?(?:\/|per\s+)(?:mo|month|yr|year|project|seat|user|hour))?|\bstarting\s+(?:at|from)\s+(?:\$|€|£|R)\s?\d+)/gi
    ) || [];
  const jsonLdHasPrice = jsonLdObjects.some((obj) => JSON.stringify(obj).includes('"price"'));
  const quoteGatekeeperOnly =
    pricingMatches.length === 0 &&
    !jsonLdHasPrice &&
    /(contact\s+sales|request\s+a\s+quote|book\s+a\s+demo\s+for\s+pricing|custom\s+quote\s+only)/i.test(combinedText);

  const hasTimeline =
    /\b(?:within\s+\d+\s+(?:hours?|days?|business\s+days?|weeks?|minutes?)|instant\s+(?:access|delivery|setup)|same[-\s]day|\d+[-\s]to[-\s]\d+\s+(?:days?|weeks?)|ships?\s+in\s+\d+)/i.test(
      combinedText
    );

  const hasPlainPolicy =
    /\b(?:cancel\s+anytime|\d+[-\s]day\s+(?:money[-\s]back|refund|return)|refund\s+policy|no\s+long[-\s]term\s+contract|notice\s+period|full\s+refund\s+if)/i.test(
      combinedText
    );

  const hasContactSignal =
    /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-z]{2,}/.test(combinedText) ||
    jsonLdObjects.some((o) => /"(email|telephone|address)"/i.test(JSON.stringify(o)));

  return {
    hasPlainPricing: (pricingMatches.length > 0 || jsonLdHasPrice) && pdfTrapLinks === 0,
    pricingSamples: [...new Set(pricingMatches)].slice(0, 4),
    quoteGatekeeperOnly,
    hasTimeline,
    hasPlainPolicy,
    hasContactSignal
  };
}

function buildConfigTargetLabel(host, framework) {
  if (host === 'Netlify') return 'public/_headers (Netlify)';
  if (host === 'Vercel' && framework === 'Next.js') return 'next.config.mjs headers() + vercel.json';
  if (host === 'Vercel') return 'vercel.json headers block';
  if (host === 'Cloudflare') return 'Cloudflare Transform Rules / _headers';
  if (framework === 'Next.js') return 'next.config.mjs headers()';
  return `${host} edge/server header config`;
}

function buildPromptEngine({ domain, stack, mailProvider, externalOrigins, routes, title, textSample, checks, dmarcRaw }) {
  const failedChecks = checks.filter((c) => c.status === 'fail' || c.status === 'warning');
  const failedTitles = failedChecks.map((c) => `- [${c.severity.toUpperCase()}] ${c.title}`).join('\n') || '- None';
  const originsList = externalOrigins.length ? externalOrigins.join(', ') : 'none detected';
  const routesList = routes.length ? routes.join(', ') : `https://${domain}/`;
  const configTarget = buildConfigTargetLabel(stack.host, stack.framework);
  const summarySnippet = (textSample || title || domain).slice(0, 320).replace(/\s+/g, ' ');
  const brandName = (title.split(/[|\-–—]/)[0] || domain).trim();

  const freeLlmsPrompt = [
    `Create a plain-Markdown /llms.txt file at the static root of ${domain} (${stack.framework} on ${stack.host}) so AI assistants can accurately index and cite our business.`,
    ``,
    `Detected site context:`,
    `- Brand / Title: ${brandName}`,
    `- Excerpt: ${summarySnippet}`,
    `- Discovered URLs: ${routesList}`,
    ``,
    `Instructions:`,
    `1. Serve /llms.txt with Content-Type: text/plain; charset=utf-8 and ensure SPA routing does not rewrite it to index.html.`,
    `2. Include: # ${brandName}, a 1-sentence blockquote of who we serve and what we ship, ## Core Offers & Starting Prices (use [FILL STARTING PRICE] where missing), ## Delivery Timelines & Cancellation, and ## Canonical Pages.`
  ].join('\n');

  const securityHeadersPrompt = [
    `Configure production HTTP security headers for ${domain} using ${configTarget} without breaking checkout embeds or analytics.`,
    ``,
    `Failed / Warning checks detected:`,
    failedTitles,
    ``,
    `Detected external origins to allowlist in CSP: ${originsList}`,
    ``,
    `Instructions:`,
    `1. Enforce Strict-Transport-Security: max-age=31536000; includeSubDomains, X-Content-Type-Options: nosniff, Referrer-Policy: strict-origin-when-cross-origin, Permissions-Policy: camera=(), microphone=(), geolocation=(), and X-Frame-Options: SAMEORIGIN.`,
    `2. Start with Content-Security-Policy-Report-Only containing 'self' plus ${originsList} and frame-ancestors 'self'.`,
    `3. List the exact DevTools Console verification steps before promoting Report-Only to enforced Content-Security-Policy.`
  ].join('\n');

  const dmarcRecordSuggestion = dmarcRaw
    ? `Upgrade existing DMARC (${dmarcRaw}) from p=none to p=quarantine; pct=25; rua=mailto:dmarc-reports@${domain}; fo=1`
    : `v=DMARC1; p=none; rua=mailto:dmarc-reports@${domain}; ruf=mailto:dmarc-reports@${domain}; fo=1; adkim=r; aspf=r`;

  const dnsPrompt = [
    `Generate copy-paste DNS records for ${domain} (${mailProvider}) and explain where to add them in my DNS registrar.`,
    ``,
    `Include:`,
    `1. Root (@) TXT SPF record authorizing ${mailProvider} with <= 10 DNS lookups and no +all.`,
    `2. _dmarc TXT record: ${dmarcRecordSuggestion}`,
    `3. Root (@) CAA records permitting Let's Encrypt and ${stack.host} certificate issuance.`,
    `4. Step-by-step selector check for DKIM (._domainkey) so custom selectors are verified without false failures.`
  ].join('\n');

  const b2aiRewritePrompt = [
    `Audit and rewrite the copy on ${domain} (${stack.framework}) so AI agents can extract pricing, SLAs, and policies without PDF or quote walls.`,
    ``,
    `Pages scanned: ${routesList}`,
    ``,
    `Instructions:`,
    `1. Convert any quote-only or PDF pricing references into semantic HTML starting prices, tiers, and currency labels.`,
    `2. Add plain-paragraph delivery/onboarding timelines and cancellation/refund terms.`,
    `3. Output a valid Schema.org JSON-LD script block (Organization + Offer/Service + FAQPage) matching the visible HTML text verbatim.`
  ].join('\n');

  const securityTxtPrompt = [
    `Generate /.well-known/security.txt for ${domain} (${stack.host}) with Contact: mailto:security@${domain}, a valid Expires: date 12 months from now, Preferred-Languages: en, and Canonical: https://${domain}/.well-known/security.txt.`
  ].join('\n');

  return {
    freeQuickWin: {
      id: 'llms_txt',
      title: 'Unlocked Free Quick-Win: /llms.txt Generator',
      unlocked: true,
      prompt: freeLlmsPrompt
    },
    paidPack: [
      { id: 'security_headers', title: `Stack Headers & Report-Only CSP (${configTarget})`, prompt: securityHeadersPrompt },
      { id: 'dns_email_auth', title: `SPF, DMARC & CAA Records (${mailProvider})`, prompt: dnsPrompt },
      { id: 'b2ai_rewrite_schema', title: 'B2AI Plain-Text Pricing & JSON-LD Rewrite', prompt: b2aiRewritePrompt },
      { id: 'security_txt', title: '/.well-known/security.txt Disclosure File', prompt: securityTxtPrompt }
    ]
  };
}

async function verifyStripeSignature(rawBody, sigHeader, secret, toleranceSec = 300) {
  if (!sigHeader || !secret) return false;
  const parts = Object.fromEntries(
    sigHeader.split(',').map((kv) => {
      const idx = kv.indexOf('=');
      return idx === -1 ? [kv, ''] : [kv.slice(0, idx), kv.slice(idx + 1)];
    })
  );
  const timestamp = Number(parts.t);
  const v1 = parts.v1;
  if (!Number.isFinite(timestamp) || !v1) return false;
  if (Math.abs(Math.floor(Date.now() / 1000) - timestamp) > toleranceSec) return false;

  const expected = await hmacSha256Hex(secret, `${timestamp}.${rawBody}`);
  return timingSafeEqual(expected, v1);
}

async function appendAuditLog(env, entry) {
  if (!env.ENTITLEMENTS) return;
  const ts = new Date().toISOString();
  const key = `audit:${ts}:${entry.eventId || crypto.randomUUID()}`;
  await env.ENTITLEMENTS.put(key, JSON.stringify({ ...entry, recordedAt: ts }), {
    expirationTtl: 86400 * 365
  });
}

async function verifyEntitlementProof(proof, domain, secret) {
  if (!proof || !secret) return false;
  const lastDot = proof.lastIndexOf('.');
  if (lastDot === -1) return false;
  const payload = proof.slice(0, lastDot);
  const sig = proof.slice(lastDot + 1);
  const [proofDomain, , expStr] = payload.split(':');
  if (proofDomain !== domain || Number(expStr) < Math.floor(Date.now() / 1000)) return false;
  const expected = await hmacSha256Hex(secret, payload);
  return timingSafeEqual(expected, sig);
}

async function handleCreateCheckoutRef(request, env) {
  const { domain, tier = 'prompt_pack' } = await request.json().catch(() => ({}));
  const cleanDomain = normalizeDomain(domain);
  if (!isValidDomain(cleanDomain)) {
    return new Response(JSON.stringify({ error: 'Invalid domain' }), { status: 400, headers: CORS_HEADERS });
  }
  if (!env.STRIPE_PAYMENT_LINK_URL || !env.ENTITLEMENTS) {
    return new Response(JSON.stringify({ error: 'Checkout not configured' }), { status: 500, headers: CORS_HEADERS });
  }

  const scanId = `scan_${crypto.randomUUID().replace(/-/g, '')}`;
  await env.ENTITLEMENTS.put(
    `pending:${scanId}`,
    JSON.stringify({ domain: cleanDomain, tier, createdAt: Date.now() }),
    { expirationTtl: 3600 }
  );

  const payUrl = new URL(env.STRIPE_PAYMENT_LINK_URL);
  payUrl.searchParams.set('client_reference_id', scanId);

  return new Response(JSON.stringify({ scanId, checkoutUrl: payUrl.toString() }), {
    status: 200,
    headers: CORS_HEADERS
  });
}

async function handleStripeWebhook(request, env) {
  const rawBody = await request.text();
  const sigHeader = request.headers.get('Stripe-Signature') || '';

  const valid = await verifyStripeSignature(rawBody, sigHeader, env.STRIPE_WEBHOOK_SECRET);
  if (!valid) {
    return new Response('Invalid signature', { status: 400 });
  }

  const event = JSON.parse(rawBody);

  if (env.EVENTS) {
    const seen = await env.EVENTS.get(`evt:${event.id}`);
    if (seen) {
      return new Response(JSON.stringify({ received: true, duplicate: true }), { status: 200 });
    }
    await env.EVENTS.put(`evt:${event.id}`, '1', { expirationTtl: 86400 * 7 });
  }

  const obj = event.data?.object || {};

  if (event.type === 'checkout.session.completed') {
    if (obj.payment_status !== 'paid') {
      await appendAuditLog(env, {
        action: 'checkout_ignored_unpaid',
        eventId: event.id,
        sessionId: obj.id || null,
        paymentStatus: obj.payment_status || 'unknown'
      });
      return new Response(JSON.stringify({ received: true, ignored: 'unpaid' }), { status: 200 });
    }

    const scanId = obj.client_reference_id || null;
    const pendingRaw = scanId ? await env.ENTITLEMENTS.get(`pending:${scanId}`) : null;
    const pending = pendingRaw ? JSON.parse(pendingRaw) : null;
    const domain = normalizeDomain(obj.metadata?.domain || pending?.domain || '');

    if (!domain) {
      await appendAuditLog(env, {
        action: 'payment_missing_domain',
        eventId: event.id,
        sessionId: obj.id || null,
        scanId
      });
      return new Response(JSON.stringify({ error: 'Missing domain binding' }), { status: 400 });
    }

    const paymentIntent = obj.payment_intent || null;
    const record = {
      status: 'paid',
      paid: true,
      domain,
      tier: pending?.tier || obj.metadata?.tier || 'prompt_pack',
      stripeSessionId: obj.id,
      paymentIntent,
      amountTotal: obj.amount_total,
      currency: obj.currency,
      eventId: event.id,
      paidAt: new Date().toISOString()
    };

    await env.ENTITLEMENTS.put(`paid:domain:${domain}`, JSON.stringify(record));
    if (scanId) {
      await env.ENTITLEMENTS.put(`paid:scan:${scanId}`, JSON.stringify(record));
      await env.ENTITLEMENTS.delete(`pending:${scanId}`);
    }
    if (paymentIntent) {
      await env.ENTITLEMENTS.put(`pi:${paymentIntent}`, domain);
    }

    await appendAuditLog(env, {
      action: 'payment_verified',
      eventId: event.id,
      domain,
      tier: record.tier,
      stripeSessionId: obj.id,
      paymentIntent,
      amountTotal: obj.amount_total,
      currency: obj.currency
    });
  }

  if (event.type === 'charge.refunded' || event.type === 'charge.dispute.created') {
    const paymentIntent = obj.payment_intent || null;
    const domainFromIndex = paymentIntent ? await env.ENTITLEMENTS.get(`pi:${paymentIntent}`) : null;
    const domain = normalizeDomain(obj.metadata?.domain || domainFromIndex || '');
    const reason = event.type === 'charge.dispute.created' ? 'dispute_created' : 'charge_refunded';

    if (domain) {
      const existingRaw = await env.ENTITLEMENTS.get(`paid:domain:${domain}`);
      const existing = existingRaw ? JSON.parse(existingRaw) : {};
      const revokedRecord = {
        ...existing,
        status: 'revoked',
        paid: false,
        domain,
        revocationReason: reason,
        revokedAt: new Date().toISOString(),
        revokedByEventId: event.id
      };
      await env.ENTITLEMENTS.put(`paid:domain:${domain}`, JSON.stringify(revokedRecord));
      if (existing.stripeSessionId) {
        await env.ENTITLEMENTS.delete(`paid:scan:${existing.stripeSessionId}`);
      }
    }

    await appendAuditLog(env, {
      action: 'entitlement_revoked',
      reason,
      eventId: event.id,
      domain: domain || null,
      chargeId: obj.id || null,
      paymentIntent,
      amountRefunded: obj.amount_refunded ?? obj.amount ?? null,
      currency: obj.currency || null
    });
  }

  return new Response(JSON.stringify({ received: true }), { status: 200 });
}

async function handleCheckEntitlement(request, env) {
  const url = new URL(request.url);
  const domain = normalizeDomain(url.searchParams.get('domain'));
  const scanId = String(url.searchParams.get('scan_id') || '').trim();

  if (!env.ENTITLEMENTS || !env.ENTITLEMENT_SIGNING_SECRET) {
    return new Response(JSON.stringify({ unlocked: false }), { status: 200, headers: CORS_HEADERS });
  }

  let record = null;
  if (scanId) {
    const raw = await env.ENTITLEMENTS.get(`paid:scan:${scanId}`);
    if (raw) record = JSON.parse(raw);
  }
  if (!record && domain) {
    const raw = await env.ENTITLEMENTS.get(`paid:domain:${domain}`);
    if (raw) record = JSON.parse(raw);
  }

  if (!record || !record.paid || record.status === 'revoked' || (domain && record.domain !== domain)) {
    return new Response(
      JSON.stringify({ unlocked: false, status: record?.status || 'unpaid' }),
      { status: 200, headers: CORS_HEADERS }
    );
  }

  const exp = Math.floor(Date.now() / 1000) + 900;
  const payload = `${record.domain}:${record.stripeSessionId}:${exp}`;
  const sig = await hmacSha256Hex(env.ENTITLEMENT_SIGNING_SECRET, payload);

  return new Response(
    JSON.stringify({
      unlocked: true,
      status: 'paid',
      domain: record.domain,
      tier: record.tier,
      paidAt: record.paidAt,
      proof: `${payload}.${sig}`
    }),
    { status: 200, headers: CORS_HEADERS }
  );
}

async function handleAuditList(request, env) {
  const auth = request.headers.get('Authorization') || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (!env.ADMIN_AUDIT_TOKEN || !timingSafeEqual(token, env.ADMIN_AUDIT_TOKEN)) {
    return new Response(JSON.stringify({ error: 'Unauthorized' }), { status: 401, headers: CORS_HEADERS });
  }
  const list = await env.ENTITLEMENTS.list({ prefix: 'audit:', limit: 50 });
  const entries = await Promise.all(
    list.keys.map(async (k) => {
      const raw = await env.ENTITLEMENTS.get(k.name);
      return raw ? JSON.parse(raw) : null;
    })
  );
  return new Response(JSON.stringify({ entries: entries.filter(Boolean).reverse() }), {
    status: 200,
    headers: CORS_HEADERS
  });
}

export default {
  async fetch(request, env, ctx) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === 'POST' && path === '/webhooks/stripe') {
      return handleStripeWebhook(request, env);
    }
    if (request.method === 'POST' && path === '/api/checkout-ref') {
      return handleCreateCheckoutRef(request, env);
    }
    if (request.method === 'GET' && path === '/api/entitlement') {
      return handleCheckEntitlement(request, env);
    }
    if (request.method === 'GET' && path === '/api/audit') {
      return handleAuditList(request, env);
    }

    const domain = normalizeDomain(url.searchParams.get('domain'));
    const forceRefresh = url.searchParams.get('refresh') === '1';

    if (!isValidDomain(domain)) {
      return new Response(
        JSON.stringify({ error: 'Enter a valid domain, e.g. ?domain=stripe.com' }),
        { status: 400, headers: CORS_HEADERS }
      );
    }

    const cache = caches.default;
    const cacheKey = new Request(`https://markmysite-cache.internal/v1/scan/${domain}`);
    let baseData = null;

    if (!forceRefresh) {
      const cached = await cache.match(cacheKey);
      if (cached) baseData = await cached.json().catch(() => null);
    }

    if (!baseData) {
      const [
        httpRes,
        httpsRes,
        robotsRes,
        sitemapRes,
        securityTxtRes,
        llmsTxtRes,
        spfInfo,
        dmarcRecords,
        caaRecords,
        mxRecords,
        ...dkimHits
      ] = await Promise.all([
        timedFetch(`http://${domain}`, { redirect: 'manual' }),
        timedFetch(`https://${domain}`, { redirect: 'follow' }),
        timedFetch(`https://${domain}/robots.txt`),
        timedFetch(`https://${domain}/sitemap.xml`),
        timedFetch(`https://${domain}/.well-known/security.txt`),
        timedFetch(`https://${domain}/llms.txt`),
        evaluateSpf(domain),
        queryDns(`_dmarc.${domain}`, 'TXT'),
        queryDns(domain, 'CAA'),
        queryDns(domain, 'MX'),
        ...DKIM_SELECTORS.map((sel) =>
          queryDns(`${sel}._domainkey.${domain}`, 'TXT').then((recs) => (recs.length ? sel : null))
        )
      ]);

      if (!httpsRes) {
        return new Response(
          JSON.stringify({ error: `Could not reach https://${domain}` }),
          { status: 502, headers: CORS_HEADERS }
        );
      }

      const headers = Object.fromEntries(
        Array.from(httpsRes.headers.entries()).map(([k, v]) => [k.toLowerCase(), v])
      );
      const homeDom = await analyzeHtmlStream(httpsRes, domain);
      const stack = detectStack(headers, homeDom.textSample);

      const subpageTargets = [
        homeDom.discoveredRoutes.get('pricing') || `https://${domain}/pricing`,
        homeDom.discoveredRoutes.get('policy')
      ].filter(Boolean);

      const [subpageTexts, bundleChunks] = await Promise.all([
        Promise.all(
          subpageTargets.slice(0, 2).map(async (targetUrl) => {
            const r = await timedFetch(targetUrl, { redirect: 'follow' }, 3200);
            if (!r || r.status !== 200) return '';
            const parsed = await analyzeHtmlStream(r, domain);
            homeDom.pdfTrapLinks += parsed.pdfTrapLinks;
            return parsed.textSample;
          })
        ),
        Promise.all(
          homeDom.firstPartyBundles.slice(0, 2).map(async (bundleUrl) => {
            const r = await timedFetch(bundleUrl, { headers: { Range: 'bytes=0-65535' } }, 2500);
            return r && (r.status === 200 || r.status === 206) ? await r.text() : '';
          })
        )
      ]);

      const validJsonLd = [];
      let jsonLdErrors = 0;
      for (const block of homeDom.jsonLdChunks) {
        try {
          validJsonLd.push(JSON.parse(block));
        } catch {
          jsonLdErrors += 1;
        }
      }

      const combinedBundles = bundleChunks.join('\n');
      const leakedSecret =
        /\b(sk_live_[0-9a-zA-Z]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9a-zA-Z-]{10,}|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)\b/.test(
          combinedBundles
        );

      const dmarcRaw = dmarcRecords.find((r) => r.toLowerCase().startsWith('v=dmarc1')) || null;
      const mailProvider = detectMailProvider(mxRecords, spfInfo.raw);
      const matchedDkim = dkimHits.find(Boolean) || null;

      let securityScore = 0;
      const checks = [];

      const permanentHttpsRedirect =
        httpRes &&
        [301, 308].includes(httpRes.status) &&
        (httpRes.headers.get('location') || '').startsWith('https://');
      if (permanentHttpsRedirect) securityScore += 10;
      if (homeDom.mixedContentCount === 0) securityScore += 15;
      checks.push(
        { id: 'https_redirect', pillar: 'security', severity: 'critical', title: 'Permanent 301/308 HTTPS Redirect', status: permanentHttpsRedirect ? 'pass' : 'warning' },
        { id: 'mixed_content', pillar: 'security', severity: 'high', title: 'HTTPS Subresources (No Mixed Content)', status: homeDom.mixedContentCount === 0 ? 'pass' : 'fail', detail: `${homeDom.mixedContentCount} insecure http:// asset(s).` }
      );

      const hasHsts = Boolean(headers['strict-transport-security']);
      const hasCsp = Boolean(headers['content-security-policy']);
      const hasNosniff = (headers['x-content-type-options'] || '').toLowerCase() === 'nosniff';
      const hasFrameGuard = Boolean(headers['x-frame-options']) || (headers['content-security-policy'] || '').includes('frame-ancestors');
      const hasReferrer = Boolean(headers['referrer-policy']);

      if (hasHsts) securityScore += 7;
      if (hasCsp) securityScore += 8;
      if (hasNosniff) securityScore += 4;
      if (hasFrameGuard) securityScore += 3;
      if (hasReferrer) securityScore += 3;

      checks.push(
        { id: 'hsts', pillar: 'security', severity: 'high', title: 'Strict-Transport-Security (HSTS)', status: hasHsts ? 'pass' : 'fail' },
        { id: 'csp', pillar: 'security', severity: 'high', title: 'Content-Security-Policy (CSP)', status: hasCsp ? 'pass' : 'fail' },
        { id: 'nosniff', pillar: 'security', severity: 'medium', title: 'X-Content-Type-Options: nosniff', status: hasNosniff ? 'pass' : 'warning' },
        { id: 'frame_guard', pillar: 'security', severity: 'medium', title: 'Clickjacking Frame Protection', status: hasFrameGuard ? 'pass' : 'warning' }
      );

      const spfValid = spfInfo.exists && !spfInfo.multipleRecords && !spfInfo.unsafeAll && spfInfo.lookups <= 10;
      if (spfValid) securityScore += 10;
      checks.push({ id: 'spf', pillar: 'security', severity: 'critical', title: 'SPF Record & Lookup Ceiling', status: spfValid ? 'pass' : spfInfo.exists ? 'warning' : 'fail', detail: `${spfInfo.lookups}/10 lookups.` });

      const dmarcEnforced = Boolean(dmarcRaw && /p=(quarantine|reject)/i.test(dmarcRaw));
      if (dmarcEnforced) securityScore += 12;
      else if (dmarcRaw) securityScore += 6;
      checks.push({ id: 'dmarc', pillar: 'security', severity: 'critical', title: 'DMARC Enforcement Policy', status: dmarcEnforced ? 'pass' : dmarcRaw ? 'warning' : 'fail' });

      securityScore += 4;
      checks.push({ id: 'dkim', pillar: 'security', severity: 'medium', title: 'DKIM Public Signing Selector', status: matchedDkim ? 'pass' : 'unverified', detail: matchedDkim ? `Selector "${matchedDkim}".` : 'Custom selector unverified.' });

      if (caaRecords.length > 0) securityScore += 4;

      const setCookie = headers['set-cookie'];
      if (!setCookie) {
        securityScore += 8;
        checks.push({ id: 'cookies', pillar: 'security', severity: 'low', title: 'Session Cookie Flags', status: 'na', detail: 'No root session cookies.' });
      } else if (/secure/i.test(setCookie) && /httponly/i.test(setCookie)) {
        securityScore += 8;
        checks.push({ id: 'cookies', pillar: 'security', severity: 'high', title: 'Session Cookie Flags', status: 'pass' });
      } else {
        checks.push({ id: 'cookies', pillar: 'security', severity: 'high', title: 'Session Cookie Flags', status: 'fail' });
      }

      if (!leakedSecret) securityScore += 7;
      else checks.push({ id: 'secrets', pillar: 'security', severity: 'critical', title: 'Client Bundle Secret Scan', status: 'fail' });

      const hasSecurityTxt = Boolean(securityTxtRes && securityTxtRes.status === 200);
      if (hasSecurityTxt) securityScore += 5;
      checks.push({ id: 'security_txt', pillar: 'security', severity: 'low', title: '/.well-known/security.txt', status: hasSecurityTxt ? 'pass' : 'warning' });

      let b2aiScore = 0;
      const robotsText = robotsRes && robotsRes.status === 200 ? await robotsRes.text() : '';
      const blocksAiBots = /User-agent:\s*(GPTBot|OAI-SearchBot|ClaudeBot|PerplexityBot|\*)[\s\S]{0,140}?Disallow:\s*\/\s*$/im.test(robotsText);
      const hasSitemap = Boolean(sitemapRes && sitemapRes.status === 200);
      const hasLlmsTxt = Boolean(llmsTxtRes && llmsTxtRes.status === 200);
      const wordCount = homeDom.textSample ? homeDom.textSample.split(/\s+/).length : 0;
      const isJsWall = wordCount < 60 && homeDom.scriptCount >= 4;

      if (!blocksAiBots) b2aiScore += 10;
      if (hasSitemap) b2aiScore += 8;
      if (hasLlmsTxt) b2aiScore += 12;
      if (!isJsWall && homeDom.h1Count >= 1) b2aiScore += 10;

      checks.push(
        { id: 'robots_ai', pillar: 'b2ai', severity: 'high', title: 'AI Crawler Access (robots.txt)', status: blocksAiBots ? 'fail' : 'pass' },
        { id: 'llms_txt', pillar: 'b2ai', severity: 'high', title: '/llms.txt Agent Summary File', status: hasLlmsTxt ? 'pass' : 'fail' },
        { id: 'ssr_html', pillar: 'b2ai', severity: 'high', title: 'Server-Rendered HTML (No JS Wall)', status: isJsWall ? 'fail' : 'pass', detail: `${wordCount} words.` }
      );

      const facts = evaluateB2AiFacts([homeDom.textSample, ...subpageTexts].join(' '), validJsonLd, homeDom.pdfTrapLinks);
      if (facts.hasPlainPricing) b2aiScore += 15;
      if (facts.hasTimeline) b2aiScore += 10;
      if (facts.hasPlainPolicy) b2aiScore += 10;
      if (facts.hasContactSignal) b2aiScore += 5;

      checks.push(
        { id: 'plain_pricing', pillar: 'b2ai', severity: 'high', title: 'Plain-Text Starting Prices', status: facts.hasPlainPricing ? 'pass' : 'fail', detail: facts.pricingSamples.join(', ') || undefined },
        { id: 'timelines', pillar: 'b2ai', severity: 'medium', title: 'Delivery & Onboarding Timelines', status: facts.hasTimeline ? 'pass' : 'warning' },
        { id: 'policies', pillar: 'b2ai', severity: 'medium', title: 'Plain-Paragraph Refund & Cancellation Terms', status: facts.hasPlainPolicy ? 'pass' : 'warning' }
      );

      if (validJsonLd.length > 0 && jsonLdErrors === 0) b2aiScore += 20;
      else if (validJsonLd.length > 0) b2aiScore += 10;
      checks.push({ id: 'json_ld', pillar: 'b2ai', severity: 'medium', title: 'Valid Schema.org JSON-LD', status: validJsonLd.length > 0 && jsonLdErrors === 0 ? 'pass' : validJsonLd.length > 0 ? 'warning' : 'fail' });

      const crawledRoutes = [`https://${domain}/`, ...subpageTargets.slice(0, 2)];
      const externalOrigins = Array.from(homeDom.externalOrigins).slice(0, 20);

      baseData = {
        domain,
        scannedAt: new Date().toISOString(),
        scores: { security: Math.min(100, securityScore), b2ai: Math.min(100, b2aiScore) },
        telemetry: {
          host: stack.host,
          framework: stack.framework,
          mailProvider,
          caaCount: caaRecords.length,
          spfLookups: spfInfo.lookups,
          dmarcRaw,
          externalOrigins,
          crawledRoutes,
          pricingSamples: facts.pricingSamples
        },
        checks,
        prompts: buildPromptEngine({
          domain,
          stack,
          mailProvider,
          externalOrigins,
          routes: crawledRoutes,
          title: homeDom.title,
          textSample: homeDom.textSample,
          checks,
          dmarcRaw
        })
      };

      const cacheResponse = new Response(JSON.stringify(baseData), {
        status: 200,
        headers: { ...CORS_HEADERS, 'Cache-Control': 'public, max-age=600' }
      });
      ctx.waitUntil(cache.put(cacheKey, cacheResponse));
    }

    const proof = request.headers.get('X-Entitlement-Proof') || '';
    const isUnlocked = await verifyEntitlementProof(proof, domain, env.ENTITLEMENT_SIGNING_SECRET);

    const gatedPayload = {
      ...baseData,
      entitlement: { unlocked: isUnlocked },
      prompts: {
        freeQuickWin: baseData.prompts.freeQuickWin,
        paidPack: baseData.prompts.paidPack.map((item) =>
          isUnlocked
            ? { ...item, unlocked: true }
            : { id: item.id, title: item.title, unlocked: false, prompt: null }
        )
      }
    };

    return new Response(JSON.stringify(gatedPayload), {
      status: 200,
      headers: { ...CORS_HEADERS, 'Cache-Control': 'no-store' }
    });
  }
};
