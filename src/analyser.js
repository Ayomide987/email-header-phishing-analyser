'use strict';
/**
 * Email Header & Phishing Analyser — core logic.
 * Pure functions, Node.js built-ins only, no network access.
 * Optional DNS enrichment lives in enrichWithDns() and is off by default;
 * tests inject a mock resolver.
 */
const { domainToUnicode } = require('node:url');

/* ---------------- header parsing ---------------- */

function decodeEncodedWords(value) {
  return String(value).replace(/=\?([^?]+)\?([bqBQ])\?([^?]*)\?=/g, (m, charset, enc, text) => {
    try {
      if (enc.toLowerCase() === 'b') return Buffer.from(text, 'base64').toString('utf8');
      return Buffer.from(text.replace(/_/g, ' ').replace(/=([0-9A-Fa-f]{2})/g,
        (_, h) => String.fromCharCode(parseInt(h, 16))), 'binary').toString('utf8');
    } catch { return m; }
  });
}

function parseMessage(raw) {
  const text = String(raw || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  const splitAt = text.indexOf('\n\n');
  const headText = splitAt === -1 ? text : text.slice(0, splitAt);
  const body = splitAt === -1 ? '' : text.slice(splitAt + 2);

  // Unfold continuation lines (RFC 5322: lines starting with WSP belong to previous header)
  const lines = [];
  for (const line of headText.split('\n')) {
    if (/^[ \t]/.test(line) && lines.length) lines[lines.length - 1] += ' ' + line.trim();
    else if (line.trim()) lines.push(line);
  }
  const headers = [];
  const map = new Map();
  for (const line of lines) {
    const i = line.indexOf(':');
    if (i === -1) continue;
    const name = line.slice(0, i).trim().toLowerCase();
    const value = decodeEncodedWords(line.slice(i + 1).trim());
    headers.push({ name, value });
    if (!map.has(name)) map.set(name, []);
    map.get(name).push(value);
  }
  const get = (n) => (map.get(n.toLowerCase()) || [])[0] || null;
  const getAll = (n) => map.get(n.toLowerCase()) || [];
  return { headers, body, get, getAll };
}

function parseAddress(value) {
  if (!value) return null;
  const v = String(value).trim();
  const angle = v.match(/^(.*?)<([^<>]+)>\s*$/);
  let displayName = '';
  let email = '';
  if (angle) {
    displayName = angle[1].trim().replace(/^"|"$/g, '').trim();
    email = angle[2].trim();
  } else {
    const bare = v.match(/[^\s<>]+@[^\s<>]+/);
    email = bare ? bare[0] : '';
    displayName = email ? v.replace(email, '').trim().replace(/^"|"$/g, '') : v;
  }
  const domain = email.includes('@') ? email.split('@').pop().toLowerCase().replace(/[>\s]+$/, '') : '';
  return { displayName, email: email.toLowerCase(), domain };
}

/* ---------------- domain helpers ---------------- */

const SECOND_LEVEL = new Set(['co.uk', 'org.uk', 'com.ng', 'org.ng', 'co.za', 'com.au', 'co.nz', 'com.br', 'co.in']);

function registrableDomain(domain) {
  if (!domain) return '';
  const parts = domain.toLowerCase().replace(/\.$/, '').split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const last2 = parts.slice(-2).join('.');
  return SECOND_LEVEL.has(last2) ? parts.slice(-3).join('.') : last2;
}

function mainLabel(domain) {
  const reg = registrableDomain(domain);
  return reg ? reg.split('.')[0] : '';
}

function homoglyphNormalise(s) {
  return String(s).toLowerCase()
    .replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/cl/g, 'd')
    .replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e')
    .replace(/4/g, 'a').replace(/5/g, 's').replace(/7/g, 't')
    .replace(/8/g, 'b').replace(/\$/g, 's').replace(/@/g, 'a')
    .replace(/[-_]/g, '');
}

function levenshtein(a, b) {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 0; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++) {
    for (let j = 1; j <= b.length; j++) {
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
  }
  return dp[a.length][b.length];
}

/**
 * Returns a reason string if `domain` looks like an impersonation of
 * `claimedDomain`, or null. Exact match / true subdomain of claimed = null.
 */
function lookalikeReason(domain, claimedDomain) {
  if (!domain || !claimedDomain) return null;
  const d = domain.toLowerCase();
  const c = claimedDomain.toLowerCase();
  if (registrableDomain(d) === registrableDomain(c)) return null;

  const claimedLabel = mainLabel(c);
  const label = mainLabel(d);
  const normClaimed = homoglyphNormalise(claimedLabel);
  const normLabel = homoglyphNormalise(label);

  // brand label used as a subdomain of someone else's domain: brand.evil.example
  if (d.split('.').slice(0, -2).some((p) => homoglyphNormalise(p) === normClaimed)) {
    return `the claimed brand name appears as a subdomain of a different domain (${registrableDomain(d)})`;
  }
  if (normLabel === normClaimed) {
    return `the domain "${d}" is a lookalike of "${c}" using swapped/lookalike characters`;
  }
  if (normLabel.includes(normClaimed) && normClaimed.length >= 4) {
    return `the domain "${d}" contains the claimed brand name plus extra words, a common impersonation trick`;
  }
  const dist = levenshtein(normLabel, normClaimed);
  if (dist > 0 && dist <= 2 && normClaimed.length >= 5) {
    return `the domain "${d}" is only ${dist} character change(s) away from "${c}" (typosquatting)`;
  }
  return null;
}

const FREE_MAIL = new Set(['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'aol.com', 'proton.me', 'protonmail.com', 'icloud.com', 'mail.com', 'yandex.com']);
const SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'cutt.ly', 'shorturl.at', 'rb.gy']);

/* ---------------- Authentication-Results & Received ---------------- */

function parseAuthResults(values) {
  const auth = { spf: null, dkim: null, dmarc: null, raw: values };
  for (const v of values) {
    for (const mech of ['spf', 'dkim', 'dmarc']) {
      const m = v.match(new RegExp(`\\b${mech}\\s*=\\s*([a-z]+)`, 'i'));
      if (m && !auth[mech]) auth[mech] = m[1].toLowerCase();
    }
  }
  return auth;
}

function parseReceivedChain(values) {
  // Header order is newest first; reverse to chronological for delays.
  const hops = values.map((v) => {
    const semi = v.lastIndexOf(';');
    const dateText = semi === -1 ? '' : v.slice(semi + 1).trim();
    const date = dateText ? new Date(dateText) : null;
    const from = (v.match(/\bfrom\s+([^\s(]+)/i) || [])[1] || null;
    const by = (v.match(/\bby\s+([^\s(]+)/i) || [])[1] || null;
    const withProto = (v.match(/\bwith\s+([^\s;]+)/i) || [])[1] || null;
    return { from, by, with: withProto, date: date && !isNaN(date) ? date.toISOString() : null, raw: v };
  });
  const chronological = [...hops].reverse();
  chronological.forEach((hop, i) => {
    if (i === 0 || !hop.date || !chronological[i - 1].date) { hop.delaySeconds = null; return; }
    hop.delaySeconds = Math.round((new Date(hop.date) - new Date(chronological[i - 1].date)) / 1000);
  });
  return chronological;
}

/* ---------------- URL extraction ---------------- */

function extractUrls(body) {
  const urls = [];
  const anchorRe = /<a\s[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)<\/a>/gi;
  let m;
  const anchorHrefs = new Set();
  while ((m = anchorRe.exec(body)) !== null) {
    const href = m[1].trim();
    const anchorText = m[2].replace(/<[^>]+>/g, '').trim();
    anchorHrefs.add(href);
    urls.push(describeUrl(href, anchorText));
  }
  // Strip anchor elements so link text is not double-counted as a bare URL
  const bodyWithoutAnchors = body.replace(/<a\s[^>]*href\s*=\s*["'][^"']+["'][^>]*>.*?<\/a>/gi, ' ');
  const bareRe = /https?:\/\/[^\s<>"')\]]+/gi;
  while ((m = bareRe.exec(bodyWithoutAnchors)) !== null) {
    const href = m[0].replace(/[.,;]+$/, '');
    if (!anchorHrefs.has(href)) urls.push(describeUrl(href, null));
  }
  return urls;
}

function describeUrl(href, anchorText) {
  let parsed = null;
  try { parsed = new URL(href); } catch { /* keep null */ }
  const host = parsed ? parsed.hostname.toLowerCase() : '';
  let anchorHost = '';
  if (anchorText) {
    const am = anchorText.match(/(?:https?:\/\/)?([a-z0-9-]+(?:\.[a-z0-9-]+)+)/i);
    if (am) anchorHost = am[1].toLowerCase();
  }
  return {
    href,
    anchorText: anchorText || null,
    host,
    registrable: registrableDomain(host),
    anchorHost,
    anchorRegistrable: registrableDomain(anchorHost),
    isIpLiteral: /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith('['),
    isShortener: SHORTENERS.has(registrableDomain(host)),
    isPunycode: host.split('.').some((p) => p.startsWith('xn--')),
    unicodeHost: host ? domainToUnicode(host) : '',
    hasAtTrick: !!parsed && !!parsed.username,
    scheme: parsed ? parsed.protocol.replace(':', '') : null,
  };
}

/* ---------------- language signals ---------------- */

const LANGUAGE = {
  urgency: {
    title: 'Urgency / pressure language',
    patterns: [/\burgent(ly)?\b/i, /\bimmediately\b/i, /\bwithin\s+(24|48|12|2)\s*(hours?|hrs?)\b/i,
      /\baccount (has been |will be )?(suspended|locked|closed|terminated)\b/i, /\bfinal (notice|warning)\b/i,
      /\bact now\b/i, /\bdo not (tell|inform|share)\b/i, /\bkeep (this|it) (confidential|secret)\b/i,
      /\bexpires? (today|soon)\b/i, /\btime[- ]sensitive\b/i],
    perHit: 5, cap: 15,
    explain: 'Phishing tries to make you act before you think. Pressure, secrecy and deadlines are classic signs.',
  },
  payment: {
    title: 'Payment / money-movement language',
    patterns: [/\bwire transfer\b/i, /\bgift cards?\b/i, /\bbank (details|account) (has |have )?changed\b/i,
      /\bnew bank details\b/i, /\bpay(ment)? (this|the) invoice\b/i, /\boverdue invoice\b/i,
      /\bbitcoin\b/i, /\bcrypto(currency)?\b/i, /\bpayroll\b/i, /\bsend (the )?money\b/i,
      /\bvendor payment\b/i, /\bremittance\b/i],
    perHit: 7, cap: 21,
    explain: 'Requests to move money, change bank details or buy gift cards are the heart of payment-fraud (BEC) emails.',
  },
  credential: {
    title: 'Credential / account-verification request',
    patterns: [/\bverify your (account|identity|password)\b/i, /\bconfirm your (password|identity|account)\b/i,
      /\benter your password\b/i, /\blog ?in (now|to (verify|confirm|restore))\b/i,
      /\breset your password\b/i, /\bunusual (sign[- ]in|activity)\b/i, /\bsecurity alert\b/i,
      /\bupdate your (billing|payment) details\b/i],
    perHit: 6, cap: 18,
    explain: 'Legitimate services rarely ask you to verify a password from an email link. Go to the site directly instead.',
  },
};

/* ---------------- main analysis ---------------- */

function analyse(raw, options = {}) {
  const claimedBrand = (options.claimedBrand || '').trim();
  const claimedDomain = (options.claimedDomain || '').trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  const msg = parseMessage(raw);
  const signals = [];
  const add = (id, title, points, explanation, evidence) =>
    signals.push({ id, title, points, explanation, evidence: evidence || '' });

  const from = parseAddress(msg.get('from'));
  const replyTo = parseAddress(msg.get('reply-to'));
  const returnPath = parseAddress(msg.get('return-path'));
  const subject = msg.get('subject') || '';
  const dateHeader = msg.get('date');
  const messageId = msg.get('message-id') || '';
  const auth = parseAuthResults(msg.getAll('authentication-results'));
  const received = parseReceivedChain(msg.getAll('received'));
  const urls = extractUrls(msg.body);
  const textToScan = `${subject}\n${msg.body.replace(/<[^>]+>/g, ' ')}`;

  /* authentication */
  if (!msg.getAll('authentication-results').length) {
    add('auth_missing', 'No Authentication-Results header', 10,
      'Your mail provider normally stamps SPF/DKIM/DMARC results on incoming mail. Their absence means nothing here was verified — or the headers were pasted from below the trust boundary.',
      'No Authentication-Results header found');
  } else {
    if (auth.spf === 'fail') add('spf_fail', 'SPF failed', 20,
      'SPF checks whether the sending server is allowed to send for this domain. A fail means it is not on the domain owner\'s approved list.', 'spf=fail');
    else if (auth.spf === 'softfail') add('spf_softfail', 'SPF soft-failed', 12,
      'The sending server is probably not authorised for this domain, but the domain owner has not asked receivers to reject it outright.', 'spf=softfail');
    else if (auth.spf === 'none' || auth.spf === 'neutral') add('spf_none', 'No SPF protection', 8,
      'The sending domain publishes no usable SPF record, so receivers cannot verify the sending server.', `spf=${auth.spf}`);
    if (auth.dkim === 'fail') add('dkim_fail', 'DKIM signature failed', 15,
      'DKIM is a cryptographic signature proving the message really came from the domain and was not altered. A fail means the signature does not check out.', 'dkim=fail');
    else if (auth.dkim === 'none') add('dkim_none', 'No DKIM signature', 6,
      'The message carries no valid DKIM signature tying it to the sending domain.', 'dkim=none');
    if (auth.dmarc === 'fail') add('dmarc_fail', 'DMARC failed', 20,
      'DMARC ties SPF/DKIM to the visible From domain. A fail means the From address is not authenticated — the strongest single spoofing signal here.', 'dmarc=fail');
    else if (auth.dmarc === 'none') add('dmarc_none', 'No DMARC result', 8,
      'No DMARC policy result was recorded, so the visible From domain was not alignment-checked.', 'dmarc=none');
  }

  /* address mismatches */
  if (!from || !from.email) {
    add('missing_from', 'Missing or unreadable From header', 20,
      'Every legitimate message has a readable From address. Without one, treat the message as untrusted.', msg.get('from') || '(absent)');
  }
  if (from && replyTo && replyTo.domain &&
      registrableDomain(replyTo.domain) !== registrableDomain(from.domain)) {
    add('reply_to_mismatch', 'Replies go to a different domain', 15,
      `The message looks like it is from ${from.domain}, but hitting Reply sends your answer to ${replyTo.domain}. Attackers do this so replies reach them, not the real sender.`,
      `From: ${from.email} · Reply-To: ${replyTo.email}`);
  }
  if (from && returnPath && returnPath.domain &&
      registrableDomain(returnPath.domain) !== registrableDomain(from.domain)) {
    add('return_path_mismatch', 'Return-Path domain differs from From', 12,
      `Bounces and delivery errors go to ${returnPath.domain}, not ${from.domain}. Legitimate bulk senders sometimes differ, but combined with other signals this suggests the From was dressed up.`,
      `From: ${from.email} · Return-Path: ${returnPath.email}`);
  }
  if (from && from.displayName) {
    const nameEmail = from.displayName.match(/[^\s<>]+@[^\s<>]+/);
    if (nameEmail && nameEmail[0].toLowerCase() !== from.email) {
      add('display_name_email', 'Display name contains a different email address', 18,
        `The name you see shows "${nameEmail[0]}" but the real sending address is ${from.email}. On a phone, only the name is visible — that is the trick.`,
        `Display name: "${from.displayName}" · Actual: ${from.email}`);
    }
    if (claimedBrand && from.displayName.toLowerCase().includes(claimedBrand.toLowerCase()) &&
        claimedDomain && registrableDomain(from.domain) !== registrableDomain(claimedDomain)) {
      add('display_name_brand', 'Display name claims the brand, domain does not match', 15,
        `The sender name says "${claimedBrand}" but the address is @${from.domain}, not @${claimedDomain}. Anyone can type any display name.`,
        `Display name: "${from.displayName}" · From: ${from.email}`);
    }
    if (FREE_MAIL.has(registrableDomain(from.domain)) &&
        /\b(bank|support|security|billing|admin|ceo|chief executive|executive|director|finance|payroll|helpdesk|it team)\b/i.test(from.displayName)) {
      add('free_mail_role', 'Official-sounding name on a free mailbox', 12,
        `The name sounds like an official role ("${from.displayName}") but the address is a free personal mailbox (@${from.domain}). Real organisations send from their own domain.`,
        `From: "${from.displayName}" <${from.email}>`);
    }
  }

  /* lookalike / punycode domains */
  // Dedupe: the same domain in From/Reply-To/Return-Path is one fact, not three signals
  const seenDomains = new Set();
  const domainsToCheck = [
    ['From', from && from.domain], ['Reply-To', replyTo && replyTo.domain],
    ['Return-Path', returnPath && returnPath.domain],
  ].filter(([, domain]) => {
    if (!domain || seenDomains.has(domain)) return false;
    seenDomains.add(domain);
    return true;
  });
  for (const [label, domain] of domainsToCheck) {
    if (!domain) continue;
    if (domain.split('.').some((p) => p.startsWith('xn--'))) {
      add('punycode_domain', `Punycode (encoded) domain in ${label}`, 12,
        `The ${label} domain "${domain}" is punycode, which renders as "${domainToUnicode(domain)}" in some clients. Encoded domains are used to fake familiar names with lookalike letters from other alphabets.`,
        `${label} domain: ${domain} → ${domainToUnicode(domain)}`);
    }
    if (claimedDomain) {
      const reason = lookalikeReason(domain, claimedDomain);
      if (reason) add('lookalike_domain', `Lookalike domain in ${label}`, 20,
        `This is a strong impersonation sign: ${reason}. Authentication can still "pass" for a lookalike, because the attacker owns that domain.`,
        `${label}: ${domain} vs claimed ${claimedDomain}`);
    }
  }

  /* Message-ID */
  if (!messageId) {
    add('missing_message_id', 'No Message-ID header', 5,
      'Legitimate mail software stamps a unique Message-ID. Its absence suggests a hastily scripted sender.', '(absent)');
  } else if (from && from.domain) {
    const idDomain = (messageId.match(/@([^>\s]+)/) || [])[1];
    if (idDomain && registrableDomain(idDomain.toLowerCase()) !== registrableDomain(from.domain)) {
      add('message_id_mismatch', 'Message-ID domain differs from From', 8,
        `The Message-ID was minted under ${idDomain}, not ${from.domain}. Alone this can happen with forwarding, but it adds up with other signals.`,
        `Message-ID: ${messageId}`);
    }
  }

  /* missing basics */
  if (!dateHeader) add('missing_date', 'No Date header', 4,
    'Real mail clients always add a Date. Missing basics point to a script, not a person.', '(absent)');
  else {
    const d = new Date(dateHeader);
    if (!isNaN(d) && d.getTime() - Date.now() > 24 * 3600 * 1000) {
      add('future_date', 'Date header is in the future', 6,
        'The message claims to be sent more than a day in the future, a sign of a forged or misconfigured sender.', dateHeader);
    }
  }
  if (!subject) add('missing_subject', 'No Subject header', 3,
    'An empty subject is unusual for legitimate business mail.', '(absent)');
  if (!received.length) add('no_received_chain', 'No Received chain', 8,
    'There is no record of the servers that handled this message. Either headers were stripped, or the message never travelled through normal mail infrastructure.', '(absent)');
  const longHop = received.find((h) => h.delaySeconds !== null && Math.abs(h.delaySeconds) > 24 * 3600);
  if (longHop) add('received_long_delay', 'Unusual delay between mail hops', 5,
    'One hop in the delivery chain took over a day (or runs backwards in time), which can indicate a forged Received line or a queued bulk sender.',
    `Delay: ${Math.round(longHop.delaySeconds / 360) / 10} hours at ${longHop.by || 'unknown hop'}`);

  /* language */
  const languageHits = {};
  for (const [key, cfg] of Object.entries(LANGUAGE)) {
    const hits = cfg.patterns.filter((p) => p.test(textToScan))
      .map((p) => (textToScan.match(p) || [])[0]);
    languageHits[key] = hits;
    if (hits.length) {
      add(`language_${key}`, cfg.title, Math.min(cfg.cap, hits.length * cfg.perHit),
        cfg.explain, `Matched: ${[...new Set(hits.map((h) => `"${h}"`))].join(', ')}`);
    }
  }
  if (languageHits.urgency.length && languageHits.payment.length) {
    add('bec_combo', 'Urgency + payment request together (BEC pattern)', 10,
      'Pressure plus a money request is the signature of business-email-compromise fraud. Verify through a separate channel (call a known number) before paying anything.',
      'Urgency and payment language both present');
  }

  /* URLs */
  for (const u of urls) {
    if (u.anchorRegistrable && u.registrable && u.anchorRegistrable !== u.registrable) {
      add('url_anchor_mismatch', 'Link text and real destination differ', 20,
        `The link reads like ${u.anchorHost} but actually goes to ${u.host}. Always check the real destination, not the words.`,
        `Text: "${u.anchorText}" → ${u.href}`);
    }
    if (u.isIpLiteral) add('url_ip_literal', 'Link goes to a raw IP address', 15,
      'Legitimate services link to named domains. A bare IP address hides who owns the destination and dodges domain reputation checks.', u.href);
    if (u.isShortener) add('url_shortener', 'Shortened link hides its destination', 10,
      `The link uses ${u.registrable}, so you cannot see where it really goes until you click.`, u.href);
    if (u.isPunycode) add('url_punycode', 'Punycode domain in link', 12,
      `The link domain "${u.host}" renders as "${u.unicodeHost}" — encoded domains fake familiar names with lookalike letters.`, u.href);
    if (u.hasAtTrick) add('url_at_trick', 'Link contains an "@" authority trick', 15,
      'Everything before the "@" in a link is decoration; the browser goes to the host after it. This link is dressed to look like another site.', u.href);
    if (claimedDomain) {
      const reason = lookalikeReason(u.host, claimedDomain);
      if (reason) add('url_lookalike', 'Link domain impersonates the claimed brand', 15,
        `The link destination is a lookalike: ${reason}.`, u.href);
    }
  }

  /* risky attachments */
  const filenames = [...msg.body.matchAll(/filename\*?=(?:"([^"]+)"|([^\s;]+))/gi)]
    .map((m) => (m[1] || m[2] || '').trim());
  for (const f of filenames) {
    if (/\.(exe|scr|bat|cmd|js|vbs|ps1|jar|msi|hta|lnk)$/i.test(f) ||
        /\.(pdf|doc|docx|xls|xlsx|zip)\.(exe|scr|js|bat)$/i.test(f)) {
      add('risky_attachment', 'Executable or disguised attachment', 20,
        `The attachment "${f}" can run code on your computer. Legitimate senders almost never email executables.`, f);
    }
  }

  const score = Math.min(100, signals.reduce((s, x) => s + x.points, 0));
  const verdict = score >= 55 ? 'likely phishing' : score >= 25 ? 'suspicious' : 'likely legitimate';

  return {
    score, verdict,
    disclaimer: 'This score summarises warning signals in the headers and text provided. It is not proof: headers below your provider\'s trust boundary can be forged, and a clean score does not guarantee a message is safe.',
    claimedBrand: claimedBrand || null,
    claimedDomain: claimedDomain || null,
    parsed: {
      from, replyTo, returnPath, subject: subject || null, date: dateHeader,
      messageId: messageId || null,
      auth, received, urls,
      headerCount: msg.headers.length,
    },
    signals: signals.sort((a, b) => b.points - a.points),
  };
}

/**
 * OPTIONAL DNS enrichment — off by default, never called by analyse().
 * `resolver` is injected (tests pass a mock; the server passes dns/promises).
 * Looks up the From domain's SPF record and DMARC policy text only.
 */
async function enrichWithDns(result, resolver) {
  const domain = result.parsed.from && registrableDomain(result.parsed.from.domain);
  if (!domain || !resolver) return { ...result, dns: null };
  const lookup = async (name) => {
    try {
      const records = await resolver.resolveTxt(name);
      return records.map((chunks) => chunks.join(''));
    } catch { return []; }
  };
  const [spfRecords, dmarcRecords] = await Promise.all([
    lookup(domain), lookup(`_dmarc.${domain}`),
  ]);
  return {
    ...result,
    dns: {
      domain,
      spf: spfRecords.find((r) => r.startsWith('v=spf1')) || null,
      dmarc: dmarcRecords.find((r) => r.startsWith('v=DMARC1')) || null,
      note: 'Live DNS text records for the From domain. Presence of a policy does not prove this message passed it.',
    },
  };
}

module.exports = {
  parseMessage, parseAddress, parseAuthResults, parseReceivedChain,
  extractUrls, registrableDomain, homoglyphNormalise, levenshtein,
  lookalikeReason, analyse, enrichWithDns,
};
