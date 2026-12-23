'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {
  parseMessage, parseAddress, parseAuthResults, parseReceivedChain,
  extractUrls, registrableDomain, lookalikeReason, analyse, enrichWithDns,
} = require('../src/analyser');
const { samples } = require('../src/samples');
const { server } = require('../server');

const ids = (r) => r.signals.map((s) => s.id);
const base = (extraHeaders = [], body = 'Hello, this is a normal message.') => [
  'Return-Path: <bounces@harbour-books.example>',
  'Received: from mail.harbour-books.example by mx.recipient.example; Tue, 22 Dec 2026 09:14:22 +0100',
  'Authentication-Results: mx.recipient.example; spf=pass; dkim=pass; dmarc=pass',
  'From: Harbour Books <orders@harbour-books.example>',
  'To: reader@recipient.example',
  'Subject: Your order update',
  'Date: Tue, 22 Dec 2026 09:14:00 +0100',
  'Message-ID: <x1@harbour-books.example>',
  ...extraHeaders, '', body,
].join('\n');
const claimed = { claimedBrand: 'Harbour Books', claimedDomain: 'harbour-books.example' };

/* ---------- parsing ---------- */

test('folded header lines are unfolded', () => {
  const msg = parseMessage('Subject: a very long\n\tsubject line\nFrom: a@b.example\n\nbody');
  assert.equal(msg.get('subject'), 'a very long subject line');
});

test('headers/body split and duplicate headers preserved', () => {
  const msg = parseMessage('Received: one\nReceived: two\nFrom: a@b.example\n\nhello body');
  assert.deepEqual(msg.getAll('received'), ['one', 'two']);
  assert.equal(msg.body, 'hello body');
});

test('encoded-word subject is decoded (base64 and Q)', () => {
  const b64 = Buffer.from('Réunion café').toString('base64');
  assert.equal(parseMessage(`Subject: =?UTF-8?B?${b64}?=\n\nx`).get('subject'), 'Réunion café');
  assert.equal(parseMessage('Subject: =?UTF-8?Q?Hello_World?=\n\nx').get('subject'), 'Hello World');
});

test('parseAddress handles display name, bare address and quotes', () => {
  assert.deepEqual(parseAddress('"Harbour Books" <Orders@Harbour-Books.example>'),
    { displayName: 'Harbour Books', email: 'orders@harbour-books.example', domain: 'harbour-books.example' });
  assert.equal(parseAddress('plain@x.example').domain, 'x.example');
  assert.equal(parseAddress(null), null);
});

test('registrableDomain handles subdomains and co.uk style suffixes', () => {
  assert.equal(registrableDomain('mail.harbour-books.example'), 'harbour-books.example');
  assert.equal(registrableDomain('shop.example.co.uk'), 'example.co.uk');
  assert.equal(registrableDomain(''), '');
});

test('Authentication-Results parsing extracts spf/dkim/dmarc', () => {
  const auth = parseAuthResults(['mx.example; spf=fail smtp.mailfrom=x.example; dkim=pass header.d=y.example; dmarc=fail']);
  assert.deepEqual([auth.spf, auth.dkim, auth.dmarc], ['fail', 'pass', 'fail']);
});

test('Received chain is chronological with hop delays', () => {
  const hops = parseReceivedChain([
    'from mail.a.example by mx.b.example; Tue, 22 Dec 2026 09:15:00 +0100',
    'from app.a.example by mail.a.example; Tue, 22 Dec 2026 09:14:00 +0100',
  ]);
  assert.equal(hops[0].from, 'app.a.example');
  assert.equal(hops[1].delaySeconds, 60);
});

/* ---------- lookalike detection ---------- */

test('lookalike: homoglyph digit swap detected, exact domain clean', () => {
  assert.ok(lookalikeReason('harbour-b00ks.example', 'harbour-books.example'));
  assert.equal(lookalikeReason('harbour-books.example', 'harbour-books.example'), null);
  assert.equal(lookalikeReason('mail.harbour-books.example', 'harbour-books.example'), null);
});

test('lookalike: brand-plus-words, typosquat and subdomain trick detected', () => {
  assert.ok(lookalikeReason('harbour-books-secure.example', 'harbour-books.example'));
  assert.ok(lookalikeReason('harbour-boks.example', 'harbour-books.example'));
  assert.ok(lookalikeReason('harbour-books.attacker.example', 'harbour-books.example'));
  assert.equal(lookalikeReason('totally-different.example', 'harbour-books.example'), null);
});

/* ---------- URL extraction ---------- */

test('URL extraction captures anchor text vs href and flags', () => {
  const urls = extractUrls('<a href="http://198.51.100.5/login">https://harbour-books.example/login</a> see https://bit.ly/abc');
  assert.equal(urls.length, 2);
  assert.equal(urls[0].isIpLiteral, true);
  assert.equal(urls[0].anchorRegistrable, 'harbour-books.example');
  assert.equal(urls[1].isShortener, true);
});

/* ---------- individual signals ---------- */

test('clean baseline message scores low with no signals', () => {
  const r = analyse(base(), claimed);
  assert.equal(r.score, 0);
  assert.equal(r.verdict, 'likely legitimate');
});

test('SPF/DKIM/DMARC failures each fire', () => {
  const raw = base().replace('spf=pass; dkim=pass; dmarc=pass', 'spf=fail; dkim=fail; dmarc=fail');
  const r = analyse(raw, claimed);
  for (const id of ['spf_fail', 'dkim_fail', 'dmarc_fail']) assert.ok(ids(r).includes(id), id);
  assert.ok(r.score >= 55);
});

test('missing Authentication-Results fires auth_missing', () => {
  const raw = base().split('\n').filter((l) => !l.startsWith('Authentication-Results')).join('\n');
  assert.ok(ids(analyse(raw, claimed)).includes('auth_missing'));
});

test('Reply-To and Return-Path mismatches fire', () => {
  const r = analyse(base(['Reply-To: help@elsewhere.example'])
    .replace('bounces@harbour-books.example', 'bounce@elsewhere.example'), claimed);
  assert.ok(ids(r).includes('reply_to_mismatch'));
  assert.ok(ids(r).includes('return_path_mismatch'));
});

test('display-name email spoofing fires', () => {
  const raw = base().replace('From: Harbour Books <orders@harbour-books.example>',
    'From: "orders@harbour-books.example" <attacker@elsewhere.example>');
  assert.ok(ids(analyse(raw, claimed)).includes('display_name_email'));
});

test('display-name brand claim from wrong domain fires', () => {
  const raw = base().replace('orders@harbour-books.example', 'orders@random-mail.example');
  assert.ok(ids(analyse(raw, claimed)).includes('display_name_brand'));
});

test('official role on free mailbox fires', () => {
  const raw = base().replace('From: Harbour Books <orders@harbour-books.example>',
    'From: Finance Director <finance.director@gmail.com>');
  assert.ok(ids(analyse(raw, claimed)).includes('free_mail_role'));
});

test('punycode From domain fires with unicode rendering', () => {
  const raw = base().replaceAll('harbour-books.example', 'xn--harbour-books-9we.example');
  const r = analyse(raw, claimed);
  assert.ok(ids(r).includes('punycode_domain'));
});

test('Message-ID mismatch and missing Message-ID fire', () => {
  assert.ok(ids(analyse(base().replace('<x1@harbour-books.example>', '<x1@elsewhere.example>'), claimed))
    .includes('message_id_mismatch'));
  const noId = base().split('\n').filter((l) => !l.startsWith('Message-ID')).join('\n');
  assert.ok(ids(analyse(noId, claimed)).includes('missing_message_id'));
});

test('missing Date/Subject/Received basics fire', () => {
  const r = analyse('From: a@b.example\n\nhello', {});
  for (const id of ['missing_date', 'missing_subject', 'no_received_chain']) {
    assert.ok(ids(r).includes(id), id);
  }
});

test('urgency, payment, credential language and BEC combo fire', () => {
  const r = analyse(base([], 'Urgent: wire transfer immediately, keep this confidential. Verify your account and confirm your password. Buy gift cards.'),
    claimed);
  for (const id of ['language_urgency', 'language_payment', 'language_credential', 'bec_combo']) {
    assert.ok(ids(r).includes(id), id);
  }
});

test('URL anchor mismatch, IP literal, shortener and @ trick fire', () => {
  const body = '<a href="http://198.51.100.9/x">https://harbour-books.example/login</a> ' +
    'https://bit.ly/xyz https://harbour-books.example@attacker.example/login';
  const r = analyse(base([], body), claimed);
  for (const id of ['url_anchor_mismatch', 'url_ip_literal', 'url_shortener', 'url_at_trick']) {
    assert.ok(ids(r).includes(id), id);
  }
});

test('punycode and lookalike URLs fire', () => {
  const body = 'https://xn--harbour-books-9we.example/login https://harbour-b00ks.example/login';
  const r = analyse(base([], body), claimed);
  assert.ok(ids(r).includes('url_punycode'));
  assert.ok(ids(r).includes('url_lookalike'));
});

test('executable / disguised attachment fires', () => {
  const body = 'Content-Disposition: attachment; filename="invoice.pdf.exe"';
  assert.ok(ids(analyse(base([], body), claimed)).includes('risky_attachment'));
});

/* ---------- samples & score bands ---------- */

test('all built-in samples are labelled synthetic and score in expected bands', () => {
  assert.ok(samples.length >= 4);
  const byId = {};
  for (const s of samples) {
    assert.match(s.label, /synthetic/i);
    byId[s.id] = analyse(s.raw, { claimedBrand: s.claimedBrand, claimedDomain: s.claimedDomain });
  }
  assert.equal(byId.legitimate.verdict, 'likely legitimate');
  assert.ok(byId.legitimate.score < 25, `legitimate scored ${byId.legitimate.score}`);
  assert.equal(byId.spoofed.verdict, 'likely phishing');
  assert.ok(byId.lookalike.score >= 25, `lookalike scored ${byId.lookalike.score}`);
  assert.ok(ids(byId.lookalike).includes('lookalike_domain'));
  assert.equal(byId.bec.verdict, 'likely phishing');
  assert.ok(ids(byId.bec).includes('bec_combo'));
  assert.ok(ids(byId.punycode).includes('punycode_domain'));
  for (const r of Object.values(byId)) {
    assert.ok(r.score >= 0 && r.score <= 100);
    assert.match(r.disclaimer, /not proof/i);
  }
});

test('score is capped at 100 however many signals fire', () => {
  const spoofed = samples.find((s) => s.id === 'spoofed');
  const r = analyse(spoofed.raw + '\nhttps://bit.ly/x http://198.51.100.1/y',
    { claimedBrand: spoofed.claimedBrand, claimedDomain: spoofed.claimedDomain });
  assert.ok(r.score <= 100);
});

/* ---------- optional DNS (mocked, no network) ---------- */

test('enrichWithDns uses injected resolver only and parses SPF/DMARC text', async () => {
  const calls = [];
  const mockResolver = {
    resolveTxt: async (name) => {
      calls.push(name);
      if (name.startsWith('_dmarc.')) return [['v=DMARC1; p=reject; rua=mailto:dmarc@harbour-books.example']];
      return [['v=spf1 include:_spf.harbour-books.example -all']];
    },
  };
  const result = analyse(base(), claimed);
  const enriched = await enrichWithDns(result, mockResolver);
  assert.deepEqual(calls.sort(), ['_dmarc.harbour-books.example', 'harbour-books.example']);
  assert.match(enriched.dns.spf, /v=spf1/);
  assert.match(enriched.dns.dmarc, /p=reject/);
  const untouched = await enrichWithDns(result, null);
  assert.equal(untouched.dns, null);
});

/* ---------- HTTP API (localhost only) ---------- */

test('server: health, samples, analyse, validation and 404', async (t) => {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => server.close());
  const origin = `http://127.0.0.1:${server.address().port}`;

  const health = await (await fetch(`${origin}/api/health`)).json();
  assert.equal(health.ok, true);
  assert.equal(health.dnsDefault, 'off');

  const sampleData = await (await fetch(`${origin}/api/samples`)).json();
  assert.equal(sampleData.synthetic, true);
  assert.ok(sampleData.samples.length >= 4);

  const legit = sampleData.samples.find((s) => s.id === 'legitimate');
  const analysed = await (await fetch(`${origin}/api/analyse`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ raw: legit.raw, claimedBrand: legit.claimedBrand, claimedDomain: legit.claimedDomain }),
  })).json();
  assert.equal(analysed.verdict, 'likely legitimate');
  assert.equal(analysed.dns, undefined, 'DNS must be off by default');

  const bad = await fetch(`${origin}/api/analyse`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}',
  });
  assert.equal(bad.status, 400);

  const home = await fetch(`${origin}/`);
  assert.equal(home.status, 200);
  assert.match(await home.text(), /Phishing Analyser/);

  assert.equal((await fetch(`${origin}/nope`)).status, 404);
});
