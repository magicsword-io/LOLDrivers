import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, readdir, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';
import { parse } from 'yaml';
import { serializeJsonLd, truncateDescription } from '../src/lib/seo.mjs';

const seoFixture = { name: 'Driver <preview> & diagnostics — v2' };
const safeJson = serializeJsonLd(seoFixture);
assert.doesNotMatch(safeJson, /[<>&]/);
assert.deepEqual(JSON.parse(safeJson), seoFixture);
assert.equal(truncateDescription('two words more', 10), 'two words');
assert.equal(truncateDescription('diagnostics', 5), 'diagn');
assert.equal(truncateDescription('short', 8), 'short');

// Decode HTML entities for accurate character counting
function decodeHTML(html) {
  return html
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&apos;/g, "'");
}

const root = resolve(process.argv[2] || 'dist');
const analytics = process.argv.includes('--analytics');
const production = process.argv.includes('--production');
const ids = (await readdir('../yaml'))
  .filter((name) => name.endsWith('.yaml'))
  .map((name) => name.slice(0, -5));
const read = (path) => readFile(join(root, path), 'utf8');
const shareImage = 'https://www.loldrivers.io/social/loldrivers-card.png';
function verifySocialCard(html, path) {
  for (const tag of [
    `property="og:image" content="${shareImage}"`,
    'property="og:image:width" content="1200"',
    'property="og:image:height" content="630"',
    'name="twitter:card" content="summary_large_image"',
    `name="twitter:image" content="${shareImage}"`,
  ]) {
    assert.ok(html.includes(tag), `${path}: missing social metadata ${tag}`);
  }
  const content = (attribute, name) =>
    html.match(
      new RegExp(`<meta ${attribute}="${name}" content="([^"]*)"`),
    )?.[1];
  for (const key of ['title', 'description', 'image:alt']) {
    const og = content('property', `og:${key}`);
    assert.ok(og, `${path}: missing social ${key}`);
    assert.equal(
      content('name', `twitter:${key}`),
      og,
      `${path}: social ${key} mismatch`,
    );
  }
}
const card = await readFile(join(root, 'social/loldrivers-card.png'));
assert.equal(card.subarray(0, 8).toString('hex'), '89504e470d0a1a0a');
assert.equal(card.readUInt32BE(16), 1200, 'Share image width');
assert.equal(card.readUInt32BE(20), 630, 'Share image height');
assert.ok(card.length < 5_000_000, 'Share image exceeded 5 MB');
const search = JSON.parse(await read('data/search.json'));
assert.equal(search.length, ids.length);
assert.equal(new Set(search.map((driver) => driver.id)).size, ids.length);
assert.ok(
  (await stat(join(root, 'data/search.json'))).size < 2_000_000,
  'Search index exceeded 2 MB',
);

for (const path of [
  'index.html',
  'drivers/index.html',
  'detections/index.html',
  'tools/index.html',
  'api/index.html',
  'about/index.html',
  'search/index.html',
  '404.html',
]) {
  const html = await read(path);
  verifySocialCard(html, path);
  assert.equal(
    (html.match(/googletagmanager\.com\/gtag\/js\?id=G-33C5VXLWPQ/g) || [])
      .length,
    analytics ? 1 : 0,
    `${path}: analytics gating`,
  );
  assert.equal(
    html.includes('ASTRO REVIEW PREVIEW'),
    !production,
    `${path}: preview banner`,
  );
  assert.equal(
    html.includes('noindex,nofollow'),
    !production,
    `${path}: indexing`,
  );
  assert.ok(
    html.includes('/images/logo-dark.png') && html.includes('/images/logo.png'),
    `${path}: brand logos`,
  );
}
const home = await read('index.html');
assert.equal(
  (home.match(/aria-label="MagicSword prevention"/g) || []).length,
  1,
);
assert.ok(home.includes('utm_content=homepage_cta'));
assert.ok(
  !home.includes('KnownVulnerableSamples'),
  'Homepage embeds full raw data',
);
for (const id of ids) {
  const html = await read(`drivers/${id}/index.html`);
  verifySocialCard(html, id);
  const metadata = JSON.parse(await read(`data/drivers/${id}.json`));
  assert.deepEqual(
    Object.keys(metadata).sort(),
    ['DetectionScope', 'ResearchEvidence'],
    `${id}: unscoped metadata fields escaped the research envelope`,
  );
  assert.equal(metadata.DetectionScope, 'context-only');
  const raw = metadata.ResearchEvidence;
  assert.equal(raw.Id, id);
  assert.deepEqual(
    raw,
    JSON.parse(
      JSON.stringify(
        parse(await readFile(resolve('../yaml', `${id}.yaml`), 'utf8')),
      ),
    ),
    `${id}: website metadata diverged from source YAML`,
  );
  assert.equal(
    html.includes('ASTRO REVIEW PREVIEW'),
    !production,
    `${id}: preview banner`,
  );
  assert.equal(
    html.includes('noindex,nofollow'),
    !production,
    `${id}: indexing`,
  );
  assert.ok(
    html.includes(`https://www.loldrivers.io/drivers/${id}/`),
    `${id}: canonical`,
  );
  assert.equal(
    (html.match(/aria-label="MagicSword prevention"/g) || []).length,
    1,
    `${id}: missing/duplicate banner`,
  );
  assert.ok(
    html.includes('utm_content=driver_block_banner'),
    `${id}: campaign link`,
  );
  assert.equal(
    (html.match(/class="sample"/g) || []).length,
    raw.KnownVulnerableSamples.length,
    `${id}: sample count`,
  );
  assert.equal(
    (html.match(/googletagmanager\.com\/gtag\/js\?id=G-33C5VXLWPQ/g) || [])
      .length,
    analytics ? 1 : 0,
    `${id}: analytics gating`,
  );

  // Verify SEO title and description length limits
  const titleMatch = html.match(/<title>([^<]*)<\/title>/);
  const titleRaw = titleMatch?.[1] || '';
  const title = decodeHTML(titleRaw);
  assert.ok(
    title.length > 0 && title.length <= 60,
    `${id}: title length ${title.length} exceeds 60 chars: "${title}"`,
  );

  const descMatch = html.match(/<meta name="description" content="([^"]*)"/);
  const descriptionRaw = descMatch?.[1] || '';
  const description = decodeHTML(descriptionRaw);
  assert.ok(
    description.length > 0 && description.length <= 155,
    `${id}: description length ${description.length} exceeds 155 chars`,
  );
}
console.log(
  `Verified ${ids.length} UUID routes, all sample counts, banners, logos, search budget, and ${analytics ? 'enabled' : 'disabled'} analytics.`,
);

const sitemap = await read('sitemap.xml');
const feed = await read('index.xml');
const legacySearch = JSON.parse(await read('index.json'));
assert.equal(legacySearch.length, ids.length);
for (const id of ids) {
  assert.ok(
    sitemap.includes(`<loc>https://www.loldrivers.io/drivers/${id}/</loc>`),
  );
  assert.ok(
    feed.includes(`<guid>https://www.loldrivers.io/drivers/${id}/</guid>`),
  );
}
assert.ok(
  (await read('robots.txt')).includes(production ? 'Allow: /' : 'Disallow: /'),
);
if (production) {
  const api = JSON.parse(await read('api/drivers.json'));
  assert.deepEqual(api.map((driver) => driver.Id).sort(), ids.sort());
  // Pages retain original research metadata. The public API intentionally moves
  // that evidence outside active indicators, so verify its canonical projection.
  const canonical = await mkdtemp(join(tmpdir(), 'loldrivers-api-'));
  try {
    execFileSync(
      process.env.PYTHON || 'python3',
      [
        resolve('../bin/export-api.py'),
        '--input',
        resolve('../yaml'),
        '--output',
        join(canonical, 'api'),
      ],
      { stdio: 'inherit' },
    );
    const records = JSON.parse(
      await readFile(join(canonical, 'api/drivers.json'), 'utf8'),
    );
    const byId = new Map(records.map((driver) => [driver.Id, driver]));
    for (const driver of api) {
      assert.deepEqual(
        driver,
        byId.get(driver.Id),
        `${driver.Id}: public API diverged from canonical indicator projection`,
      );
    }
    for (const path of ['api/drivers.csv', 'drivers_table.csv']) {
      assert.equal(
        await read(path),
        await readFile(join(canonical, path), 'utf8'),
        `${path}: public API diverged from canonical indicator projection`,
      );
    }
  } finally {
    await rm(canonical, { recursive: true, force: true });
  }
  for (const path of [
    'api/drivers.csv',
    'drivers_table.csv',
    'projects.csv',
    'drivers_top_5_products.csv',
    'drivers_top_5_publishers.csv',
  ]) {
    assert.ok(
      (await stat(join(root, path))).size > 0,
      `${path}: missing download`,
    );
  }
  console.log(
    'Verified production indexing, legacy endpoints, and same-revision public API records.',
  );
}
