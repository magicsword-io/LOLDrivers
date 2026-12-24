import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';
import type { DriverSummary } from '../src/lib/drivers';
const catalog: DriverSummary[] = JSON.parse(
  readFileSync('dist/data/search.json', 'utf8'),
);
const production = process.env.TEST_PRODUCTION === 'true';
test.beforeEach(async ({ context }) => {
  // Exercise production markup without sending QA traffic to the real property.
  await context.route(
    /https:\/\/(www\.)?(googletagmanager|google-analytics)\.com\//,
    (route) => route.abort(),
  );
});
const total = catalog.length;
const malicious = catalog.filter(
  (driver) => driver.category === 'malicious',
).length;
const unknown = catalog.filter((driver) => driver.unknown > 0).length;

const dell = 'bb808089-5857-4df2-8998-753a7106cb44';
const secondSample =
  '71fe5af0f1564dc187eea8d59c0fbc897712afa07d18316d2080330ba17cf009';

test('searches non-first sample hashes, persists URL state, and opens the matching sample', async ({
  page,
}) => {
  const requests: string[] = [];
  page.on('request', (request) => requests.push(request.url()));
  await page.goto('/');
  await page.getByRole('searchbox').fill(secondSample.toUpperCase());
  await expect(page.locator('#result-count')).toHaveText(
    `1 of ${total} driver entries`,
  );
  await expect(page.locator('#rows .filename')).toHaveText('DBUtilDrv2.sys');
  await page.reload();
  await expect(page.getByRole('searchbox')).toHaveValue(
    secondSample.toUpperCase(),
  );
  await expect(page.locator('#rows .filename')).toHaveCount(1);
  expect(requests.some((url) => url.includes('/api/drivers.json'))).toBe(false);
  expect(
    requests.some(
      (url) =>
        url.includes('google-analytics.com') ||
        url.includes('googletagmanager.com'),
    ),
  ).toBe(production);
  await page.locator('#rows .filename').click();
  await expect(page).toHaveURL(new RegExp(`/drivers/${dell}/`));
  await expect(page.locator('#sample-2')).toHaveAttribute('open', '');
  await expect(page.locator('.ms-promotion')).toContainText(
    'Block DBUtilDrv2.sys across your endpoints',
  );
});

test('filters, pagination, unknown evidence, and empty results', async ({
  page,
}) => {
  await page.goto('/');
  await expect(page.locator('#next')).toBeEnabled();
  await page.locator('#next').click();
  await expect(page.locator('#page-label')).toContainText('13–24');
  await page.getByRole('button', { name: `Malicious ${malicious}` }).click();
  await expect(page.locator('#result-count')).toHaveText(
    `${malicious} of ${total} driver entries`,
  );
  await page.getByRole('button', { name: `All drivers ${total}` }).click();
  await page.locator('#hvci').selectOption('unknown');
  await expect(page.locator('#result-count')).toHaveText(
    `${unknown} of ${total} driver entries`,
  );
  await page.getByRole('searchbox').fill('no-such-driver-test-value');
  await expect(page.locator('#rows')).toContainText('No matching drivers');
  await expect(page.locator('#next')).toBeDisabled();
});

test('groups a shared filename without merging classifications or filter results', async ({
  page,
}) => {
  // Taken from the catalog, because records can move to the other category.
  const named = (name: string) =>
    catalog.filter((d) => d.name.toLowerCase() === name.toLowerCase());
  const name = catalog.find(
    (d) => new Set(named(d.name).map((n) => n.category)).size === 2,
  )?.name;
  expect(name, 'a filename listed in both categories').toBeDefined();
  const shared = named(name!);
  await page.goto(`/search/?q=${encodeURIComponent(name!)}`);
  const group = page.locator('#rows .driver-label-group').filter({
    has: page.locator('summary', { hasText: name! }),
  });
  await expect(group).toHaveCount(1);
  await group.locator('summary').focus();
  await page.keyboard.press('Enter');
  await expect(group).toHaveAttribute('open', '');
  await expect(group.locator('a')).toHaveCount(shared.length);
  await expect(group).toContainText('Malicious');
  await expect(group).toContainText('Vulnerable');
  for (const driver of shared) {
    await expect(
      group.locator(`a[href="/drivers/${driver.id}/"]`),
    ).toBeVisible();
    await expect(group).toContainText(`ID ${driver.id.slice(0, 8)}`);
  }

  await page.getByRole('button', { name: `Malicious ${malicious}` }).click();
  for (const driver of shared) {
    await expect(
      page.locator(`#rows a[href="/drivers/${driver.id}/"]`),
    ).toHaveCount(driver.category === 'malicious' ? 1 : 0);
  }
});

test('keeps each UUID and sample link for an exact hash shared by two records', async ({
  page,
}) => {
  const hash =
    '0d3790af5f8e5c945410929e31d06144a471ac82f828afe89a4758a5bbeb7f9f';
  await page.goto(`/search/?q=${hash}`);
  const group = page.locator('#rows .driver-label-group');
  await expect(group).toHaveCount(1);
  await expect(group).toHaveAttribute('open', '');
  await expect(group.locator('summary')).toHaveText('cpuz.sys · 2 entries');
  await expect(page.locator('#result-count')).toHaveText(
    `2 of ${total} driver entries`,
  );
  for (const id of [
    '0f59ce3b-20ac-41ba-8010-2abc74827eb8',
    '16d8962b-cf96-432f-8a43-d41f06828f56',
  ]) {
    const link = group.locator(
      `a[href="/drivers/${id}/?hash=${hash}#samples"]`,
    );
    await expect(link).toBeVisible();
  }
  await group.locator('a').first().click();
  await expect(
    page.locator(`details[data-hashes*="${hash}"][open]`),
  ).toBeVisible();
});

test('search failure is recoverable', async ({ page }) => {
  await page.route('**/data/search.json', (route) => route.abort());
  await page.goto('/');
  await expect(page.locator('#search-error')).toBeVisible();
  await page.unroute('**/data/search.json');
  await page.getByRole('button', { name: 'Retry', exact: true }).click();
  await expect(page.locator('#result-count')).toHaveText(
    `${total} of ${total} driver entries`,
  );
  await expect(page.locator('#search-error')).toBeHidden();
});

test('loads metadata only on request and retains theme across navigation', async ({
  page,
}) => {
  const metadataRequests: string[] = [];
  page.on('request', (request) => {
    if (request.url().includes('/data/drivers/'))
      metadataRequests.push(request.url());
  });
  await page.goto(`/drivers/${dell}/`);
  expect(metadataRequests).toHaveLength(0);
  await page.getByRole('button', { name: 'Switch to light theme' }).click();
  await expect(page.locator('.lol-logo-light')).toBeVisible();
  await expect(page.locator('.ms-logo-light')).toBeVisible();
  const metadataResponse = page.waitForResponse((response) =>
    response.url().includes(`/data/drivers/${dell}.json`),
  );
  await page
    .getByRole('button', { name: 'Load full sample metadata' })
    .first()
    .click();
  await expect(page.locator('#metadata-0')).toContainText('SHA256');
  await expect(page.locator('#metadata-0')).toContainText('context-only');
  const downloaded = await (await metadataResponse).json();
  expect(downloaded.DetectionScope).toBe('context-only');
  expect(downloaded).not.toHaveProperty('KnownVulnerableSamples');
  expect(downloaded.ResearchEvidence.Id).toBe(dell);
  expect(metadataRequests).toHaveLength(1);
  await page
    .getByRole('link', { name: 'LOLDrivers home', exact: true })
    .click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
  await page.reload();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
});

test('renders the catalog without JavaScript', async ({ browser, baseURL }) => {
  const context = await browser.newContext({
    javaScriptEnabled: false,
    baseURL,
  });
  const page = await context.newPage();
  await page.goto('/');
  await expect(page.locator('#rows tr')).toHaveCount(12);
  await expect(page.locator('.ms-promotion')).toBeVisible();
  await expect(page.locator('.research h2').first()).toHaveText(
    catalog[0].name,
  );
  await expect(page.locator('.research a').first()).toHaveAttribute(
    'href',
    `/drivers/${catalog[0].id}/`,
  );
  await expect(
    page.getByRole('button', { name: 'Next recent driver' }),
  ).toBeHidden();
  await page.goto('/drivers/');
  await expect(
    page.locator('.driver-directory a[href^="/drivers/"]'),
  ).toHaveCount(total);
  const shared = page.locator('.driver-directory summary').filter({
    hasText: /cpuz\.sys/i,
  });
  await expect(shared).toHaveCount(1);
  await shared.click();
  await expect(
    page.locator(
      '.driver-directory a[href="/drivers/16d8962b-cf96-432f-8a43-d41f06828f56/"]',
    ),
  ).toBeVisible();
  await context.close();
});

for (const width of [390, 1440]) {
  test(`browses the five newest drivers with stable layout at ${width}px`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 1000 });
    await page.goto('/');
    const carousel = page.getByRole('region', {
      name: 'Recently added drivers',
    });
    const next = carousel.getByRole('button', { name: 'Next recent driver' });
    const previous = carousel.getByRole('button', {
      name: 'Previous recent driver',
    });
    const height = (await carousel.boundingBox())!.height;
    for (let i = 0; i < 5; i++) {
      await expect(carousel.getByRole('heading')).toHaveText(catalog[i].name);
      await expect(
        carousel.getByRole('link', { name: 'Examine driver' }),
      ).toHaveAttribute('href', `/drivers/${catalog[i].id}/`);
      await expect(carousel.locator('[data-recent-position]')).toHaveText(
        `${i + 1} / 5`,
      );
      expect((await carousel.boundingBox())!.height).toBe(height);
      await next.click();
    }
    await expect(carousel.getByRole('heading')).toHaveText(catalog[0].name);
    await previous.focus();
    await page.keyboard.press('Enter');
    await expect(carousel.getByRole('heading')).toHaveText(catalog[4].name);
    await expect(previous).toBeFocused();
    await expect(carousel.getByRole('status')).toContainText(catalog[4].name);
    await carousel.getByRole('link', { name: 'Examine driver' }).click();
    await expect(page).toHaveURL(new RegExp(`/drivers/${catalog[4].id}/`));
  });

  test(`renders brand, sponsor, and resources at ${width}px`, async ({
    page,
  }, testInfo) => {
    await page.setViewportSize({ width, height: 1000 });
    await page.emulateMedia({ reducedMotion: 'reduce' });
    const errors: string[] = [];
    page.on('pageerror', (error) => errors.push(error.message));
    for (const path of [
      '/',
      `/drivers/${dell}/`,
      '/detections/',
      '/tools/',
      '/api/',
      '/about/',
    ]) {
      await page.goto(path);
      await expect(page.locator('.lol-logo-dark')).toBeVisible();
      await expect(
        page.getByRole('link', { name: 'LOLDrivers on GitHub' }),
      ).toBeVisible();
      expect(
        await page
          .locator('.lol-logo-dark')
          .evaluate(
            (image: HTMLImageElement) =>
              image.complete && image.naturalWidth > 0,
          ),
      ).toBe(true);
      expect(
        await page.evaluate(() => document.documentElement.scrollWidth),
      ).toBe(width);
      if (path === '/' || path.startsWith('/drivers/')) {
        await expect(page.locator('.ms-promotion')).toHaveCount(1);
        await expect(page.locator('.ms-promotion')).toBeVisible();
        const name = path === '/' ? 'homepage' : 'driver';
        await page.screenshot({
          path: testInfo.outputPath(`${name}-${width}.png`),
          fullPage: true,
        });
      }
    }
    expect(errors).toEqual([]);
  });
}

test('copies exact hashes with icon feedback and recovers from clipboard denial', async ({
  page,
  context,
}) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  await page.goto(`/drivers/${dell}/`);
  const copy = page.locator('[data-copy]').first();
  const value = await copy.getAttribute('data-copy');
  await copy.click();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(value);
  await expect(copy.locator('.copied-icon')).toBeVisible();
  await expect(page.locator('#copy-feedback')).toHaveText(
    'Hash copied to clipboard.',
  );
  await expect(copy.locator('.copy-icon')).toBeVisible({ timeout: 3000 });

  await page.evaluate(() => {
    Object.defineProperty(navigator.clipboard, 'writeText', {
      configurable: true,
      value: () => Promise.reject(new Error('Clipboard permission denied')),
    });
  });
  await copy.click();
  await expect(page.locator('#copy-feedback')).toBeVisible();
  await expect(page.locator('#copy-feedback')).toContainText(
    'Select and copy the displayed hash',
  );
  await expect(copy.locator('.copy-icon')).toBeVisible();
  await page.evaluate(() =>
    Reflect.deleteProperty(navigator.clipboard, 'writeText'),
  );
  await copy.click();
  await expect(copy.locator('.copied-icon')).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(value);
});

test('production mode, public downloads, and discovery endpoints', async ({
  page,
  request,
}) => {
  await page.goto('/');
  await expect(
    page.getByText('ASTRO REVIEW PREVIEW', { exact: true }),
  ).toHaveCount(production ? 0 : 1);
  await expect(page.locator('meta[name="robots"]')).toHaveCount(
    production ? 0 : 1,
  );
  await expect(page.locator('link[rel="canonical"]')).toHaveAttribute(
    'href',
    'https://www.loldrivers.io/',
  );
  for (const path of [
    '/sitemap.xml',
    '/index.xml',
    '/drivers/index.xml',
    '/about/index.xml',
    '/tags/index.xml',
    '/categories/index.xml',
    '/index.json',
    '/robots.txt',
    '/projects.csv',
    '/drivers_top_5_products.csv',
    '/drivers_top_5_publishers.csv',
  ]) {
    expect((await request.get(path)).status(), path).toBe(200);
  }
  if (production) {
    const api = await request.get('/api/drivers.json');
    expect(api.status()).toBe(200);
    const entries = await api.json();
    expect(entries).toHaveLength(total);
    expect(
      entries.find((entry: { Id: string }) => entry.Id === dell)
        .KnownVulnerableSamples[1].SHA256,
    ).toBe(secondSample);
    for (const path of ['/api/drivers.csv', '/drivers_table.csv']) {
      const response = await request.get(path);
      expect(response.status()).toBe(200);
      expect(await response.text()).toContain(dell);
    }
    expect(await (await request.get('/robots.txt')).text()).toContain(
      'Allow: /',
    );
  }
});
