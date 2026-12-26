const { test, expect } = require('@playwright/test');

const SECRET = '  AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY  \n';

async function createSecretViaUi(page, plaintext = SECRET) {
  await page.goto('/');
  await expect(page.locator('#create-view')).toBeVisible();
  await page.locator('#secret-input').fill(plaintext);
  await expect(page.locator('#char-counter')).toContainText('bytes / 512 KB');
  await page.locator('#btn-create').click();
  await expect(page.locator('#share-view')).toBeVisible();

  const link = (await page.locator('#share-link').textContent()).trim();
  const url = new URL(link);
  const match = url.pathname.match(/^\/v\/([0-9a-f-]{36})$/i);
  expect(match, `Unexpected share link: ${link}`).toBeTruthy();
  expect(url.hash.length).toBeGreaterThan(1);

  return { link, id: match[1], key: url.hash.slice(1) };
}

test('sender encrypts in-browser, receiver reveals and burns, replay is destroyed', async ({ browser }) => {
  const senderContext = await browser.newContext();
  const receiverContext = await browser.newContext();
  const sender = await senderContext.newPage();
  const receiver = await receiverContext.newPage();

  const { link, id } = await createSecretViaUi(sender);
  await expect(sender.locator('#share-view .alert-success')).toContainText('never transmitted across the network');

  // Crawler / link-preview metadata checks must NOT burn the secret
  const metaRes = await receiver.request.get(`/api/v1/secret/${id}/meta`);
  expect(metaRes.status()).toBe(200);
  expect((await metaRes.json()).data.exists).toBe(true);

  await receiver.goto(link);
  await expect(receiver.locator('#reveal-confirm-view')).toBeVisible();
  await expect(receiver.locator('#expiry-countdown')).toContainText('Auto-expires in');

  // #key is scrubbed from the address bar immediately (RFC 3986 anchor isolation)
  await expect(receiver).toHaveURL(new RegExp(`/v/${id}$`));
  expect(new URL(receiver.url()).hash).toBe('');

  await receiver.locator('#btn-reveal').click();
  await expect(receiver.locator('#revealed-view')).toBeVisible();
  expect(await receiver.locator('#secret-content').textContent()).toBe(SECRET);
  await expect(receiver.locator('#revealed-view .alert-success')).toContainText('Secret Successfully Burned');
  expect(new URL(receiver.url()).pathname).toBe('/');

  // Direct replay against the API is rejected
  const replay = await receiver.request.post(`/api/v1/secret/${id}/burn`);
  expect(replay.status()).toBe(404);

  // Re-opening the burned link shows the destroyed state
  await receiver.goto(link);
  await expect(receiver.locator('#burned-view')).toBeVisible();
  await expect(receiver.locator('#burned-view')).toContainText('404: Secret Destroyed');

  await senderContext.close();
  await receiverContext.close();
});

test('missing or corrupted #key is rejected locally and never burns the secret', async ({ page, browser }) => {
  const senderContext = await browser.newContext();
  const sender = await senderContext.newPage();
  const { link, id } = await createSecretViaUi(sender, '  key-intact-secret  ');
  const url = new URL(link);

  // Missing fragment
  await page.goto(`${url.origin}/v/${id}`);
  await expect(page.locator('#invalid-key-view')).toBeVisible();
  await expect(page.locator('#invalid-key-view')).toContainText('NOT burned');

  // Truncated key
  await page.goto(`${url.origin}/v/${id}#${url.hash.slice(1, 12)}`);
  await expect(page.locator('#invalid-key-view')).toBeVisible();

  // Secret is still alive and revealable with the complete link
  await page.goto(link);
  await expect(page.locator('#reveal-confirm-view')).toBeVisible();
  await page.locator('#btn-reveal').click();
  await expect(page.locator('#revealed-view')).toBeVisible();
  expect(await page.locator('#secret-content').textContent()).toBe('  key-intact-secret  ');

  await senderContext.close();
});

test('multi-line unicode secret round-trips byte-exact and is rendered as plain text', async ({ page, browser }) => {
  const plaintext = '  🔐 line1\nline2\t— "quotes" & <b>not-html</b>\n  trailing  ';

  const senderContext = await browser.newContext();
  const sender = await senderContext.newPage();
  const { link } = await createSecretViaUi(sender, plaintext);

  await page.goto(link);
  await expect(page.locator('#reveal-confirm-view')).toBeVisible();
  await page.locator('#btn-reveal').click();
  await expect(page.locator('#revealed-view')).toBeVisible();

  expect(await page.locator('#secret-content').textContent()).toBe(plaintext);
  // Strictly textContent rendering (no HTML injection inside the secret box)
  expect(await page.locator('#secret-content b').count()).toBe(0);

  await senderContext.close();
});
