// Drives the real frontend against the real backend and captures each screen.
const { chromium } = require('playwright');

(async () => {
  const browser = await chromium.launch({
    executablePath: '/opt/pw-browsers/chromium',
    args: ['--no-sandbox'],
  });
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });

  const errors = [];
  page.on('pageerror', (e) => errors.push('PAGEERROR: ' + e.message));
  page.on('console', (m) => {
    const t = m.text();
    if (m.type() === 'error' && !t.includes('ERR_TUNNEL')) errors.push('CONSOLE: ' + t);
  });
  page.on('response', (r) => {
    if (r.url().includes('/api/') && r.status() >= 500) {
      errors.push(`HTTP ${r.status()} ${r.url()}`);
    }
  });

  const shot = async (name) => {
    await page.waitForTimeout(900);
    await page.screenshot({ path: `/root/clara/shots/int-${name}.png`, fullPage: true });
    console.log('captured', name);
  };

  const base = 'http://localhost:5175';

  await page.goto(base + '/login', { waitUntil: 'networkidle' });
  await shot('01-login');

  await page.click('button[type="submit"]');
  await page.waitForURL((u) => !u.toString().includes('login'), { timeout: 15000 });
  await page.waitForTimeout(1800);
  await shot('02-command-center');

  // Ask CLARA — the reply and its citations come from the API.
  await page.click('button:has-text("Ask CLARA why")');
  await page.waitForTimeout(2600);
  await shot('03-ask-clara');
  await page.keyboard.press('Escape');
  await page.waitForTimeout(500);

  await page.click('a[href="/investigate"]');
  await page.waitForTimeout(1400);
  await page.click('button[aria-expanded="false"] >> nth=0').catch(() => {});
  await page.waitForTimeout(1400);
  await shot('04-investigate');

  await page.click('a[href="/investigate/identities"]');
  await page.waitForTimeout(1400);
  await shot('05-identities');

  await page.click('a[href="/act"]');
  await page.waitForTimeout(1400);
  await page.click('button:has-text("Simulate") >> nth=0').catch(() => {});
  await page.waitForTimeout(1600);
  await shot('06-act');

  await page.click('a[href="/prove"]');
  await page.waitForTimeout(1400);
  await shot('07-compliance');

  await page.click('a[href="/prove/audit"]');
  await page.waitForTimeout(1400);
  await shot('08-audit');

  await page.click('a[href="/settings/connections"]');
  await page.waitForTimeout(1200);
  await shot('09-connections');

  // Re-scan: the real orchestrator runs, then the app returns to the dashboard.
  await page.click('button:has-text("Re-scan all")');
  await page.waitForTimeout(1600);
  await shot('10-scanning');
  await page.waitForURL((u) => !u.toString().includes('scanning'), { timeout: 20000 });
  await page.waitForTimeout(1500);
  await shot('11-after-rescan');

  console.log(errors.length ? '\nERRORS:\n' + errors.join('\n') : '\nNo page or console errors.');
  await browser.close();
})();
