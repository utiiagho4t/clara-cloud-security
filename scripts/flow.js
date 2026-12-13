// Drives the S1 journey end to end and captures a screenshot at each step.
const { chromium } = require('playwright');

(async () => {
  const browser = await chromium.launch({
    executablePath: '/opt/pw-browsers/chromium',
    args: ['--no-sandbox'],
  });
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });

  const errors = [];
  page.on('pageerror', (e) => errors.push('PAGEERROR: ' + e.message));
  page.on('console', (m) => { if (m.type() === 'error') errors.push('CONSOLE: ' + m.text()); });

  const shot = async (name) => {
    await page.waitForTimeout(700);
    await page.screenshot({ path: `/root/clara/shots/${name}.png`, fullPage: true });
    console.log('captured', name);
  };

  const base = 'http://localhost:4173';

  // 1 — sign in
  await page.goto(base + '/login', { waitUntil: 'networkidle' });
  await shot('01-login');

  // 2 — first-run branch: connect a cloud account
  await page.click('button[type="submit"]');
  await page.waitForURL('**/connect', { timeout: 5000 });
  await shot('02-connect-empty');

  // open the AWS form, add the account
  await page.click('button:has-text("Amazon Web Services")');
  await page.waitForTimeout(400);
  await shot('03-connect-form');
  await page.click('button:has-text("Add account")');
  await page.waitForTimeout(500);

  // add Azure too
  await page.click('button:has-text("Microsoft Azure")');
  await page.waitForTimeout(350);
  await page.click('button:has-text("Add account")');
  await page.waitForTimeout(500);
  await shot('04-connect-two');

  // 3 — scanning
  await page.click('button:has-text("Run first scan")');
  await page.waitForURL('**/scanning', { timeout: 5000 });
  await page.waitForTimeout(2600);
  await shot('05-scanning');

  // wait for completion, then the auto-advance to the Command Center
  await page.waitForURL((u) => !u.toString().includes('scanning'), { timeout: 15000 });
  await page.waitForTimeout(1400);
  await shot('06-command-center');

  // 4 — Ask CLARA, the persistent surface
  await page.click('button:has-text("Ask CLARA why")');
  await page.waitForTimeout(1600);
  await shot('07-ask-clara');
  await page.keyboard.press('Escape');
  await page.waitForTimeout(500);

  // 5 — Investigate
  await page.click('a[href="/investigate"]');
  await page.waitForTimeout(800);
  await page.click('button[aria-expanded="false"] >> nth=0').catch(() => {});
  await page.waitForTimeout(600);
  await shot('08-investigate');

  // 6 — Connections settings
  await page.click('a[href="/settings/connections"]');
  await page.waitForTimeout(800);
  await shot('09-connections');

  console.log(errors.length ? '\nERRORS:\n' + errors.join('\n') : '\nNo console or page errors.');
  await browser.close();
})();
