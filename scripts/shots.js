/*
  Screenshot every screen, in both themes, against the running stack.

  A restyle is the one kind of change unit tests cannot check: a green build
  means the classes compile, not that anything is legible. Two failure modes in
  particular only show up in a picture — a colour defined in one theme and not
  the other, and text whose contrast collapses when the ground flips — so this
  drives the real app in both and fails loudly on any console error or 5xx.

    node scripts/shots.js            # both themes into shots/
    node scripts/shots.js dark       # one theme

  Expects the API on :8000 and the built frontend previewed on :4173
  (CLARA_URL overrides).
*/
const { chromium } = require('playwright');
const { mkdirSync } = require('node:fs');

const BASE = process.env.CLARA_URL || 'http://localhost:4173';
const OUT = 'shots';
const THEMES = process.argv[2] ? [process.argv[2]] : ['dark', 'light'];

/** Public screens, reachable with a plain navigation. */
const PUBLIC = [
  { name: 'landing', path: '/welcome', full: true },
  { name: 'login', path: '/login' },
];

/*
  Signed-in screens, reached by *clicking* — never by navigating.

  The session token lives in memory by design, so a full page load signs you
  straight back out and every one of these would capture the landing page
  instead. Clicking the sidebar keeps the SPA alive, which is also how a person
  actually moves through the app.
*/
const APP = [
  { name: 'command-center', href: '/' },
  { name: 'investigate', href: '/investigate' },
  { name: 'policies', href: '/investigate/policies' },
  { name: 'identities', href: '/investigate/identities' },
  { name: 'act', href: '/act' },
  { name: 'history', href: '/act/history' },
  { name: 'compliance', href: '/prove' },
  { name: 'audit', href: '/prove/audit' },
  { name: 'connections', href: '/settings/connections' },
  { name: 'reports', href: '/prove/reports' },
  { name: 'organisation', href: '/settings' },
];

(async () => {
  mkdirSync(OUT, { recursive: true });
  const problems = [];

  const browser = await chromium.launch({
    executablePath: '/opt/pw-browsers/chromium',
    args: ['--no-sandbox'],
  });

  for (const theme of THEMES) {
    const context = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      deviceScaleFactor: 2,
      colorScheme: theme,
    });

    // The toggle writes here, so setting it up front means the first paint is
    // already in the theme under test and nothing is captured mid-swap.
    await context.addInitScript((t) => {
      try {
        localStorage.setItem('clara-theme', t);
      } catch (e) {
        /* storage blocked — the colorScheme above still applies */
      }
    }, theme);

    const page = await context.newPage();
    page.on('pageerror', (e) => problems.push(`[${theme}] pageerror: ${e.message}`));
    page.on('console', (m) => {
      // ERR_TUNNEL is the sandbox blocking the Google Fonts request, not a bug
      // in the page: the app falls back to the system stack and renders fine.
      const text = m.text();
      if (m.type() === 'error' && !text.includes('ERR_TUNNEL')) {
        problems.push(`[${theme}] console: ${text}`);
      }
    });
    page.on('response', (r) => {
      if (r.status() >= 500) problems.push(`[${theme}] ${r.status()} ${r.url()}`);
    });

    for (const screen of PUBLIC) {
      await page.goto(`${BASE}${screen.path}`, { waitUntil: 'networkidle' });
      if (screen.full) {
        // A full-page screenshot never scrolls, so anything revealed on scroll
        // is captured at opacity 0 — the landing page came out as a column of
        // empty grey blocks. Walk the page first, then return to the top.
        await page.evaluate(async () => {
          for (let y = 0; y < document.body.scrollHeight; y += 400) {
            window.scrollTo(0, y);
            await new Promise((r) => setTimeout(r, 90));
          }
          window.scrollTo(0, 0);
        });
      }
      await page.waitForTimeout(screen.full ? 1500 : 800);
      await page.screenshot({
        path: `${OUT}/${theme}-${screen.name}.png`,
        fullPage: Boolean(screen.full),
      });
      process.stdout.write(`  ${theme}/${screen.name}\n`);
    }

    // A real sign-in, because the token is never persisted anywhere to seed.
    await page.goto(`${BASE}/login`, { waitUntil: 'networkidle' });
    await page.fill('input[type="email"]', 'analyst@clara.demo');
    await page.fill('input[type="password"]', 'clara1234');
    await page.click('button[type="submit"]');
    await page.waitForURL((u) => !u.pathname.startsWith('/login'), { timeout: 20000 });
    await page.waitForTimeout(1800);

    for (const screen of APP) {
      await page.click(`aside a[href="${screen.href}"]`);
      await page.waitForTimeout(1100);
      await page.screenshot({ path: `${OUT}/${theme}-${screen.name}.png` });
      process.stdout.write(`  ${theme}/${screen.name}\n`);
    }

    await context.close();
  }

  await browser.close();

  if (problems.length) {
    console.error('\nProblems:');
    for (const p of problems) console.error('  ! ' + p);
    process.exit(1);
  }
  console.log('\nClean run — no console errors, no 5xx.');
})();
