/*
  Record the motion, because a screenshot cannot show it.

  Static shots prove a restyle; they prove nothing about timing, and timing is
  the whole substance of a motion pass. This drives the real app and records
  video of the two sequences worth reviewing — the landing page's entrance and
  scroll reveals, and moving between console screens — then leaves the raw
  .webm files for ffmpeg to turn into GIFs.

    node scripts/motion.js

  Expects the API on :8000 and the built frontend previewed on :4173.
*/
const { chromium } = require('playwright');
const { mkdirSync } = require('node:fs');

const BASE = process.env.CLARA_URL || 'http://localhost:4173';
const OUT = 'shots/motion';

(async () => {
  mkdirSync(OUT, { recursive: true });

  const browser = await chromium.launch({
    executablePath: '/opt/pw-browsers/chromium',
    args: ['--no-sandbox'],
  });

  // ---------------------------------------------------------- landing page
  {
    const context = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      colorScheme: 'dark',
      recordVideo: { dir: OUT, size: { width: 1280, height: 800 } },
    });
    const page = await context.newPage();
    await page.goto(`${BASE}/welcome`, { waitUntil: 'networkidle' });

    // Sit still through the entrance sequence before touching the scroll.
    await page.waitForTimeout(2600);

    // Scroll in short beats rather than one sweep: the reveals fire on
    // intersection, and a single jump past them shows nothing animating.
    for (let i = 0; i < 12; i++) {
      await page.mouse.wheel(0, 420);
      await page.waitForTimeout(520);
    }
    await page.waitForTimeout(900);

    await context.close();
    console.log('  landing recorded');
  }

  // -------------------------------------------------------- console screens
  {
    const context = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      colorScheme: 'dark',
      recordVideo: { dir: OUT, size: { width: 1280, height: 800 } },
    });
    const page = await context.newPage();

    await page.goto(`${BASE}/login`, { waitUntil: 'networkidle' });
    await page.fill('input[type="email"]', 'analyst@clara.demo');
    await page.fill('input[type="password"]', 'clara1234');
    await page.click('button[type="submit"]');
    await page.waitForURL((u) => !u.pathname.startsWith('/login'), { timeout: 20000 });

    // The Command Center's own entrance — counters, bars, staggered findings.
    await page.waitForTimeout(2800);

    for (const href of ['/investigate', '/act', '/prove', '/']) {
      await page.click(`aside a[href="${href}"]`);
      await page.waitForTimeout(1600);
    }

    await context.close();
    console.log('  console recorded');
  }

  await browser.close();
  console.log(`\nVideos in ${OUT}/`);
})();
