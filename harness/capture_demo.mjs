// From the repository root, after running harness/showcase.py:
// node harness/capture_demo.mjs [build directory] [asset directory]
import assert from 'node:assert/strict';
import {existsSync, readdirSync} from 'node:fs';
import {mkdir, stat} from 'node:fs/promises';
import {createRequire} from 'node:module';
import {homedir} from 'node:os';
import {join, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';

const [, , build = 'build', output = 'docs/assets'] = process.argv;
const require = createRequire(import.meta.url);
const directories = path => existsSync(path) ? readdirSync(path, {withFileTypes: true})
  .filter(entry => entry.isDirectory()).map(entry => join(path, entry.name)) : [];
const cached = directories(join(homedir(), '.npm', '_npx'))
  .map(path => join(path, 'node_modules', 'playwright'));
let playwright = process.env.PLAYWRIGHT_PATH;
if (!playwright) {
  try {
    playwright = require.resolve('playwright');
  } catch (error) {
    if (error.code !== 'MODULE_NOT_FOUND') throw error;
    playwright = cached.find(existsSync);
  }
}
assert(playwright, 'Install Playwright locally or set PLAYWRIGHT_PATH.');
const {chromium} = require(playwright);
const browserCache = process.env.PLAYWRIGHT_BROWSERS_PATH;
const macCache = browserCache === '0' ? '' : browserCache || join(homedir(), 'Library', 'Caches', 'ms-playwright');
const executablePath = process.env.HEADLESS_SHELL || (process.platform === 'darwin' && macCache ? directories(macCache)
  .filter(path => path.includes('chromium_headless_shell-'))
  .flatMap(directories).map(path => join(path, 'chrome-headless-shell')).find(existsSync) : undefined);

const browser = await chromium.launch({headless: true, executablePath, args: ['--disable-background-networking']});
const errors = [];
try {
  const context = await browser.newContext({
    offline: true,
    serviceWorkers: 'block',
    viewport: {width: 1040, height: 930},
    deviceScaleFactor: 2,
    colorScheme: 'light',
  });
  await context.route(/^(?:https?|wss?):/i, route => {
    errors.push(`Unexpected network request to ${route.request().url()}`);
    return route.abort();
  });
  const page = await context.newPage();
  page.setDefaultTimeout(4000);
  page.on('pageerror', error => errors.push(error.message));
  page.on('console', message => {
    if (message.type() === 'error') errors.push(message.text());
  });
  const open = file => page.goto(pathToFileURL(resolve(build, file)).href);
  const element = selector => page.locator(selector);
  const inner = selector => element(selector).innerText();
  await mkdir(output, {recursive: true});

  async function assertInView(selector, container) {
    const fits = await element(selector).evaluateAll((nodes, parent) => {
      const frame = document.querySelector(parent).getBoundingClientRect();
      return nodes.length > 0 && nodes.every(node => {
        const rect = node.getBoundingClientRect();
        return rect.top >= frame.top && rect.bottom <= frame.bottom && rect.bottom <= window.innerHeight;
      });
    }, container);
    assert(fits, `${selector} is clipped in ${container}`);
  }

  async function save(name) {
    await page.mouse.move(0, 0);
    await page.evaluate(() => document.fonts.ready.then(() => true));
    assert.deepEqual(errors, []);
    assert.doesNotMatch(await inner('body'), /(?:file:\/\/|\/(?:Users|home|Volumes)\/|[A-Z]:\\Users\\)/i);
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), 'Page overflows horizontally');
    const path = join(output, name);
    await page.screenshot({path, animations: 'disabled', caret: 'hide'});
    const {size} = await stat(path);
    assert(size < 500_000, `${name} is ${size} bytes`);
    console.log(`${path} (${size} bytes)`);
  }

  await open('workbench.html');
  await element('#functions').click();
  await element('#results button').filter({hasText: /^_gcd\s/}).click();
  assert.match(await inner('#title'), /^_gcd\s/);
  assert.match(await inner('#text'), /Decompiled C.*Blood decompiler/);
  await element('#asm').click();
  const instructionCount = await element('#listing button').count();
  assert(instructionCount > 1);
  await element('#flow').click();
  const blockCount = await element('#graph article').count();
  assert(blockCount > 1);
  assert(await element('#graph canvas').evaluate(canvas =>
    canvas.getContext('2d').getImageData(0, 0, canvas.width, canvas.height).data.some(value => value)));
  assert.match(await inner('#refs'), /call\s*→/);
  await assertInView('#graph article', '#graph');
  console.log(`GCD: ${instructionCount} listed instructions, ${(await inner('#graph > p')).trim()}, incoming call visible`);
  await save('workbench.png');

  await page.setViewportSize({width: 1040, height: 920});
  await open('compare.html');
  await element('#results button').filter({hasText: /_gcd\s*→\s*greatest_common_divisor/}).click();
  await element('#tabs button[data-tab="annotations"]').click();
  assert.match(await inner('#evidence'), /Euclidean algorithm/);
  assert.match(await inner('#evidence'), /Check the loop exit/);
  assert.equal(await element('#evidence .after.diff').count(), 2);
  await element('#review').click();
  await element('#accept').click();
  assert.equal(await inner('#decisionLabel'), 'Match accepted');
  const saving = page.waitForEvent('download');
  await element('#saveDecisions').click();
  const decisions = await saving;
  assert.equal(await decisions.failure(), null);
  assert.doesNotMatch(await inner('#decisionCounts'), /Unsaved/);
  await assertInView('#evidence .after.diff', '#details');
  console.log(`Comparison: ${await inner('#stats')}, ${await inner('#decisionCounts')}, two highlighted additions`);
  await save('compare.png');
} finally {
  await browser.close();
}
