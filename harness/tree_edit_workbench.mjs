import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {existsSync, readFileSync, readdirSync} from 'node:fs';
import {homedir} from 'node:os';
import {join, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';

const [, , html, project] = process.argv;
const require = createRequire(import.meta.url);
const dirs = path => existsSync(path) ? readdirSync(path).map(name => join(path, name)) : [];
const cached = dirs(join(homedir(), '.npm/_npx')).map(dir => join(dir, 'node_modules/playwright'));
const {chromium} = require(process.env.PLAYWRIGHT_PATH || cached.find(existsSync) || 'playwright');
const shells = dirs(join(homedir(), 'Library/Caches/ms-playwright')).filter(p => p.includes('chromium_headless_shell-'));
const executablePath = process.env.HEADLESS_SHELL || shells.flatMap(dirs).map(d => join(d, 'chrome-headless-shell')).find(existsSync);
const browser = await chromium.launch({headless: true, executablePath, args: ['--disable-background-networking']});
try {
  const context = await browser.newContext({offline: true, viewport: {width: 1280, height: 800}});
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.goto(pathToFileURL(resolve(html)).href);
  assert.equal(await page.locator('#tree').getAttribute('aria-pressed'), 'true');
  const results = page.locator('#results');
  for (const label of [/^Program trees/, /^Layout/, /^Archive/, /^Staging & café/, /^Sparse/]) {
    await results.locator('summary').filter({hasText: label}).click({timeout: 3000});
  }
  await results.getByRole('button', {name: /0x1000 – 0x1002/}).click({timeout: 3000});
  assert.match(await page.locator('#text').innerText(), /Both endpoints are included/);
  await results.getByRole('button', {name: /0x1010 – 0x1013/}).click({timeout: 3000});
  assert.match(await page.locator('#text').innerText(), /Both endpoints are included/);
  const code = results.getByRole('button', {name: /Code renamed/});
  assert.equal(await code.count(), 1);
  assert.equal(await results.getByText('Code/Hot~', {exact: true}).count(), 0);
  const ready = page.waitForEvent('download', {timeout: 3000});
  await page.locator('#save').click();
  const download = await ready;
  assert.deepEqual(JSON.parse(readFileSync(await download.path(), 'utf8')),
    JSON.parse(readFileSync(project, 'utf8')));
  assert.deepEqual(errors, []);
  console.log('Offline workbench renders the edited path and both inclusive ranges');
} finally {
  await browser.close();
}
