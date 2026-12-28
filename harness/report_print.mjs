import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {homedir, tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';

// Match the installed Playwright and Chromium lookup used by trace_timeline_check.mjs.
const require = createRequire(import.meta.url);
function playwright() {
    if (process.env.PLAYWRIGHT_PATH) return require(process.env.PLAYWRIGHT_PATH);
    try {
        return require('playwright');
    } catch (error) {
        if (error.code !== 'MODULE_NOT_FOUND') throw error;
        const cache = join(homedir(), '.npm', '_npx');
        const cached = existsSync(cache) && readdirSync(cache)
            .map(dir => join(cache, dir, 'node_modules', 'playwright')).find(existsSync);
        if (cached) return require(cached);
        throw error;
    }
}

async function launchChromium() {
    const {chromium} = playwright();
    const options = {
        headless: true,
        executablePath: process.env.HEADLESS_SHELL,
        args: ['--disable-background-networking'],
    };
    try {
        return await chromium.launch(options);
    } catch (error) {
        if (options.executablePath || !error.message.includes("Executable doesn't exist")) throw error;
        const cache = process.env.PLAYWRIGHT_BROWSERS_PATH ||
            (process.platform === 'darwin' ? join(homedir(), 'Library', 'Caches', 'ms-playwright') :
                join(process.env.XDG_CACHE_HOME || join(homedir(), '.cache'), 'ms-playwright'));
        if (!existsSync(cache)) throw error;
        const shell = readdirSync(cache).filter(dir => /^chromium_headless_shell-\d+$/.test(dir))
            .sort((a, b) => b.localeCompare(a, undefined, {numeric: true}))
            .flatMap(dir => {
                const path = join(cache, dir);
                return readdirSync(path).map(child => join(path, child, 'chrome-headless-shell'));
            }).find(existsSync);
        if (!shell) throw error;
        return chromium.launch({...options, executablePath: shell});
    }
}

const [, , binary] = process.argv;
assert.ok(binary && process.argv.length === 3, 'Usage: node harness/report_print.mjs EXSANGUINATE');
const name = 'α </title><img src="https://example.invalid/art"> & "notes"';
const fields = ['text', 'address', 'type'];
const comments = Array.from({length: 72}, (_, i) => ({
    address: '0x' + (16 + i).toString(16),
    text: i ? 'Example ' + i : name + "\n<em>second line</em> 'quoted'",
    type: i ? 'EOL' : null,
}));

async function check(page, work, empty) {
    const project = join(work, 'project.json');
    const output = join(work, empty ? 'empty.html' : 'comments.html');
    const range = empty ? ['--range', '0', 'f'] : [];
    const html = execFileSync(resolve(binary), [
        'report', project, 'comments', '--fields', fields.join(','), '--format', 'html', ...range,
    ], {cwd: work, timeout: 15000});
    writeFileSync(output, html);
    await page.emulateMedia({media: 'screen'});
    await page.goto(pathToFileURL(output).href);
    assert.equal(await page.title(), 'Comments report · ' + name);
    assert.equal(await page.getByRole('heading', {level: 1}).textContent(), await page.title());
    assert.equal(await page.locator('img, em, script, iframe, [src], [href]').count(), 0);
    assert.deepEqual(await page.getByRole('columnheader').allTextContents(), fields);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390);
    assert.equal(await page.getByText('No matching records.', {exact: true}).isVisible(), empty);
    const rows = page.locator('tbody tr');
    assert.equal(await rows.count(), empty ? 0 : comments.length);
    if (!empty) {
        assert.deepEqual(await rows.first().locator('td').allTextContents(), [comments[0].text, '0x10', 'null']);
        assert.equal(await rows.first().locator('i.null').textContent(), 'null');
    }

    await page.emulateMedia({media: 'print'});
    const styles = await page.evaluate(() => {
        const style = selector => getComputedStyle(document.querySelector(selector));
        return [matchMedia('print').matches, style('thead').display, style('table').tableLayout,
            style('[role=region]').overflowX, style('header').backgroundColor, style('header').color];
    });
    assert.deepEqual(styles, [true, 'table-header-group', 'fixed', 'visible', 'rgb(255, 255, 255)', 'rgb(0, 0, 0)']);
    assert.deepEqual(await page.getByRole('columnheader').allTextContents(), fields);
    assert.equal(await page.getByText('No matching records.', {exact: true}).isVisible(), empty);
    const pdf = await page.pdf({preferCSSPageSize: true, printBackground: true});
    assert.ok(Buffer.isBuffer(pdf) && pdf.length > 1024);
    const data = pdf.toString('latin1');
    assert.match(data, /^%PDF-/);
    assert.match(data, /%%EOF\s*$/);
    const pages = data.match(/\/Type\s*\/Page\b/g) ?? [];
    assert.ok(empty ? pages.length === 1 : pages.length > 1, 'Unexpected PDF pagination');
    const box = data.match(/\/MediaBox\s*\[0 0 ([\d.]+) ([\d.]+)\]/);
    assert.ok(box && Number(box[1]) > Number(box[2]), 'Expected landscape PDF');
}

const work = mkdtempSync(join(tmpdir(), 'exsanguinate-print-'));
let browser;
try {
    writeFileSync(join(work, 'project.json'), JSON.stringify({
        bloodwork_project: 1, name, functions: [], strings: [], comments,
    }));
    browser = await launchChromium();
    const context = await browser.newContext({offline: true, serviceWorkers: 'block', viewport: {width: 390, height: 844}});
    const page = await context.newPage();
    page.setDefaultTimeout(5000);
    const requests = [];
    const errors = [];
    page.on('request', request => requests.push(request.url()));
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', msg => { if (msg.type() === 'error') errors.push(msg.text()); });
    await check(page, work, false);
    await check(page, work, true);
    assert.deepEqual(requests, ['comments.html', 'empty.html'].map(file => pathToFileURL(join(work, file)).href));
    assert.deepEqual(errors, []);
    console.log('Offline Chromium verified escaped comments, column order, empty state and landscape PDF pagination.');
} finally {
    try { await browser?.close(); } finally { rmSync(work, {recursive: true, force: true}); }
}
