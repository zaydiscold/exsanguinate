import assert from 'node:assert/strict';
import {existsSync, readdirSync, readFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {homedir} from 'node:os';
import {join, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';

// Match the installed Playwright and Chromium lookup used by timeline_check.mjs.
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

function threadLabel(event) {
    return event ? '#' + event.key + ' ' + event.path : '';
}

async function checkTimeline(page, snapshots, kind) {
    const time = page.locator('#time tr');
    const events = page.locator('#threads tbody tr');
    const buttons = time.getByRole('button');
    const previous = page.getByRole('button', {name: 'Previous snapshot'});
    const next = page.getByRole('button', {name: 'Next snapshot'});
    const select = page.getByLabel('Follow thread');
    const status = page.getByRole('status');
    const labels = snapshots.map(row => threadLabel(row.event_thread));
    const eventCells = snapshots.map((row, index) => [
        labels[index] || '(none)', row.description ?? '', row.event_thread?.name ?? '',
        row.schedule ?? '', String(row.version),
    ]);
    assert.equal(await time.count(), snapshots.length);
    assert.equal(await events.count(), snapshots.length);
    assert.deepEqual(await buttons.allTextContents(), snapshots.map(row => String(row.snapshot)));
    assert.deepEqual(await time.locator('td').allTextContents(), snapshots.map(row => String(row.real_time_ms)));
    for (const [index, cells] of eventCells.entries()) {
        assert.deepEqual(await events.nth(index).locator('th, td').allTextContents(), cells);
    }
    assert.deepEqual(await select.locator('option').allTextContents(),
        ['All events', ...new Set(labels.filter(Boolean))]);

    async function selected(index, follow = '') {
        const row = snapshots[index];
        assert.deepEqual(await time.locator('button[aria-pressed=true]').allTextContents(), [String(row.snapshot)]);
        assert.equal(await select.inputValue(), follow);
        assert.equal(await previous.isDisabled(), index === 0);
        assert.equal(await next.isDisabled(), index === snapshots.length - 1);
        const visible = page.locator('#threads tbody tr:visible');
        assert.equal(await visible.count(), 1);
        assert.equal(await events.nth(index).isVisible(), true);
        assert.equal(await visible.getByRole('button').count(), Number(Boolean(labels[index])));
        const matches = !follow || follow === labels[index];
        assert.deepEqual(await events.locator('button[aria-pressed=true]').allTextContents(),
            matches && labels[index] ? [labels[index]] : []);
        const details = matches ? [
            labels[index] ? 'Thread ' + labels[index] : 'No event thread',
            row.description, row.event_thread?.name,
        ] : ['Thread ' + follow, 'No record at this snapshot'];
        assert.equal(await status.textContent(),
            ['Snapshot ' + row.snapshot, ...details.filter(Boolean)].join(' · '));
    }

    await selected(0);
    if (kind === 'sample') {
        const worker = labels[2];
        const main = labels[1];
        await buttons.nth(2).press('Enter');
        await selected(2);
        await events.nth(2).getByRole('button').click();
        await selected(2, worker);
        await previous.click();
        await selected(1, worker);
        await next.click();
        await selected(2, worker);
        await next.click();
        await selected(3, worker);
        await next.click();
        await selected(4, worker);
        await select.selectOption('');
        await selected(4);
        await select.selectOption(main);
        await buttons.nth(1).click();
        await selected(1, main);
        await previous.click();
        await selected(0, main);
    } else {
        const queueA = labels[1];
        const queueB = labels[2];
        await select.selectOption(queueA);
        await selected(0, queueA);
        await next.click();
        await selected(1, queueA);
        await next.click();
        await selected(2, queueA);
        await events.nth(2).getByRole('button').click();
        await selected(2, queueB);
        await next.click();
        await selected(3, queueB);
        await select.selectOption(queueA);
        await selected(3, queueA);
        await next.click();
        await selected(4, queueA);
        await events.nth(4).getByRole('button').click();
        await selected(4, labels[4]);
    }
}

const [, , work] = process.argv;
assert.ok(work && process.argv.length === 3, 'Usage: node harness/trace_timeline_check.mjs FIXTURE_DIRECTORY');
const browser = await launchChromium();
try {
    const context = await browser.newContext({offline: true, viewport: {width: 390, height: 844}});
    const page = await context.newPage();
    page.setDefaultTimeout(5000);
    const errors = [];
    const requests = [];
    page.on('pageerror', error => errors.push(error.message));
    page.on('console', message => {
        if (message.type() === 'error') errors.push(message.text());
    });
    page.on('request', request => requests.push(request.url()));
    for (const kind of ['empty', 'sample', 'nested']) {
        const {name, snapshots} = JSON.parse(readFileSync(join(work, kind + '.json'), 'utf8'));
        const url = pathToFileURL(resolve(work, kind + '.html')).href;
        await page.goto(url);
        assert.equal(await page.title(), 'Exsanguinate · Trace timeline');
        assert.equal(await page.getByRole('heading', {level: 1}).textContent(), name);
        assert.equal(await page.locator('tag, img, iframe, [onerror]').count(), 0);
        if (kind === 'empty') {
            assert.equal(await page.getByText('No snapshots recorded.', {exact: true}).isVisible(), true);
            assert.equal(await page.locator('table, script, nav').count(), 0);
        } else {
            assert.equal(await page.locator('script').count(), 1);
            await checkTimeline(page, snapshots, kind);
        }
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390);
        assert.deepEqual(requests.splice(0), [url]);
        assert.deepEqual(errors, []);
    }
    console.log('Offline Chromium matched 10 snapshot rows and 10 event rows and verified empty state, escaping and thread navigation.');
} finally {
    await browser.close();
}
