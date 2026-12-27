import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync, mkdtempSync, readdirSync, rmSync, writeFileSync} from 'node:fs';
import {createRequire} from 'node:module';
import {homedir, tmpdir} from 'node:os';
import {join, resolve} from 'node:path';
import {pathToFileURL} from 'node:url';

const [, , executable] = process.argv;
assert.ok(executable && process.argv.length === 3, 'Usage: node harness/timeline_check.mjs BINARY');
const binary = resolve(executable);
const work = mkdtempSync(join(tmpdir(), 'exsanguinate-timeline-'));

const main = {snapshot: 0, thread: 'main', label: 'Scoops batter', file: 'toy/muffins.blood', line: 4};
const worker = 'oven & café <timer>';
const special = {
    snapshot: 0,
    thread: worker,
    label: '</script><img src="https://example.invalid/never" onerror="window.timelineInjected = true"> &lt; " \' 😀',
    file: 'file:///never-opened/<recipe>&"\'.blood',
    line: 12,
};
const events = [
    main,
    special,
    {...main, snapshot: 7, label: 'Moves tray', line: 9},
    {...special, snapshot: 42, label: 'Rings bell', line: 2147483647},
    {...main, snapshot: 42, label: 'Lets muffins cool', line: 20},
    {...main, snapshot: '__U64_MAX__', label: 'Serves muffins', line: 21},
];
const toyJSON = JSON.stringify(events).replace('"__U64_MAX__"', '18446744073709551615');

function invoke(args) {
    const result = spawnSync(binary, args, {encoding: 'utf8', timeout: 10000, maxBuffer: 8 * 1024 * 1024});
    assert.ifError(result.error);
    assert.equal(result.signal, null);
    return result;
}

function run(contents) {
    const path = join(work, 'events.json');
    writeFileSync(path, contents);
    return invoke(['timeline', path]);
}

function refuse(result, diagnostic) {
    assert.ok(result.status > 0, result.stderr);
    assert.equal(result.stdout, '');
    assert.match(result.stderr, diagnostic);
}

function checkValidation() {
    refuse(invoke(['timeline']), /usage: exsanguinate timeline EVENTS\.json/);
    refuse(invoke(['timeline', 'a', 'b']), /usage/);
    refuse(invoke(['timeline', work]), /regular file/);
    refuse(invoke(['timeline', join(work, 'missing.json')]), /exsanguinate timeline:/);
    for (const contents of ['[]', '{}', 'null']) {
        refuse(run(contents), /array of 1 to 4096/);
    }
    for (const contents of ['[', toyJSON + ' []', '[[][]]', '[{"thread":"\\ud800"}]',
        Buffer.from([0x5b, 0x22, 0xff, 0x22, 0x5d])]) {
        refuse(run(contents), /invalid event JSON/);
    }
    const {line, ...noLine} = main;
    for (const row of [null, noLine, {...main, extra: 1}, {...main, thread: ''}, {...main, thread: 'é'.repeat(65)},
        {...main, label: ' '}, {...main, label: 'x'.repeat(513)}, {...main, file: 'x'.repeat(513)},
        {...main, file: 'bad\nfile'}, {...main, file: 'bad\u0000file'}, {...main, file: 'bad\u007ffile'},
        {...main, line: 0}, {...main, line: -1}, {...main, line: 2147483648},
        {...main, line: '4'}, {...main, line: 1.25}, {...main, snapshot: -1}, {...main, snapshot: '2'}]) {
        refuse(run(JSON.stringify([{...main, thread: 'first'}, row])), /invalid row 2/);
    }
    const one = JSON.stringify(main);
    for (const snapshot of ['-0', '1.0', '1e0', '18446744073709551616']) {
        refuse(run('[' + one.replace('"snapshot":0', '"snapshot":' + snapshot) + ']'), /invalid row 1/);
    }
    refuse(run('[' + one.replace('"file":', '"label":') + ']'), /invalid row 1/);
    const escapedDuplicateKey = one.replace('"file":', '"th\\u0072ead":');
    refuse(run('[' + escapedDuplicateKey + ']'), /invalid row 1/);
    refuse(run(JSON.stringify([main, {...main, thread: 'second'}, main])), /row 3 repeats a thread/);
    refuse(run(JSON.stringify([{...main, snapshot: 42}, main])), /row 2 has a snapshot out of order/);

    const maxRows = Array.from({length: 4096}, (_, snapshot) => ({...main, snapshot}));
    const boundary = run(JSON.stringify(maxRows));
    assert.equal(boundary.status, 0, boundary.stderr);
    assert.match(boundary.stdout, /4095<\/button>/);
    refuse(run(JSON.stringify([...maxRows, {...main, snapshot: 4096}])), /array of 1 to 4096/);
    const padded = toyJSON + ' '.repeat(1048576 - Buffer.byteLength(toyJSON));
    const maxBytes = run(padded);
    assert.equal(maxBytes.status, 0, maxBytes.stderr);
    refuse(run(padded + ' '), /1048576 bytes/);
}

function playwright() {
    const require = createRequire(import.meta.url);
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

async function checkBrowser(html) {
    const path = join(work, 'timeline.html');
    writeFileSync(path, html);
    const url = pathToFileURL(path).href;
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
        await page.goto(url);
        assert.equal(await page.title(), 'Exsanguinate · Offline timeline');
        assert.equal(await page.getByRole('heading', {name: 'Offline timeline'}).count(), 1);
        assert.equal(await page.locator('#time tr').count(), 4);
        assert.equal(await page.locator('#time tr').first().getByRole('cell').textContent(), '2');
        const previous = page.getByRole('button', {name: 'Previous snapshot'});
        const next = page.getByRole('button', {name: 'Next snapshot'});
        const select = page.getByLabel('Follow thread');
        const status = page.getByRole('status');
        const visibleRows = page.locator('#threads tbody:not([hidden]) tr');
        async function selected(snapshot, thread, detail) {
            assert.equal(await page.locator('#time button[aria-pressed=true]').textContent(), snapshot);
            assert.equal(await select.inputValue(), thread);
            assert.equal(await status.textContent(), 'Snapshot ' + snapshot + ' · Thread ' + thread + ' · ' + detail);
        }

        assert.deepEqual(await select.locator('option').allTextContents(), ['main', worker]);
        assert.equal(await previous.isDisabled(), true);
        assert.equal(await next.isEnabled(), true);
        assert.equal(await visibleRows.count(), 2);
        await selected('0', 'main', 'Scoops batter · toy/muffins.blood:4');
        await page.getByRole('button', {name: worker, exact: true}).click();
        await selected('0', worker, special.label + ' · ' + special.file + ':12');
        const specialCells = await visibleRows.nth(1).getByRole('cell').allTextContents();
        assert.deepEqual(specialCells, [special.label, special.file + ':12']);
        assert.equal(await page.locator('img, a, [onerror]').count(), 0);
        assert.equal(await page.locator('script').count(), 1);
        assert.equal(await page.evaluate(() => typeof window.timelineInjected), 'undefined');
        await next.click();
        await selected('7', worker, 'No record at this snapshot');
        assert.equal(await visibleRows.count(), 1);
        assert.equal(await page.locator('#threads [aria-pressed=true]').count(), 0);
        await select.selectOption('main');
        await selected('7', 'main', 'Moves tray · toy/muffins.blood:9');
        await select.selectOption(worker);
        await page.getByRole('button', {name: '42', exact: true}).press('Enter');
        await selected('42', worker, 'Rings bell · ' + special.file + ':2147483647');
        assert.equal(await visibleRows.locator('button[aria-pressed=true]').textContent(), worker);
        await next.click();
        await selected('18446744073709551615', worker, 'No record at this snapshot');
        assert.equal(await next.isDisabled(), true);
        await previous.click();
        await selected('42', worker, 'Rings bell · ' + special.file + ':2147483647');
        await page.getByRole('button', {name: '0', exact: true}).click();
        await selected('0', worker, special.label + ' · ' + special.file + ':12');
        assert.equal(await previous.isDisabled(), true);

        assert.deepEqual(requests, [url]);
        assert.deepEqual(errors, []);
        assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390);
    } finally {
        await browser.close();
    }
}

try {
    checkValidation();
    const result = run(toyJSON);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stderr, '');
    await checkBrowser(result.stdout);
    console.log('Offline timeline passed validation, bounds, escaping and Chromium navigation checks.');
} finally {
    rmSync(work, {recursive: true, force: true});
}
