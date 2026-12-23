// Test the packed, installed package through a production Vite build in Playwright.
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, cpSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import * as esbuild from 'esbuild';
import { build, preview } from 'vite';
import { chromium, devices, firefox, webkit } from 'playwright';

const benchmark = process.argv.includes('--bench');
const root = resolve(import.meta.dirname, '..');
const temp = mkdtempSync(join(tmpdir(), 'relay-browser-'));
function testUsageExample() {
  const readme = readFileSync(join(temp, 'node_modules/@zyphelabs/relay/README.md'), 'utf8');
  const example = readme.split('### Usage Example')[1]?.split('```typescript')[1]?.split('```')[0];
  if (!example) throw Error('missing README usage example');
  writeFileSync(join(temp, 'example.ts'), example);
  execFileSync(process.execPath, [
    join(root, 'node_modules/typescript/bin/tsc'), '--module', 'nodenext', '--target', 'es2022',
    '--lib', 'es2022,dom,esnext.disposable', '--strict', 'example.ts',
  ], { cwd: temp, stdio: 'inherit' });
  execFileSync(process.execPath, ['example.js'], { cwd: temp, stdio: 'inherit' });
  console.log('PASS: README example using installed SDK');
}

// esbuild does not rewrite `new URL(..., import.meta.url)`, unlike Vite.
const browserBundle = join(temp, 'bundle/browser/consumer.js');
async function testEsbuildBundles() {
  writeFileSync(join(temp, 'bundled.js'), `
    import { Relay } from '@zyphelabs/relay';
    import wasmModule from '@zyphelabs/relay/relay_bg.wasm';
    // WebKit has no Symbol.dispose, which a using declaration needs.
    const relay = await Relay.init({ wasmModule });
    if (!relay.generateKeyPair().publicKey.length) throw Error('keygen');
    relay.destroy();
    globalThis.bundledRelay = 'PASS: esbuild bundle';
  `);
  const nodeBundle = join(temp, 'bundle/node/consumer.mjs');
  for (const [platform, outfile] of [['node', nodeBundle], ['browser', browserBundle]]) {
    await esbuild.build({
      entryPoints: [join(temp, 'bundled.js')], outfile, bundle: true, format: 'esm', platform,
      target: 'es2022', loader: { '.wasm': 'binary' }, logLevel: 'warning',
    });
  }
  const run = `await import(${JSON.stringify(pathToFileURL(nodeBundle).href)}); console.log(bundledRelay, 'for Node.js');`;
  execFileSync(process.execPath, ['--input-type=module', '--eval', run], { cwd: temp, stdio: 'inherit' });
}

let server, browser;
try {
  const packJson = JSON.parse(execFileSync('npm', ['pack', '--json', '--pack-destination', temp], { cwd: root, encoding: 'utf8' }));
  const packed = Array.isArray(packJson) ? packJson[0] : Object.values(packJson)[0];
  writeFileSync(join(temp, 'package.json'), JSON.stringify({ private: true, type: 'module', dependencies: { '@zyphelabs/relay': `file:${join(temp, packed.filename)}` } }));
  execFileSync('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund'], { cwd: temp, stdio: 'pipe' });
  if (!benchmark) {
    testUsageExample();
    await testEsbuildBundles();
  }
  writeFileSync(join(temp, 'index.html'), '<script type="module" src="/main.js"></script>');
  cpSync(join(root, 'scripts/browser-consumer.js'), join(temp, 'main.js'));
  await build({ root: temp, configFile: false, worker: { format: 'es' }, logLevel: 'warn' });
  server = await preview({ root: temp, configFile: false, preview: { host: '127.0.0.1', port: 0 } });
  const engines = { chromium, firefox, webkit };
  for (const name of (process.env.BROWSERS || 'chromium').split(',')) {
    if (!Object.hasOwn(engines, name)) throw Error('Unknown browser: ' + name);
    browser = await engines[name].launch();
    const profiles = benchmark && name !== 'firefox'
      ? ['desktop', name === 'chromium' ? 'Pixel 7' : 'iPhone 13']
      : ['desktop'];
    for (const profile of profiles) {
      const page = await browser.newPage(profile === 'desktop' ? {} : devices[profile]);
      page.on('pageerror', e => console.error(e));
      await page.goto(server.resolvedUrls.local[0]);
      await page.waitForFunction(() => typeof window.testRelay === 'function');
      if (benchmark) {
        console.log(name, profile, await page.evaluate(() => window.benchRelay()));
      } else {
        console.log(name, await page.evaluate(() => window.testRelay()));
        await page.addScriptTag({ path: browserBundle, type: 'module' });
        await page.waitForFunction(() => window.bundledRelay);
        console.log(name, await page.evaluate(() => window.bundledRelay));
      }
      await page.close();
    }
    await browser.close();
    browser = undefined;
  }
} finally {
  await browser?.close();
  if (server) await new Promise(resolve => server.httpServer.close(resolve));
  rmSync(temp, { recursive: true, force: true });
}
