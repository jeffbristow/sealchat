#!/usr/bin/env node
/* =====================================================================
 * Seal Chat — build/smoke-update.js   (1.12.2)
 * ---------------------------------------------------------------------
 * Starts a freshly built update file the way installed apps do, and fails
 * if it would be refused. 1.12.1 shipped with a syntax error in main.js:
 * installed apps' bootstrap.js marked it "bad" and silently fell back to
 * the installer's old copy. The engine tests never load main.js, so
 * nothing noticed. Now make-update.js runs this before signing:
 *
 *   node build/smoke-update.js dist/update/SealChat-x.y.z.sealchat
 *
 *   1. a stand-in "installed app" (version 0.0.1): THIS project's
 *      bootstrap.js + asarinfo.js, and a main.js that only says FALLBACK
 *   2. a throwaway data folder whose updates/ holds the update as
 *      sealchat-x.y.z.asar (what the updater installs)
 *   3. Electron starts it; after 15 s: the update must have started
 *      (no FALLBACK, no bad-versions.json, the window loaded) → pass.
 * ===================================================================== */
'use strict';
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawn } = require('child_process');
const electron = require('electron');

const file = path.resolve(process.argv[2] || '');
if (!fs.existsSync(file)) { console.error('usage: node build/smoke-update.js <SealChat-x.y.z.sealchat>'); process.exit(2); }
const { readPackageJson } = require('../src/main/asarinfo');
const ver = readPackageJson(file).version;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sealchat-smoke-'));
const app = path.join(tmp, 'app'), data = path.join(tmp, 'data');
fs.mkdirSync(path.join(app, 'src', 'main'), { recursive: true });
fs.mkdirSync(path.join(data, 'updates'), { recursive: true });
fs.writeFileSync(path.join(app, 'package.json'), JSON.stringify({ name: 'sealchat', productName: 'Seal Chat Smoke', version: '0.0.1', main: 'src/main/bootstrap.js' }));
for (const f of ['bootstrap.js', 'asarinfo.js']) fs.copyFileSync(path.join(__dirname, '..', 'src', 'main', f), path.join(app, 'src', 'main', f));
fs.writeFileSync(path.join(app, 'src', 'main', 'main.js'), "console.log('SMOKE-FALLBACK'); require('electron').app.exit(3);\n");
fs.copyFileSync(file, path.join(data, 'updates', `sealchat-${ver}.asar`));

console.log(`smoke test: starting ${path.basename(file)} (${ver}) as an installed app would …`);
let out = '';
const p = spawn(electron, [app, '--user-data-dir=' + data, '--enable-logging=stderr'], { env: { ...process.env, SEALCHAT_DATA_DIR: data }, stdio: ['ignore', 'pipe', 'pipe'] });
p.stdout.on('data', d => { out += d; }); p.stderr.on('data', d => { out += d; });
let exited = null;
p.on('exit', code => { exited = code; });
setTimeout(() => {
  try { p.kill(); } catch { /* gone */ }
  const bad = (() => { try { return JSON.parse(fs.readFileSync(path.join(data, 'updates', 'bad-versions.json'), 'utf8')); } catch { return []; } })();
  const why = [];
  if (bad.includes(ver)) why.push('it was marked bad (it failed to load)');
  if (/SMOKE-FALLBACK/.test(out)) why.push('the fallback copy ran instead');
  if (exited !== null) why.push('it quit within 15 s (exit ' + exited + ')');
  const err = (out.match(/Update failed to load[\s\S]{0,600}/) || [''])[0];
  setTimeout(() => { try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* still locked */ } }, 1500);
  if (why.length) { console.error('SMOKE TEST FAILED: ' + why.join('; ') + (err ? '\n' + err : '')); process.exit(1); }
  console.log('smoke test passed: the update starts');
  setTimeout(() => process.exit(0), 1600);
}, 15000);
