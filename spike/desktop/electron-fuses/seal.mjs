// BONY-3613 spike: build the app the way it would ship. Packs the app folder into resources/app.asar,
// embeds the hash of the archive's header where Electron looks for it (Info.plist on macOS, a
// resource in electron.exe on Windows), then turns off the code-injection fuses (as flip.mjs does)
// and turns on OnlyLoadAppFromAsar and EnableEmbeddedAsarIntegrityValidation, so the shipped
// JavaScript cannot be edited or replaced. Prints RESULT lines.
// Usage: node seal.mjs <Electron executable, or the .app bundle on macOS> <app folder>
//        node seal.mjs tamper <app.asar>   rewrites the probe's output marker inside the archive
// Run before code signing: it rewrites the binary and Info.plist.
import { createPackage, getRawHeader } from '@electron/asar';
import { flipFuses, getCurrentFuseWire, FuseV1Options, FuseVersion, FuseState } from '@electron/fuses';
import { NtExecutable, NtExecutableResource, Resource } from 'resedit';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const [target, arg] = process.argv.slice(2);
if (!target || !arg) {
  console.error('usage: node seal.mjs <electron executable or .app> <app folder> | tamper <app.asar>');
  process.exit(2);
}

// Same length, so only the file's bytes change and the archive header (and its hash) stays valid:
// the change is caught only by the per-file block hashes the integrity check reads.
if (target === 'tamper') {
  const buf = fs.readFileSync(arg);
  const from = Buffer.from('`EPROBE ');
  let n = 0;
  for (let i = buf.indexOf(from); i !== -1; i = buf.indexOf(from, i + 1), n++) Buffer.from('`HACKED ').copy(buf, i);
  fs.writeFileSync(arg, buf);
  console.log(`RESULT tamper ${arg}: ${n} marker(s) rewritten`);
  process.exit(n ? 0 : 1);
}

const mac = target.endsWith('.app');
const win = target.toLowerCase().endsWith('.exe');
const resources = mac ? path.join(target, 'Contents', 'Resources') : path.join(path.dirname(target), 'resources');
const archive = path.join(resources, 'app.asar');

await createPackage(arg, archive);
fs.rmSync(path.join(resources, 'app'), { recursive: true, force: true });
const hash = createHash('sha256').update(getRawHeader(archive).headerString).digest('hex');
console.log(`RESULT asar: ${archive} ${fs.statSync(archive).size} bytes, header sha256 ${hash}`);

if (mac) {
  const plist = path.join(target, 'Contents', 'Info.plist');
  const integrity = { 'Resources/app.asar': { algorithm: 'SHA256', hash } };
  execFileSync('plutil', ['-replace', 'ElectronAsarIntegrity', '-json', JSON.stringify(integrity), plist]);
  // Electron 41+ also checks a digest of that plist entry stored in the framework binary, so editing
  // Info.plist cannot swap the hash. Same layout as @electron/packager: after the sentinel, used(1),
  // version(1), then SHA-256 over each key, algorithm and hash in key order.
  const fw = path.join(target, 'Contents', 'Frameworks', 'Electron Framework.framework', 'Electron Framework');
  const digest = createHash('sha256');
  for (const k of Object.keys(integrity).sort()) digest.update(k).update(integrity[k].algorithm).update(integrity[k].hash);
  const bin = fs.readFileSync(fw);
  const sentinel = Buffer.from('AGbevlPCksUGKNL8TSn7wGmJEuJsXb2A');
  const payload = Buffer.concat([Buffer.from([1, 1]), digest.digest()]);
  let slots = 0;
  for (let i = bin.indexOf(sentinel); i !== -1; i = bin.indexOf(sentinel, i + 1), slots++) payload.copy(bin, i + sentinel.length);
  fs.writeFileSync(fw, bin);
  console.log(`RESULT asar integrity digest: written to ${slots} slot(s) in the framework binary`);
} else if (win) {
  // What @electron/packager does: an INTEGRITY/ELECTRONASAR resource in the language of the
  // executable's version info.
  const exe = NtExecutable.from(fs.readFileSync(target), { ignoreCert: true });
  const res = NtExecutableResource.from(exe);
  const [lang] = Resource.VersionInfo.fromEntries(res.entries)[0].getAllLanguagesForStringValues();
  res.entries.push({
    type: 'INTEGRITY',
    id: 'ELECTRONASAR',
    bin: Buffer.from(JSON.stringify([{ file: 'resources\\app.asar', alg: 'SHA256', value: hash }])),
    lang: lang.lang,
    codepage: lang.codepage,
  });
  res.outputResource(exe);
  fs.writeFileSync(target, Buffer.from(exe.generate()));
}

// Electron checks embedded asar integrity on macOS and Windows only.
await flipFuses(target, {
  version: FuseVersion.V1,
  [FuseV1Options.RunAsNode]: false,
  [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
  [FuseV1Options.EnableNodeCliInspectArguments]: false,
  [FuseV1Options.OnlyLoadAppFromAsar]: true,
  ...(mac || win ? { [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true } : {}),
});

const wire = await getCurrentFuseWire(target);
const state = (i) => FuseState[wire[i]] ?? String(wire[i]);
const names = Object.keys(FuseV1Options).filter((k) => Number.isNaN(Number(k)));
console.log(`RESULT sealed fuses ${target}: ${names.map((n) => `${n}=${state(FuseV1Options[n])}`).join(' ')}`);
