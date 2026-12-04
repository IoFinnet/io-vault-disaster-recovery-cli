// BONY-3613 spike: turn off the Electron fuses that let a user or another program run arbitrary code
// or attach a debugger to the app, then read the fuse wire back. Prints RESULT lines.
// Usage: node flip.mjs <Electron executable, or the .app bundle on macOS>
// Run before code signing: flipping rewrites the binary, so it invalidates a signature.
import { flipFuses, getCurrentFuseWire, FuseV1Options, FuseVersion, FuseState } from '@electron/fuses';

const target = process.argv[2];
if (!target) {
  console.error('usage: node flip.mjs <electron executable or .app>');
  process.exit(2);
}

await flipFuses(target, {
  version: FuseVersion.V1,
  [FuseV1Options.RunAsNode]: false, // ELECTRON_RUN_AS_NODE turns the app into a plain Node runtime
  [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false, // NODE_OPTIONS=--require <file>
  [FuseV1Options.EnableNodeCliInspectArguments]: false, // --inspect / --inspect-brk debugger port
});

const wire = await getCurrentFuseWire(target);
const state = (i) => FuseState[wire[i]] ?? String(wire[i]);
const names = Object.keys(FuseV1Options).filter((k) => Number.isNaN(Number(k)));
console.log(`RESULT fuses ${target}: ${names.map((n) => `${n}=${state(FuseV1Options[n])}`).join(' ')}`);
