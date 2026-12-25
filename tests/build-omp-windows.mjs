// Local development only. Use the already installed Bun packages. No install or service changes.
// Run with bun from the Worker root and set AARU_TEST_CLI to the resulting executable.
// The output is for local testing only and is never included in Worker release archives.

import { mkdirSync, mkdtempSync, unlinkSync } from "node:fs";
import { join } from "node:path";

if (process.platform !== "win32" || process.arch !== "x64") throw Error("Windows x64 only");
const base = join(
  process.env.USERPROFILE,
  ".bun",
  "install",
  "global",
  "node_modules",
  "@oh-my-pi",
);
const filename = "pi_natives.win32-x64.node";
const source = join(base, "pi-natives-win32-x64", filename);
const version = (await Bun.file(join(base, "pi-natives", "package.json")).json()).version;
if ((await Bun.file(join(base, "pi-natives-win32-x64", "package.json")).json()).version !== version)
  throw Error("version mismatch");
const data = await Bun.file(source).bytes();
const hash = Bun.hash.xxHash64(data).toString(16);
const parent = join(import.meta.dir, "..", "target");
mkdirSync(parent, { recursive: true });
const target = mkdtempSync(join(parent, "omp-test-"));
const zstdPath = join(target, "omp.zst");
await Bun.write(zstdPath, Bun.zstdCompressSync(data));
const meta = { platformTag: "win32-x64", version, file: { filename, size: data.length, hash } };
let embedded = false;
const built = await Bun.build({
  entrypoints: [join(base, "pi-coding-agent", "dist", "cli.js")],
  compile: { outfile: join(target, "omp.exe") },
  target: "bun",
  define: { "process.env.PI_COMPILED": JSON.stringify("true") },
  plugins: [
    {
      name: "local-addon",
      setup(build) {
        // The installed distribution already turned file imports into relative strings.
        // Re-embed just the release assets so import.meta.dir resolves inside bunfs.
        build.onLoad({ filter: /[\\/]pi-coding-agent[\\/]dist[\\/]cli\.js$/ }, async ({ path }) => {
          const source = await Bun.file(path).text();
          const assets = new Set();
          const contents = source.replace(
            /var ([\w$]+)="(\.\/(?:defaults\.json|rules\.json|models\.json|extension\.generated\.json|CHANGELOG)-[\w-]+\.(?:md|zst))";/g,
            (_, name, file) => {
              assets.add(file);
              return "import " + name + " from " + JSON.stringify(file) + ' with {type:"file"};';
            },
          );
          if (assets.size !== 5) throw Error("Unrecognized OMP release layout");
          return { contents, loader: "js" };
        });
        build.onLoad({ filter: /[\\/]pi-natives[\\/]native[\\/]embedded-addon\.js$/ }, () => {
          embedded = true;
          return {
            loader: "js",
            contents:
              "import zstdPath from " +
              JSON.stringify(zstdPath) +
              ' with {type:"file"};export const embeddedAddon=' +
              JSON.stringify(meta) +
              ";embeddedAddon.file.zstdPath=zstdPath;",
          };
        });
      },
    },
  ],
});
if (!built.success || !embedded) throw Error("bundle failed");
unlinkSync(zstdPath);
console.log(join(target, "omp.exe"));
