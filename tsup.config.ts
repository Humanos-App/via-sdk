import { defineConfig } from "tsup";

export default defineConfig({
  // `agent/sim` is its own entry and must NOT be reachable from the barrel: it pulls in `@peculiar/x509`, which
  // `noExternal` below would bundle into the dist every consumer ships, for a dev utility.
  entry: ["src/index.ts", "src/agent/sim.ts"],
  format: ["esm", "cjs"],
  dts: true,
  clean: true,
  // No source maps: they would carry the original TypeScript, comments included, into the public npm package.
  sourcemap: false,
  target: "es2022",
  // Bundle ALL runtime deps so the dist is fully self-contained CJS — no consumer
  // ever loads raw ESM from node_modules. `canonicalize` has no CJS-resolvable
  // `exports`, and `@marcbachmann/cel-js` / `jose` / `@sd-jwt/*` are ESM-only, which
  // Jest (CommonJS, transformIgnorePatterns skips node_modules) cannot parse. Bundling
  // them in makes the platform's Jest specs + SWC build + Node all load it cleanly.
  noExternal: [/.*/],
});
