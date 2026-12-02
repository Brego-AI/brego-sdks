// tsc does not copy declaration-only inputs, but dist/index.d.ts imports
// ./schema.d.ts, so the build copies it next to the emitted declarations.
import { copyFileSync } from "node:fs";

copyFileSync(
  new URL("../src/schema.d.ts", import.meta.url),
  new URL("../dist/schema.d.ts", import.meta.url),
);
