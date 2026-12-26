import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

// esbuild expects a native filesystem path, including Windows drive letters
// and any spaces or non-ASCII characters in the checkout directory.
const sourceDirectory = fileURLToPath(new URL("../src/", import.meta.url));

export async function bundleWorker(
  entry: "genesis" | "execution" | { contents: string },
): Promise<Uint8Array> {
  const result = await build({
    ...(typeof entry === "string"
      ? { entryPoints: [join(sourceDirectory, `${entry}-entrypoint.ts`)] }
      : { stdin: { contents: entry.contents, resolveDir: sourceDirectory } }),
    bundle: true,
    platform: "browser",
    format: "esm",
    target: "es2022",
    write: false,
    external: ["cloudflare:sockets"],
    logLevel: "silent",
  });
  return result.outputFiles[0]!.contents;
}
