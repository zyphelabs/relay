import { WasmInitError } from "../errors.js";

export type WasmModuleInput = WebAssembly.Module | BufferSource | URL | string;
type Bindings = typeof import("../../wasm/relay.js");
let initialized: Promise<Bindings> | undefined;

async function initialize(input?: WasmModuleInput): Promise<Bindings> {
  const glue = new URL("../../wasm/relay.js", import.meta.url);
  const module: Bindings = await import(glue.href);
  const source = input ?? new URL("../../wasm/relay_bg.wasm", import.meta.url);
  if (source instanceof URL && source.protocol === "file:" && typeof process !== "undefined" && process.versions?.node) {
    const { readFile } = await import("node:fs/promises");
    module.initSync({ module: await readFile(source) });
  } else {
    await module.default({ module_or_path: source });
  }
  return module;
}

// wasm-bindgen shares a single module in each JS realm. Contexts own separate handles.
export function loadBindings(input?: WasmModuleInput): Promise<Bindings> {
  initialized ??= initialize(input).catch((cause) => {
    initialized = undefined;
    throw new WasmInitError("Unable to initialize Relay WASM", { cause });
  });
  return initialized;
}
