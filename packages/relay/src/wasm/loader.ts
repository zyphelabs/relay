import { WasmInitError } from "../errors.js";

export type WasmModuleInput = WebAssembly.Module | BufferSource | URL | string;
type Bindings = typeof import("../../wasm/relay.js");

interface Attempt {
  bindings: Promise<Bindings>;
  source: Exclude<WasmModuleInput, URL>;
}
let current: Attempt | undefined;

/** URLs are mutable. Keep and compare their value at the time of the call. */
function locate(input: WasmModuleInput = new URL("../../wasm/relay_bg.wasm", import.meta.url)) {
  return input instanceof URL ? input.href : input;
}

async function initialize(source: Attempt["source"]): Promise<Bindings> {
  // A literal specifier lets bundlers include the glue.
  const module: Bindings = await import("../../wasm/relay.js");
  if (typeof source === "string" && source.startsWith("file:") && typeof process !== "undefined" && process.versions?.node) {
    // Not an import: browser bundlers would try to resolve it.
    const { readFile } = process.getBuiltinModule("node:fs/promises");
    module.initSync({ module: await readFile(new URL(source)) });
  } else {
    await module.default({ module_or_path: source });
  }
  return module;
}

function start(source: Attempt["source"]): Promise<Bindings> {
  const bindings = initialize(source).catch((cause) => {
    current = undefined;
    throw new WasmInitError("Unable to initialize Relay WASM", { cause });
  });
  current = { bindings, source };
  return bindings;
}

// wasm-bindgen shares a single module in each JS realm. Contexts own separate handles.
export async function loadBindings(input?: WasmModuleInput): Promise<Bindings> {
  if (!current) return start(locate(input));
  if (input === undefined || locate(input) === current.source) return current.bindings;
  // Another source only conflicts once it has loaded. If it fails, this one gets its turn.
  const loaded = await current.bindings.then(() => true, () => false);
  if (!loaded) return loadBindings(input);
  throw new WasmInitError("Relay WASM is already initialized from another wasmModule");
}
