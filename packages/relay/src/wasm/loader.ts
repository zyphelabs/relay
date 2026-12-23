import { WasmInitError } from "../errors.js";

export type WasmModuleInput = WebAssembly.Module | BufferSource | URL | string;
type Bindings = typeof import("../../wasm/relay.js");
let initialized: { bindings: Promise<Bindings>; input: WasmModuleInput | undefined } | undefined;

async function initialize(input?: WasmModuleInput): Promise<Bindings> {
  // A literal specifier lets bundlers include the glue.
  const module: Bindings = await import("../../wasm/relay.js");
  const source = input ?? new URL("../../wasm/relay_bg.wasm", import.meta.url);
  if (source instanceof URL && source.protocol === "file:" && typeof process !== "undefined" && process.versions?.node) {
    const { readFile } = await import("node:fs/promises");
    module.initSync({ module: await readFile(source) });
  } else {
    await module.default({ module_or_path: source });
  }
  return module;
}

function same(a: WasmModuleInput, b: WasmModuleInput | undefined): boolean {
  return a === b || (a instanceof URL && b instanceof URL && a.href === b.href);
}

// wasm-bindgen shares a single module in each JS realm. Contexts own separate handles.
export function loadBindings(input?: WasmModuleInput): Promise<Bindings> {
  if (!initialized) {
    const bindings = initialize(input).catch((cause) => {
      initialized = undefined;
      throw new WasmInitError("Unable to initialize Relay WASM", { cause });
    });
    initialized = { bindings, input };
  } else if (input !== undefined && !same(input, initialized.input)) {
    return Promise.reject(new WasmInitError("Relay WASM is already initialized from another wasmModule"));
  }
  return initialized.bindings;
}
