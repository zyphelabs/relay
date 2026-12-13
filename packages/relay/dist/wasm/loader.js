import { WasmInitError } from "../errors.js";
let initialized;
async function initialize(input) {
    const glue = new URL("../../wasm/relay.js", import.meta.url);
    const module = await import(glue.href);
    const source = input ?? new URL("../../wasm/relay_bg.wasm", import.meta.url);
    if (source instanceof URL && source.protocol === "file:" && typeof process !== "undefined" && process.versions?.node) {
        const { readFile } = await import("node:fs/promises");
        module.initSync({ module: await readFile(source) });
    }
    else {
        await module.default({ module_or_path: source });
    }
    return module;
}
// wasm-bindgen shares a single module in each JS realm. Contexts own separate handles.
export function loadBindings(input) {
    initialized ??= initialize(input).catch((cause) => {
        initialized = undefined;
        throw new WasmInitError("Unable to initialize Relay WASM", { cause });
    });
    return initialized;
}
