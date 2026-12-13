export type WasmModuleInput = WebAssembly.Module | BufferSource | URL | string;
type Bindings = typeof import("../../wasm/relay.js");
export declare function loadBindings(input?: WasmModuleInput): Promise<Bindings>;
export {};
