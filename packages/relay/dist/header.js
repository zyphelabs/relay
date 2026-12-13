import { MalformedEnvelope } from "./errors.js";
export const MAX_HOPS = 2;
export const EnvelopeFormat = { V1: 1, V2: 2 };
export const DEFAULT_ENVELOPE_FORMAT = EnvelopeFormat.V2;
export function assertEnvelopeFormat(v) {
    if (v !== EnvelopeFormat.V1 && v !== EnvelopeFormat.V2) {
        throw new MalformedEnvelope(`format ${String(v)} unsupported`);
    }
}
/** Read the eight-byte ZP header. This does not authenticate or validate the inner archive. */
export function inspectEnvelope(kem) {
    if (!(kem instanceof Uint8Array) || kem.length < 8 || kem[0] !== 0x5a || kem[1] !== 0x50) {
        throw new MalformedEnvelope("bad magic or too short");
    }
    const formatVersion = kem[2];
    assertEnvelopeFormat(formatVersion);
    const hopCount = kem[3];
    if (hopCount > MAX_HOPS)
        throw new MalformedEnvelope("hop count exceeds limit");
    const suiteId = new DataView(kem.buffer, kem.byteOffset, kem.byteLength).getUint32(4, true);
    return { formatVersion, hopCount, suiteId };
}
