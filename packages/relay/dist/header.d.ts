export declare const MAX_HOPS = 2;
export declare const EnvelopeFormat: {
    readonly V1: 1;
    readonly V2: 2;
};
export type EnvelopeFormat = (typeof EnvelopeFormat)[keyof typeof EnvelopeFormat];
export declare const DEFAULT_ENVELOPE_FORMAT: 2;
export declare function assertEnvelopeFormat(v: unknown): asserts v is EnvelopeFormat;
/** Read the eight-byte ZP header. This does not authenticate or validate the inner archive. */
export declare function inspectEnvelope(kem: Uint8Array): {
    formatVersion: EnvelopeFormat;
    hopCount: number;
    suiteId: number;
};
