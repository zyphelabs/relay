#![no_main]
use libfuzzer_sys::fuzz_target;
use zyphe_relay::{header, keys::SuiteKey};

fuzz_target!(|data: &[u8]| {
    if let Ok((h, body)) = header::parse(data) {
        assert_eq!(header::encode(h, body), data);
        assert!(header::dem_aad(&h, b"vault:doc").is_ok());
    }
    let _ = SuiteKey::parse(data);
    zyphe_relay::fuzz_codecs(data);
});
