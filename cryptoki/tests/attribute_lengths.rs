// Copyright 2026 Contributors to the Parsec project.
// SPDX-License-Identifier: Apache-2.0

use cryptoki::object::Attribute;
use cryptoki_sys::{CKA_BASE, CK_ATTRIBUTE};

#[test]
fn base_raw_length_is_the_length_of_the_value() {
    // A DH / X9.42 DH generator is a big-endian integer as long as the prime.
    let base: Vec<u8> = (1..=128).collect();
    let attribute = Attribute::Base(base.clone());

    let raw = CK_ATTRIBUTE::from(&attribute);
    let raw_type = raw.type_;
    let raw_len = raw.ulValueLen;

    assert_eq!(raw_type, CKA_BASE);
    assert_eq!(raw_len as usize, base.len());

    let decoded = Attribute::try_from(raw).unwrap();
    assert_eq!(decoded, Attribute::Base(base));
}

#[test]
fn empty_base_is_sent_as_a_null_pointer_of_length_zero() {
    let raw = CK_ATTRIBUTE::from(&Attribute::Base(Vec::new()));
    let raw_len = raw.ulValueLen;

    assert!(raw.pValue.is_null());
    assert_eq!(raw_len, 0);
}
