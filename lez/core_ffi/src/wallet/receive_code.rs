//! Experimental LEZ Code interoperability.

use std::{
    ffi::{CString, c_char},
    ptr,
};

use lee_core::{
    NullifierPublicKey,
    signing_key::{KeyType, SigningKeyState},
};
use receive_codec::{
    Network, ReceiveCode,
    private::{
        PRIVATE_CODE_LEN, PrivateCodecError, PrivateReceiveCode, validate_viewing_public_key,
    },
};

use crate::{
    error::FfiOperationError,
    primitives::types::{FfiBytes32, FfiSigningKeyState},
};

/// Fixed-size output of the experimental regular private receive decoder.
/// Contains public receive data only; no secret keys or dynamic allocation.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FfiPrivateReceiveCode {
    pub zone: FfiBytes32,
    pub account_id: FfiBytes32,
    pub nullifier_public_key: FfiBytes32,
    pub viewing_public_key: [u8; 1184],
    pub fingerprint: [u8; 16],
}

fn parse_network(value: u8) -> Option<Network> {
    match value {
        0 => Some(Network::Mainnet),
        1 => Some(Network::Testnet),
        _ => None,
    }
}

/// Encode an initial Schnorr key commitment as an experimental LEZ Code.
///
/// Network: 0 = mainnet, 1 = testnet.
/// The returned string must be released with primitives_ffi_free_cstring.
/// No wallet or network access is performed.
///
/// # Safety
/// All pointers must be valid, aligned and non-overlapping.
/// out_code must point to writable pointer storage.
/// commitment must point to a readable FfiBytes32.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_encode_receive_code(
    network: u8,
    commitment: *const FfiBytes32,
    out_code: *mut *mut c_char,
) -> FfiOperationError {
    if out_code.is_null() {
        return FfiOperationError::NullPointer;
    }

    unsafe { out_code.write(ptr::null_mut()) };

    if commitment.is_null() {
        return FfiOperationError::NullPointer;
    }

    let Some(network) = parse_network(network) else {
        return FfiOperationError::InvalidKeyValue;
    };

    let code = ReceiveCode {
        network,
        initial_key: SigningKeyState {
            key_type: KeyType::Schnorr,
            key_commitment: unsafe { (*commitment).data },
        },
    };

    let Ok(encoded) = code.encode() else {
        return FfiOperationError::InvalidKeyValue;
    };

    let Ok(encoded) = CString::new(encoded) else {
        return FfiOperationError::InternalError;
    };

    unsafe { out_code.write(encoded.into_raw()) };

    FfiOperationError::Success
}

/// Decode an experimental LEZ Code using an explicit expected network.
///
/// Network: 0 = mainnet, 1 = testnet.
/// Outputs are written only on success.
/// No wallet or network access is performed.
///
/// # Safety
/// code must point to len readable bytes.
/// Output pointers must be valid, aligned and writable.
/// Input and output regions must not overlap.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_decode_receive_code(
    network: u8,
    code: *const u8,
    len: usize,
    out_initial_key: *mut FfiSigningKeyState,
    out_account_id: *mut FfiBytes32,
) -> FfiOperationError {
    if code.is_null() || out_initial_key.is_null() || out_account_id.is_null() {
        return FfiOperationError::NullPointer;
    }

    if len == 0 || len > 90 {
        return FfiOperationError::InvalidKeyValue;
    }

    let Some(network) = parse_network(network) else {
        return FfiOperationError::InvalidKeyValue;
    };

    let bytes = unsafe { std::slice::from_raw_parts(code, len) };

    let Ok(text) = std::str::from_utf8(bytes) else {
        return FfiOperationError::InvalidUtf8;
    };

    let Ok(decoded) = ReceiveCode::decode(text, network) else {
        return FfiOperationError::InvalidKeyValue;
    };

    let Ok(account_id) = decoded.account_id() else {
        return FfiOperationError::InvalidKeyValue;
    };

    unsafe {
        out_initial_key.write(decoded.initial_key.into());
        out_account_id.write(account_id.into());
    }

    FfiOperationError::Success
}

/// Encode the public receive keys of an existing regular private account.
/// The caller supplies the trusted post-genesis zone and independently known
/// account ID; this checks the derived identity, not key ownership.
/// The returned string must be freed with primitives_ffi_free_cstring.
/// No wallet or network access is performed.
///
/// # Safety
/// All input pointers must be valid for their stated lengths, aligned and
/// non-overlapping with the output. out_code must point to writable pointer
/// storage; it is set to NULL on failure if non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_encode_private_receive_code(
    zone: *const FfiBytes32,
    account_id: *const FfiBytes32,
    nullifier_public_key: *const FfiBytes32,
    viewing_public_key: *const u8,
    viewing_public_key_len: usize,
    out_code: *mut *mut c_char,
) -> FfiOperationError {
    if out_code.is_null() {
        return FfiOperationError::NullPointer;
    }
    unsafe { out_code.write(ptr::null_mut()) };
    if zone.is_null()
        || account_id.is_null()
        || nullifier_public_key.is_null()
        || viewing_public_key.is_null()
    {
        return FfiOperationError::NullPointer;
    }
    if viewing_public_key_len != 1184 {
        return FfiOperationError::InvalidKeyValue;
    }
    let bytes = unsafe { std::slice::from_raw_parts(viewing_public_key, viewing_public_key_len) };
    let vpk = match validate_viewing_public_key(bytes) {
        Ok(key) => key,
        Err(error) => return private_error(error),
    };
    let code = match PrivateReceiveCode::from_account(
        unsafe { (*zone).data },
        unsafe { (*account_id).into() },
        NullifierPublicKey(unsafe { (*nullifier_public_key).data }),
        &vpk,
    ) {
        Ok(code) => code,
        Err(error) => return private_error(error),
    };
    let Ok(encoded) = CString::new(code.encode()) else {
        return FfiOperationError::InternalError;
    };
    unsafe { out_code.write(encoded.into_raw()) };
    FfiOperationError::Success
}

/// Inspect a private receive code against an explicitly trusted zone.
/// Output is written only on success; it contains public data only.
/// The caller must independently verify the expected zone is current.
/// No network access, key ownership verification, or signing is performed.
///
/// # Safety
/// expected_zone must reference a readable FfiBytes32; code must point to
/// len readable bytes. out must be valid, aligned, writable storage and must
/// not overlap the input regions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wallet_ffi_decode_private_receive_code(
    expected_zone: *const FfiBytes32,
    code: *const u8,
    len: usize,
    out: *mut FfiPrivateReceiveCode,
) -> FfiOperationError {
    if expected_zone.is_null() || code.is_null() || out.is_null() {
        return FfiOperationError::NullPointer;
    }
    if len != PRIVATE_CODE_LEN {
        return FfiOperationError::InvalidArgument;
    }
    let bytes = unsafe { std::slice::from_raw_parts(code, len) };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return FfiOperationError::InvalidUtf8;
    };
    let decoded = match PrivateReceiveCode::decode(text, unsafe { (*expected_zone).data }) {
        Ok(decoded) => decoded,
        Err(error) => return private_error(error),
    };
    let Ok(viewing_public_key) = decoded.viewing_public_key().to_bytes().try_into() else {
        return FfiOperationError::InternalError;
    };
    let value = FfiPrivateReceiveCode {
        zone: (*decoded.zone()).into(),
        account_id: decoded.account_id().into(),
        nullifier_public_key: decoded.nullifier_public_key().0.into(),
        viewing_public_key,
        fingerprint: decoded.fingerprint(),
    };
    unsafe { out.write(value) };
    FfiOperationError::Success
}

const fn private_error(error: PrivateCodecError) -> FfiOperationError {
    match error {
        PrivateCodecError::InvalidViewingKey => FfiOperationError::InvalidKeyValue,
        PrivateCodecError::AccountMismatch => FfiOperationError::InvalidAccountId,
        PrivateCodecError::InvalidEncoding
        | PrivateCodecError::InvalidLength
        | PrivateCodecError::ChecksumMismatch
        | PrivateCodecError::UnsupportedVersion
        | PrivateCodecError::UnsupportedSuite
        | PrivateCodecError::ZoneMismatch => FfiOperationError::InvalidArgument,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::memory::primitives_ffi_free_cstring;
    use std::{ffi::CStr, mem::MaybeUninit};

    const CODE: &str = "tlez1qqqqwpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpcvh65hm";

    #[test]
    fn ffi_receive_code_roundtrip() {
        let commitment = FfiBytes32 { data: [7; 32] };
        let mut encoded = ptr::null_mut();

        assert!(matches!(
            unsafe { wallet_ffi_encode_receive_code(1, &commitment, &mut encoded) },
            FfiOperationError::Success
        ));

        assert!(!encoded.is_null());

        let text = unsafe { CStr::from_ptr(encoded) }
            .to_str()
            .unwrap()
            .to_owned();

        unsafe { primitives_ffi_free_cstring(encoded) };

        assert_eq!(text, CODE);

        let mut key = MaybeUninit::<FfiSigningKeyState>::uninit();
        let mut id = MaybeUninit::<FfiBytes32>::uninit();

        assert!(matches!(
            unsafe {
                wallet_ffi_decode_receive_code(
                    1,
                    text.as_ptr(),
                    text.len(),
                    key.as_mut_ptr(),
                    id.as_mut_ptr(),
                )
            },
            FfiOperationError::Success
        ));

        let key: SigningKeyState = unsafe { key.assume_init() }.into();

        assert_eq!(key.key_commitment, [7; 32]);

        let expected = ReceiveCode::decode(CODE, Network::Testnet).unwrap();

        let expected_id: FfiBytes32 = expected.account_id().unwrap().into();

        assert_eq!(unsafe { id.assume_init() }.data, expected_id.data);
    }

    #[test]
    fn ffi_receive_code_rejects_invalid_inputs() {
        let mut key = MaybeUninit::<FfiSigningKeyState>::uninit();
        let mut id = FfiBytes32 { data: [42; 32] };

        for (network, input) in [
            (0, CODE.as_bytes()),
            (255, CODE.as_bytes()),
            (1, b"".as_slice()),
            (1, b"invalid".as_slice()),
            (1, &[255]),
            (1, &[b'a'; 91]),
        ] {
            let error = unsafe {
                wallet_ffi_decode_receive_code(
                    network,
                    input.as_ptr(),
                    input.len(),
                    key.as_mut_ptr(),
                    &mut id,
                )
            };

            assert!(!matches!(error, FfiOperationError::Success));
            assert_eq!(id.data, [42; 32]);
        }
    }

    #[test]
    fn ffi_receive_code_rejects_null_pointers() {
        let mut encoded = ptr::null_mut();

        assert!(matches!(
            unsafe { wallet_ffi_encode_receive_code(1, ptr::null(), &mut encoded) },
            FfiOperationError::NullPointer
        ));

        assert!(encoded.is_null());

        assert!(matches!(
            unsafe {
                wallet_ffi_decode_receive_code(1, ptr::null(), 0, ptr::null_mut(), ptr::null_mut())
            },
            FfiOperationError::NullPointer
        ));
    }
    fn private_fixture() -> &'static str {
        include_str!("../../../receive_codec/tests/vectors/private-v1.txt")
            .lines()
            .next()
            .unwrap()
    }

    fn sentinel() -> FfiPrivateReceiveCode {
        FfiPrivateReceiveCode {
            zone: [0xcc; 32].into(),
            account_id: [0xcc; 32].into(),
            nullifier_public_key: [0xcc; 32].into(),
            viewing_public_key: [0xcc; 1184],
            fingerprint: [0xcc; 16],
        }
    }

    #[test]
    fn ffi_private_roundtrip_and_public_compatibility() {
        let zone = FfiBytes32::from_bytes([0x22; 32]);
        let code = private_fixture();
        let mut decoded = sentinel();
        assert_eq!(
            unsafe {
                wallet_ffi_decode_private_receive_code(
                    &zone,
                    code.as_ptr(),
                    code.len(),
                    &mut decoded,
                )
            },
            FfiOperationError::Success
        );
        let expected = PrivateReceiveCode::decode(code, zone.data).unwrap();
        assert_eq!(decoded.zone, zone);
        assert_eq!(decoded.account_id, expected.account_id().into());
        assert_eq!(decoded.nullifier_public_key.data, [9; 32]);
        assert_eq!(
            decoded.viewing_public_key.as_slice(),
            expected.viewing_public_key().to_bytes()
        );
        assert_eq!(decoded.fingerprint, expected.fingerprint());
        let mut encoded = ptr::null_mut();
        assert_eq!(
            unsafe {
                wallet_ffi_encode_private_receive_code(
                    &zone,
                    &decoded.account_id,
                    &decoded.nullifier_public_key,
                    decoded.viewing_public_key.as_ptr(),
                    decoded.viewing_public_key.len(),
                    &mut encoded,
                )
            },
            FfiOperationError::Success
        );
        assert_eq!(unsafe { CStr::from_ptr(encoded) }.to_str().unwrap(), code);
        unsafe { primitives_ffi_free_cstring(encoded) };
        let mut out_key = MaybeUninit::<FfiSigningKeyState>::uninit();
        let mut out_id = FfiBytes32::default();
        assert_ne!(
            unsafe {
                wallet_ffi_decode_receive_code(
                    1,
                    code.as_ptr(),
                    code.len(),
                    out_key.as_mut_ptr(),
                    &mut out_id,
                )
            },
            FfiOperationError::Success
        );
    }

    #[test]
    fn ffi_private_rejects_wrong_zone_malformed_input_without_output() {
        let zone = FfiBytes32::from_bytes([0x22; 32]);
        let wrong = FfiBytes32::from_bytes([0x23; 32]);
        let code = private_fixture();
        let mut out = sentinel();
        assert_eq!(
            unsafe {
                wallet_ffi_decode_private_receive_code(&wrong, code.as_ptr(), code.len(), &mut out)
            },
            FfiOperationError::InvalidArgument
        );
        assert!(out == sentinel());
        assert_eq!(
            unsafe {
                wallet_ffi_decode_private_receive_code(&zone, code.as_ptr(), usize::MAX, &mut out)
            },
            FfiOperationError::InvalidArgument
        );
        assert!(out == sentinel());
        let utf8 = [0xff; PRIVATE_CODE_LEN];
        assert_eq!(
            unsafe {
                wallet_ffi_decode_private_receive_code(&zone, utf8.as_ptr(), utf8.len(), &mut out)
            },
            FfiOperationError::InvalidUtf8
        );
        assert!(out == sentinel());
        assert_eq!(
            unsafe {
                wallet_ffi_decode_private_receive_code(
                    ptr::null(),
                    code.as_ptr(),
                    code.len(),
                    &mut out,
                )
            },
            FfiOperationError::NullPointer
        );
        assert!(out == sentinel());
        assert_eq!(
            unsafe {
                wallet_ffi_decode_private_receive_code(&zone, ptr::null(), code.len(), &mut out)
            },
            FfiOperationError::NullPointer
        );
        assert_eq!(
            unsafe {
                wallet_ffi_decode_private_receive_code(
                    &zone,
                    code.as_ptr(),
                    code.len(),
                    ptr::null_mut(),
                )
            },
            FfiOperationError::NullPointer
        );
        assert!(out == sentinel());
    }

    #[test]
    fn ffi_private_encode_rejects_wrong_id_invalid_key_and_null() {
        let zone = FfiBytes32::from_bytes([0x22; 32]);
        let code = private_fixture();
        let mut decoded = sentinel();
        unsafe {
            wallet_ffi_decode_private_receive_code(&zone, code.as_ptr(), code.len(), &mut decoded)
        }
        .unwrap();
        let wrong_id = FfiBytes32::from_bytes([0; 32]);
        let mut out = ptr::null_mut();
        assert_eq!(
            unsafe {
                wallet_ffi_encode_private_receive_code(
                    &zone,
                    &wrong_id,
                    &decoded.nullifier_public_key,
                    decoded.viewing_public_key.as_ptr(),
                    1184,
                    &mut out,
                )
            },
            FfiOperationError::InvalidAccountId
        );
        assert!(out.is_null());
        let malformed = [0xff; 1184];
        assert_eq!(
            unsafe {
                wallet_ffi_encode_private_receive_code(
                    &zone,
                    &decoded.account_id,
                    &decoded.nullifier_public_key,
                    malformed.as_ptr(),
                    1184,
                    &mut out,
                )
            },
            FfiOperationError::InvalidKeyValue
        );
        assert!(out.is_null());
        assert_eq!(
            unsafe {
                wallet_ffi_encode_private_receive_code(
                    &zone,
                    &decoded.account_id,
                    &decoded.nullifier_public_key,
                    ptr::null(),
                    1184,
                    &mut out,
                )
            },
            FfiOperationError::NullPointer
        );
        assert!(out.is_null());
        assert_eq!(
            unsafe {
                wallet_ffi_encode_private_receive_code(
                    &zone,
                    &decoded.account_id,
                    &decoded.nullifier_public_key,
                    malformed.as_ptr(),
                    usize::MAX,
                    &mut out,
                )
            },
            FfiOperationError::InvalidKeyValue
        );
        assert!(out.is_null());
    }
}
