//! Experimental LEZ Code interoperability.

use std::{
    ffi::{CString, c_char},
    ptr,
};

use lee_core::signing_key::{KeyType, SigningKeyState};
use receive_codec::{Network, ReceiveCode};

use crate::{
    error::FfiOperationError,
    primitives::types::{FfiBytes32, FfiSigningKeyState},
};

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
}
