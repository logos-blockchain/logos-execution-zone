/* External C ABI smoke test with the deterministic synthetic codec fixture.
 * Build against the generated core_ffi.h and native core_ffi library.
 * No wallet, network, real receive keys, or transaction operations. */
#include "core_ffi.h"
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(sizeof(struct FfiPrivateReceiveCode) == 1296, "private ABI size");
_Static_assert(offsetof(struct FfiPrivateReceiveCode, viewing_public_key) == 96, "VPK offset");
_Static_assert(offsetof(struct FfiPrivateReceiveCode, fingerprint) == 1280, "fingerprint offset");

static void read_line(FILE *file, char *buf, size_t size) {
    assert(fgets(buf, (int)size, file));
    buf[strcspn(buf, "\r\n")] = 0;
}

static void decode_hex(const char *hex, uint8_t *dst, size_t len) {
    assert(strlen(hex) == 2 * len);
    for (size_t i = 0; i < len; ++i) {
        char pair[3] = { hex[2*i], hex[2*i+1], 0 };
        char *end = NULL;
        unsigned long value = strtoul(pair, &end, 16);
        assert(end == pair+2 && value <= 255);
        dst[i] = (uint8_t)value;
    }
}

int main(int argc, char **argv) {
    assert(argc == 2);
    FILE *f = fopen(argv[1], "r");
    assert(f);
    char code[1700], id_hex[66], fp_hex[34];
    read_line(f, code, sizeof(code));
    read_line(f, id_hex, sizeof(id_hex));
    read_line(f, fp_hex, sizeof(fp_hex));
    fclose(f);
    assert(strlen(code) == 1693);
    uint8_t id[32], fp[16];
    decode_hex(id_hex, id, sizeof(id));
    decode_hex(fp_hex, fp, sizeof(fp));
    struct FfiBytes32 zone, wrong_zone;
    memset(&zone, 0x22, sizeof(zone));
    memset(&wrong_zone, 0x23, sizeof(wrong_zone));
    struct FfiPrivateReceiveCode decoded, sentinel, failed;
    memset(&sentinel, 0xcc, sizeof(sentinel));
    failed = sentinel;
    assert(wallet_ffi_decode_private_receive_code(&zone, (const uint8_t *)code, strlen(code), &decoded)
           == FfiOperationError_Success);
    assert(memcmp(decoded.account_id.data, id, sizeof(id)) == 0);
    assert(memcmp(decoded.fingerprint, fp, sizeof(fp)) == 0);
    assert(memcmp(decoded.zone.data, zone.data, sizeof(zone.data)) == 0);
    for (size_t i = 0; i < 32; ++i) assert(decoded.nullifier_public_key.data[i] == 9);
    char *encoded = NULL;
    assert(wallet_ffi_encode_private_receive_code(&zone, &decoded.account_id,
           &decoded.nullifier_public_key, decoded.viewing_public_key, sizeof(decoded.viewing_public_key),
           &encoded) == FfiOperationError_Success);
    assert(encoded && strcmp(encoded, code) == 0);
    primitives_ffi_free_cstring(encoded);
    encoded = NULL;
    assert(wallet_ffi_decode_private_receive_code(&wrong_zone, (const uint8_t *)code, strlen(code), &failed)
           == FfiOperationError_InvalidArgument);
    assert(memcmp(&failed, &sentinel, sizeof(failed)) == 0);
    assert(wallet_ffi_decode_private_receive_code(&zone, (const uint8_t *)code, SIZE_MAX, &failed)
           == FfiOperationError_InvalidArgument);
    assert(memcmp(&failed, &sentinel, sizeof(failed)) == 0);
    assert(wallet_ffi_decode_private_receive_code(&zone, NULL, strlen(code), &failed)
           == FfiOperationError_NullPointer);
    assert(memcmp(&failed, &sentinel, sizeof(failed)) == 0);
    uint8_t malformed[1184];
    memset(malformed, 0xff, sizeof(malformed));
    assert(wallet_ffi_encode_private_receive_code(&zone, &decoded.account_id,
           &decoded.nullifier_public_key, malformed, sizeof(malformed), &encoded)
           == FfiOperationError_InvalidKeyValue);
    assert(encoded == NULL);
    assert(wallet_ffi_encode_private_receive_code(&zone, &decoded.account_id,
           &decoded.nullifier_public_key, NULL, sizeof(malformed), &encoded)
           == FfiOperationError_NullPointer);
    assert(encoded == NULL);
    assert(wallet_ffi_encode_private_receive_code(&zone, &wrong_zone,
           &decoded.nullifier_public_key, decoded.viewing_public_key, sizeof(decoded.viewing_public_key),
           &encoded) == FfiOperationError_InvalidAccountId);
    assert(encoded == NULL);
    struct FfiSigningKeyState public_key;
    struct FfiBytes32 public_id;
    const char *public_code = "tlez1qqqqwpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpc8qurswpcvh65hm";
    assert(wallet_ffi_decode_receive_code(1, (const uint8_t *)public_code, strlen(public_code),
           &public_key, &public_id) == FfiOperationError_Success);
    assert(wallet_ffi_decode_receive_code(1, (const uint8_t *)code, strlen(code),
           &public_key, &public_id) != FfiOperationError_Success);
    puts("PASS: native C private receive codec, public v0 ABI, failure output isolation");
    return 0;
}
