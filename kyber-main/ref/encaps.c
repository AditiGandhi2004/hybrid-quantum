#include <stdio.h>
#include <string.h>
#include "api.h"

// convert hex string to bytes
static void hex2bytes(const char *hex, unsigned char *out, size_t len) {
    for (size_t i = 0; i < len; i++)
        sscanf(hex + 2*i, "%2hhx", &out[i]);
}

int main(int argc, char *argv[]) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <public_key_hex>\n", argv[0]);
        return 1;
    }

    unsigned char pk[CRYPTO_PUBLICKEYBYTES];
    unsigned char ct[CRYPTO_CIPHERTEXTBYTES];
    unsigned char ss[CRYPTO_BYTES];

    hex2bytes(argv[1], pk, CRYPTO_PUBLICKEYBYTES);

    if (crypto_kem_enc(ct, ss, pk) != 0) {
        fprintf(stderr, "Encapsulation failed\n");
        return 1;
    }

    for (size_t i = 0; i < CRYPTO_CIPHERTEXTBYTES; i++)
        printf("%02x", ct[i]);
    printf("\n");

    for (size_t i = 0; i < CRYPTO_BYTES; i++)
        printf("%02x", ss[i]);
    printf("\n");

    return 0;
}
