#include <stdio.h>
#include <string.h>
#include "api.h"

// convert hex string to bytes
static void hex2bytes(const char *hex, unsigned char *out, size_t len) {
    for (size_t i = 0; i < len; i++)
        sscanf(hex + 2*i, "%2hhx", &out[i]);
}

int main(int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <ciphertext_hex> <secret_key_hex>\n", argv[0]);
        return 1;
    }

    unsigned char ct[CRYPTO_CIPHERTEXTBYTES];
    unsigned char sk[CRYPTO_SECRETKEYBYTES];
    unsigned char ss[CRYPTO_BYTES];

    hex2bytes(argv[1], ct, CRYPTO_CIPHERTEXTBYTES);
    hex2bytes(argv[2], sk, CRYPTO_SECRETKEYBYTES);

    if (crypto_kem_dec(ss, ct, sk) != 0) {
        fprintf(stderr, "Decapsulation failed\n");
        return 1;
    }

    for (size_t i = 0; i < CRYPTO_BYTES; i++)
        printf("%02x", ss[i]);
    printf("\n");

    return 0;
}
