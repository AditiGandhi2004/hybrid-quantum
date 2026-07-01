#include "api.h"
#include "kem.h"
#include <stdio.h>

int main(void) {
    unsigned char pk[pqcrystals_kyber512_PUBLICKEYBYTES];
    unsigned char sk[pqcrystals_kyber512_SECRETKEYBYTES];

    if (pqcrystals_kyber512_ref_keypair(pk, sk) != 0) {
        fprintf(stderr, "Keypair generation failed.\n");
        return 1;
    }

    FILE *fpk = fopen("public.key", "wb");
    FILE *fsk = fopen("secret.key", "wb");
    fwrite(pk, 1, sizeof(pk), fpk);
    fwrite(sk, 1, sizeof(sk), fsk);
    fclose(fpk);
    fclose(fsk);

    printf("Generated Kyber keypair successfully.\n");
    return 0;
}
