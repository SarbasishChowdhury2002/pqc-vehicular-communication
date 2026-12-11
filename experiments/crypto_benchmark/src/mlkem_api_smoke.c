
#include <stdio.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <openssl/err.h>

static int fail(const char *message)
{
    fprintf(stderr, "ERROR: %s\n", message);
    ERR_print_errors_fp(stderr);
    return 1;
}

int main(void)
{
    int result = 1;

    EVP_PKEY_CTX *keygen_ctx = NULL;
    EVP_PKEY_CTX *encap_ctx = NULL;
    EVP_PKEY_CTX *decap_ctx = NULL;
    EVP_PKEY *keypair = NULL;

    unsigned char *ciphertext = NULL;
    unsigned char *sender_secret = NULL;
    unsigned char *receiver_secret = NULL;

    size_t ciphertext_len = 0;
    size_t sender_secret_len = 0;
    size_t receiver_secret_len = 0;

    /* 1. Generate ML-KEM-768 key pair */
    keygen_ctx = EVP_PKEY_CTX_new_from_name(
        NULL, "ML-KEM-768", NULL
    );

    if (keygen_ctx == NULL)
        return fail("Cannot create ML-KEM-768 keygen context");

    if (EVP_PKEY_keygen_init(keygen_ctx) <= 0)
        goto cleanup;

    if (EVP_PKEY_generate(keygen_ctx, &keypair) <= 0)
        goto cleanup;

    printf("ML-KEM-768 key generation: SUCCESS\n");

    /* 2. Encapsulation using the public component */
    encap_ctx = EVP_PKEY_CTX_new_from_pkey(
        NULL, keypair, NULL
    );

    if (encap_ctx == NULL)
        goto cleanup;

    if (EVP_PKEY_encapsulate_init(encap_ctx, NULL) <= 0)
        goto cleanup;

    if (EVP_PKEY_encapsulate(
            encap_ctx, NULL, &ciphertext_len,
            NULL, &sender_secret_len) <= 0)
        goto cleanup;

    ciphertext = OPENSSL_malloc(ciphertext_len);
    sender_secret = OPENSSL_malloc(sender_secret_len);

    if (ciphertext == NULL || sender_secret == NULL)
        goto cleanup;

    if (EVP_PKEY_encapsulate(
            encap_ctx, ciphertext, &ciphertext_len,
            sender_secret, &sender_secret_len) <= 0)
        goto cleanup;

    printf("ML-KEM-768 encapsulation: SUCCESS\n");

    /* 3. Decapsulation using the private key */
    decap_ctx = EVP_PKEY_CTX_new_from_pkey(
        NULL, keypair, NULL
    );

    if (decap_ctx == NULL)
        goto cleanup;

    if (EVP_PKEY_decapsulate_init(decap_ctx, NULL) <= 0)
        goto cleanup;

    if (EVP_PKEY_decapsulate(
            decap_ctx, NULL, &receiver_secret_len,
            ciphertext, ciphertext_len) <= 0)
        goto cleanup;

    receiver_secret = OPENSSL_malloc(receiver_secret_len);

    if (receiver_secret == NULL)
        goto cleanup;

    if (EVP_PKEY_decapsulate(
            decap_ctx, receiver_secret, &receiver_secret_len,
            ciphertext, ciphertext_len) <= 0)
        goto cleanup;

    printf("ML-KEM-768 decapsulation: SUCCESS\n");

    /* 4. Verify shared-secret agreement */
    if (sender_secret_len != receiver_secret_len ||
        CRYPTO_memcmp(sender_secret,
                      receiver_secret,
                      sender_secret_len) != 0) {
        fprintf(stderr, "Shared-secret comparison: FAILED\n");
        goto cleanup;
    }

    printf("Shared-secret comparison: SUCCESS\n");
    printf("Ciphertext size: %zu bytes\n", ciphertext_len);
    printf("Shared-secret size: %zu bytes\n", sender_secret_len);

    result = 0;

cleanup:
    if (result != 0)
        ERR_print_errors_fp(stderr);

    OPENSSL_free(ciphertext);
    OPENSSL_free(sender_secret);
    OPENSSL_free(receiver_secret);

    EVP_PKEY_CTX_free(keygen_ctx);
    EVP_PKEY_CTX_free(encap_ctx);
    EVP_PKEY_CTX_free(decap_ctx);
    EVP_PKEY_free(keypair);

    return result;
}
