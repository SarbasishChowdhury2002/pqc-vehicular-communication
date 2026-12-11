#define _GNU_SOURCE

#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/crypto.h>

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <math.h>

#define ALGORITHM "ML-KEM-768"
#define DEFAULT_ITERATIONS 100
#define WARMUP_ITERATIONS 500

static double elapsed_ns(struct timespec start, struct timespec end)
{
    return (double)(end.tv_sec - start.tv_sec) * 1e9
         + (double)(end.tv_nsec - start.tv_nsec);
}

static int compare_double(const void *a, const void *b)
{
    double x = *(const double *)a;
    double y = *(const double *)b;
    return (x > y) - (x < y);
}

static void fail(const char *message)
{
    fprintf(stderr, "ERROR: %s\n", message);
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

static void report_stats(const char *operation,
                         double *samples,
                         size_t count,
                         FILE *csv)
{
    double sum = 0.0;
    double variance = 0.0;

    for (size_t i = 0; i < count; i++)
        sum += samples[i];

    double mean = sum / count;

    for (size_t i = 0; i < count; i++) {
        double d = samples[i] - mean;
        variance += d * d;
    }

    double stddev = sqrt(variance / (count - 1));

    qsort(samples, count, sizeof(double), compare_double);

    double median = (count % 2 == 0)
        ? (samples[count / 2 - 1] + samples[count / 2]) / 2.0
        : samples[count / 2];

    double p95 = samples[(size_t)ceil(0.95 * count) - 1];
    double p99 = samples[(size_t)ceil(0.99 * count) - 1];

    printf("\n%s (%zu iterations)\n", operation, count);
    printf("  Mean       : %.2f ns\n", mean);
    printf("  Median     : %.2f ns\n", median);
    printf("  Std. dev.  : %.2f ns\n", stddev);
    printf("  P95        : %.2f ns\n", p95);
    printf("  P99        : %.2f ns\n", p99);
    printf("  Minimum    : %.2f ns\n", samples[0]);
    printf("  Maximum    : %.2f ns\n", samples[count - 1]);

    fprintf(csv,
            "%s,%zu,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f\n",
            operation, count, mean, median, stddev,
            p95, p99, samples[0], samples[count - 1]);
}

/* Measure EVP_PKEY_generate() with context setup outside timing. */
static void benchmark_keygen(double *samples, size_t count)
{
    for (size_t i = 0; i < WARMUP_ITERATIONS + count; i++) {

        EVP_PKEY_CTX *ctx =
            EVP_PKEY_CTX_new_from_name(NULL, ALGORITHM, NULL);

        EVP_PKEY *key = NULL;

        if (!ctx)
            fail("Could not create key-generation context");

        if (EVP_PKEY_keygen_init(ctx) <= 0)
            fail("Key-generation initialization failed");

        struct timespec start, end;

        clock_gettime(CLOCK_MONOTONIC_RAW, &start);

        int result = EVP_PKEY_generate(ctx, &key);

        clock_gettime(CLOCK_MONOTONIC_RAW, &end);

        if (result <= 0)
            fail("ML-KEM key generation failed");

        if (i >= WARMUP_ITERATIONS) {
            samples[i - WARMUP_ITERATIONS] =
                elapsed_ns(start, end);
        }

        EVP_PKEY_free(key);
        EVP_PKEY_CTX_free(ctx);
    }
}

/*
 * Measure encapsulation with one initialized context.
 * Store every measured ciphertext and its corresponding secret.
 */
static void benchmark_encapsulation(
    EVP_PKEY *keypair,
    unsigned char *ciphertexts,
    unsigned char *shared_secrets,
    size_t ciphertext_length,
    size_t secret_length,
    double *samples,
    size_t count)
{
    unsigned char *ciphertext = OPENSSL_malloc(ciphertext_length);
    unsigned char *secret = OPENSSL_malloc(secret_length);

    if (!ciphertext || !secret)
        fail("Encapsulation buffer allocation failed");

    for (size_t i = 0; i < WARMUP_ITERATIONS + count; i++) {

        EVP_PKEY_CTX *ctx =
            EVP_PKEY_CTX_new_from_pkey(NULL, keypair, NULL);

        if (!ctx)
            fail("Could not create encapsulation context");

        if (EVP_PKEY_encapsulate_init(ctx, NULL) <= 0)
            fail("Encapsulation initialization failed");

        size_t ct_len = ciphertext_length;
        size_t ss_len = secret_length;

        struct timespec start, end;

        clock_gettime(CLOCK_MONOTONIC_RAW, &start);

        int result = EVP_PKEY_encapsulate(
            ctx, ciphertext, &ct_len, secret, &ss_len);

        clock_gettime(CLOCK_MONOTONIC_RAW, &end);

        if (result <= 0)
            fail("ML-KEM encapsulation failed");

        if (ct_len != ciphertext_length ||
            ss_len != secret_length)
            fail("Unexpected encapsulation output length");

        if (i >= WARMUP_ITERATIONS) {

            size_t index = i - WARMUP_ITERATIONS;

            samples[index] = elapsed_ns(start, end);

            memcpy(ciphertexts + index * ciphertext_length,
                   ciphertext, ciphertext_length);

            memcpy(shared_secrets + index * secret_length,
                   secret, secret_length);
        }

        EVP_PKEY_CTX_free(ctx);
    }

    OPENSSL_free(ciphertext);
    OPENSSL_free(secret);
}

/*
 * Measure decapsulation with one initialized context.
 * Verify each output against the corresponding encapsulated secret.
 */
static void benchmark_decapsulation(
    EVP_PKEY *keypair,
    const unsigned char *ciphertexts,
    const unsigned char *shared_secrets,
    size_t ciphertext_length,
    size_t secret_length,
    double *samples,
    size_t count)
{
    unsigned char *secret = OPENSSL_malloc(secret_length);

    if (!secret)
        fail("Decapsulation buffer allocation failed");

    for (size_t i = 0; i < WARMUP_ITERATIONS + count; i++) {

        EVP_PKEY_CTX *ctx =
            EVP_PKEY_CTX_new_from_pkey(NULL, keypair, NULL);

        if (!ctx)
            fail("Could not create decapsulation context");

        if (EVP_PKEY_decapsulate_init(ctx, NULL) <= 0)
            fail("Decapsulation initialization failed");

        size_t index = (i < WARMUP_ITERATIONS)
            ? 0 : i - WARMUP_ITERATIONS;

        size_t ss_len = secret_length;

        const unsigned char *ciphertext =
            ciphertexts + index * ciphertext_length;

        const unsigned char *expected_secret =
            shared_secrets + index * secret_length;

        struct timespec start, end;

        clock_gettime(CLOCK_MONOTONIC_RAW, &start);

        int result = EVP_PKEY_decapsulate(
            ctx, secret, &ss_len, ciphertext, ciphertext_length);

        clock_gettime(CLOCK_MONOTONIC_RAW, &end);

        if (result <= 0)
            fail("ML-KEM decapsulation failed");

        if (ss_len != secret_length)
            fail("Unexpected decapsulation output length");

        if (i >= WARMUP_ITERATIONS) {
            samples[i - WARMUP_ITERATIONS] =
                elapsed_ns(start, end);
        }

        if (CRYPTO_memcmp(secret, expected_secret,
                          secret_length) != 0)
            fail("Decapsulated secret does not match encapsulated secret");

        EVP_PKEY_CTX_free(ctx);
    }

    OPENSSL_free(secret);
}

int main(int argc, char **argv)
{
    size_t iterations = DEFAULT_ITERATIONS;

    if (argc > 1) {
        char *end = NULL;
        unsigned long parsed = strtoul(argv[1], &end, 10);

        if (!end || *end != '\0' || parsed < 2 ||
            parsed > SIZE_MAX) {
            fprintf(stderr, "Usage: %s [iterations >= 2]\n", argv[0]);
            return EXIT_FAILURE;
        }

        iterations = (size_t)parsed;
    }

    printf("ML-KEM-768 benchmark\n");
    printf("Iterations: %zu\n", iterations);
    printf("Warm-up iterations per operation: %d\n",
           WARMUP_ITERATIONS);

    if (iterations > SIZE_MAX / sizeof(double))
        fail("Timing-array size overflow");

    double *keygen_samples = calloc(iterations, sizeof(double));
    double *encap_samples = calloc(iterations, sizeof(double));
    double *decap_samples = calloc(iterations, sizeof(double));

    if (!keygen_samples || !encap_samples || !decap_samples)
        fail("Could not allocate timing arrays");

    EVP_PKEY_CTX *keygen_ctx =
        EVP_PKEY_CTX_new_from_name(NULL, ALGORITHM, NULL);

    if (!keygen_ctx)
        fail("Could not create key-generation context");

    if (EVP_PKEY_keygen_init(keygen_ctx) <= 0)
        fail("Key-generation initialization failed");

    EVP_PKEY *keypair = NULL;

    if (EVP_PKEY_generate(keygen_ctx, &keypair) <= 0)
        fail("Could not generate benchmark keypair");

    EVP_PKEY_CTX_free(keygen_ctx);

    size_t ciphertext_length = 0;
    size_t secret_length = 0;

    EVP_PKEY_CTX *query_ctx =
        EVP_PKEY_CTX_new_from_pkey(NULL, keypair, NULL);

    if (!query_ctx)
        fail("Could not create output-size query context");

    if (EVP_PKEY_encapsulate_init(query_ctx, NULL) <= 0)
        fail("Encapsulation initialization for size query failed");

    if (EVP_PKEY_encapsulate(query_ctx, NULL, &ciphertext_length,
                             NULL, &secret_length) <= 0)
        fail("Could not query ML-KEM output sizes");

    EVP_PKEY_CTX_free(query_ctx);

    printf("Ciphertext size: %zu bytes\n", ciphertext_length);
    printf("Shared-secret size: %zu bytes\n", secret_length);

    if (ciphertext_length == 0 || secret_length == 0)
        fail("Invalid ML-KEM output sizes");

    if (iterations > SIZE_MAX / ciphertext_length ||
        iterations > SIZE_MAX / secret_length)
        fail("Output-buffer size overflow");

    unsigned char *ciphertexts =
        OPENSSL_malloc(iterations * ciphertext_length);

    unsigned char *shared_secrets =
        OPENSSL_malloc(iterations * secret_length);

    if (!ciphertexts || !shared_secrets)
        fail("Could not allocate output buffers");

    printf("\nRunning benchmark operations...\n");

    benchmark_keygen(keygen_samples, iterations);

    benchmark_encapsulation(
        keypair, ciphertexts, shared_secrets,
        ciphertext_length, secret_length,
        encap_samples, iterations);

    benchmark_decapsulation(
        keypair, ciphertexts, shared_secrets,
        ciphertext_length, secret_length,
        decap_samples, iterations);

    printf("\nCorrectness verification: ALL PASSED\n");

    FILE *csv = fopen("results/mlkem768_latency_refined.csv", "w");

    if (!csv)
        fail("Could not open CSV output file");

    fprintf(csv,
            "operation,iterations,mean_ns,median_ns,stddev_ns,"
            "p95_ns,p99_ns,min_ns,max_ns\n");

    report_stats("key_generation", keygen_samples, iterations, csv);
    report_stats("encapsulation", encap_samples, iterations, csv);
    report_stats("decapsulation", decap_samples, iterations, csv);

    fclose(csv);

    printf("\nCSV saved to results/mlkem768_latency_refined.csv\n");

    OPENSSL_free(ciphertexts);
    OPENSSL_free(shared_secrets);
    EVP_PKEY_free(keypair);

    free(keygen_samples);
    free(encap_samples);
    free(decap_samples);

    return EXIT_SUCCESS;
}
