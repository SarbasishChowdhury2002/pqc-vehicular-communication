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

#define ALGORITHM "ML-DSA-65"
#define DEFAULT_ITERATIONS 100
#define WARMUP_ITERATIONS 500
#define MESSAGE_SIZE 256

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


/* Write individual latency samples without modifying their order. */
static void write_raw_samples(
    FILE *csv,
    const char *operation,
    const double *samples,
    size_t count)
{
    for (size_t i = 0; i < count; i++) {
        fprintf(csv, "%s,%zu,%.2f\n",
                operation, i + 1, samples[i]);
    }
}


/* Generate an ML-DSA-65 keypair and return the private key object. */
static EVP_PKEY *generate_keypair(void)
{
    EVP_PKEY_CTX *ctx =
        EVP_PKEY_CTX_new_from_name(NULL, ALGORITHM, NULL);

    EVP_PKEY *keypair = NULL;

    if (!ctx)
        fail("Could not create ML-DSA key-generation context");

    if (EVP_PKEY_keygen_init(ctx) <= 0)
        fail("ML-DSA key-generation initialization failed");

    if (EVP_PKEY_generate(ctx, &keypair) <= 0)
        fail("ML-DSA key generation failed");

    EVP_PKEY_CTX_free(ctx);

    return keypair;
}

/* Measure key generation. Context setup is outside the timed interval. */
static void benchmark_keygen(double *samples, size_t count)
{
    for (size_t i = 0; i < WARMUP_ITERATIONS + count; i++) {

        EVP_PKEY_CTX *ctx =
            EVP_PKEY_CTX_new_from_name(NULL, ALGORITHM, NULL);

        EVP_PKEY *keypair = NULL;

        if (!ctx)
            fail("Could not create key-generation context");

        if (EVP_PKEY_keygen_init(ctx) <= 0)
            fail("Key-generation initialization failed");

        struct timespec start, end;

        clock_gettime(CLOCK_MONOTONIC_RAW, &start);

        int result = EVP_PKEY_generate(ctx, &keypair);

        clock_gettime(CLOCK_MONOTONIC_RAW, &end);

        if (result <= 0)
            fail("ML-DSA key generation failed");

        if (i >= WARMUP_ITERATIONS)
            samples[i - WARMUP_ITERATIONS] =
                elapsed_ns(start, end);

        EVP_PKEY_free(keypair);
        EVP_PKEY_CTX_free(ctx);
    }
}

/*
 * Sign a fixed message.
 * Each measured signature is stored for the verification benchmark.
 */
static void benchmark_sign(
    EVP_PKEY *keypair,
    const unsigned char *message,
    size_t message_length,
    unsigned char *signatures,
    size_t signature_length,
    double *samples,
    size_t count)
{
    unsigned char *warmup_signature =
        OPENSSL_malloc(signature_length);

    if (!warmup_signature)
        fail("Could not allocate warm-up signature buffer");

    for (size_t i = 0; i < WARMUP_ITERATIONS + count; i++) {

        EVP_MD_CTX *ctx = EVP_MD_CTX_new();

        if (!ctx)
            fail("Could not create signing context");

        /*
         * ML-DSA is used in pure mode here.
         * No external digest algorithm is specified.
         */
        if (EVP_DigestSignInit_ex(
                ctx, NULL, NULL, NULL, NULL, keypair, NULL) <= 0)
            fail("ML-DSA signing initialization failed");

        unsigned char *signature;
        size_t signature_len = signature_length;

        if (i < WARMUP_ITERATIONS)
            signature = warmup_signature;
        else
            signature = signatures
                + (i - WARMUP_ITERATIONS) * signature_length;

        struct timespec start, end;

        clock_gettime(CLOCK_MONOTONIC_RAW, &start);

        int result = EVP_DigestSign(
            ctx, signature, &signature_len,
            message, message_length);

        clock_gettime(CLOCK_MONOTONIC_RAW, &end);

        if (result <= 0)
            fail("ML-DSA signing failed");

        if (signature_len != signature_length)
            fail("Unexpected ML-DSA signature length");

        if (i >= WARMUP_ITERATIONS)
            samples[i - WARMUP_ITERATIONS] =
                elapsed_ns(start, end);

        EVP_MD_CTX_free(ctx);
    }

    OPENSSL_free(warmup_signature);
}

/*
 * Verify every measured signature.
 * Correctness checks happen after the timed verification call.
 */
static void benchmark_verify(
    EVP_PKEY *keypair,
    const unsigned char *message,
    size_t message_length,
    const unsigned char *signatures,
    size_t signature_length,
    double *samples,
    size_t count)
{
    for (size_t i = 0; i < WARMUP_ITERATIONS + count; i++) {

        EVP_MD_CTX *ctx = EVP_MD_CTX_new();

        if (!ctx)
            fail("Could not create verification context");

        if (EVP_DigestVerifyInit_ex(
                ctx, NULL, NULL, NULL, NULL, keypair, NULL) <= 0)
            fail("ML-DSA verification initialization failed");

        size_t index = (i < WARMUP_ITERATIONS)
            ? 0 : i - WARMUP_ITERATIONS;

        const unsigned char *signature =
            signatures + index * signature_length;

        struct timespec start, end;

        clock_gettime(CLOCK_MONOTONIC_RAW, &start);

        int result = EVP_DigestVerify(
            ctx, signature, signature_length,
            message, message_length);

        clock_gettime(CLOCK_MONOTONIC_RAW, &end);

        if (result != 1)
            fail("ML-DSA signature verification failed");

        if (i >= WARMUP_ITERATIONS)
            samples[i - WARMUP_ITERATIONS] =
                elapsed_ns(start, end);

        EVP_MD_CTX_free(ctx);
    }
}

/* Confirm that a modified message is rejected. */
static void test_tampered_message(
    EVP_PKEY *keypair,
    const unsigned char *message,
    size_t message_length,
    const unsigned char *signature,
    size_t signature_length)
{
    unsigned char modified_message[MESSAGE_SIZE];

    if (message_length != MESSAGE_SIZE)
        fail("Unexpected message length in tampering test");

    memcpy(modified_message, message, message_length);
    modified_message[0] ^= 0x01;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();

    if (!ctx)
        fail("Could not create negative-test verification context");

    if (EVP_DigestVerifyInit_ex(
            ctx, NULL, NULL, NULL, NULL, keypair, NULL) <= 0)
        fail("Negative-test verification initialization failed");

    int result = EVP_DigestVerify(
        ctx, signature, signature_length,
        modified_message, message_length);

    EVP_MD_CTX_free(ctx);

    if (result != 0)
        fail("Tampered message was not rejected as expected");

    ERR_clear_error();

    printf("Tampered-message rejection: PASSED\n");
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

    printf("ML-DSA-65 benchmark\n");
    printf("Iterations: %zu\n", iterations);
    printf("Warm-up iterations per operation: %d\n",
           WARMUP_ITERATIONS);
    printf("Message size: %d bytes\n", MESSAGE_SIZE);

    if (iterations > SIZE_MAX / sizeof(double))
        fail("Timing-array size overflow");

    double *keygen_samples = calloc(iterations, sizeof(double));
    double *sign_samples = calloc(iterations, sizeof(double));
    double *verify_samples = calloc(iterations, sizeof(double));

    if (!keygen_samples || !sign_samples || !verify_samples)
        fail("Could not allocate timing arrays");

    /* Fixed synthetic message used in all signing and verification tests. */
    unsigned char message[MESSAGE_SIZE];

    for (size_t i = 0; i < MESSAGE_SIZE; i++)
        message[i] = (unsigned char)(i & 0xff);

    /* Generate one keypair for signing and verification tests. */
    EVP_PKEY *keypair = generate_keypair();

    int signature_size = EVP_PKEY_get_size(keypair);

    if (signature_size <= 0)
        fail("Could not determine ML-DSA signature size");

    size_t signature_length = (size_t)signature_size;

    printf("Signature size: %zu bytes\n", signature_length);

    if (iterations > SIZE_MAX / signature_length)
        fail("Signature storage size overflow");

    unsigned char *signatures =
        OPENSSL_malloc(iterations * signature_length);

    if (!signatures)
        fail("Could not allocate signature storage");

    printf("\nRunning benchmark operations...\n");

    benchmark_keygen(keygen_samples, iterations);

    benchmark_sign(
        keypair, message, MESSAGE_SIZE,
        signatures, signature_length,
        sign_samples, iterations);

    benchmark_verify(
        keypair, message, MESSAGE_SIZE,
        signatures, signature_length,
        verify_samples, iterations);

    printf("\nCorrectness verification: ALL PASSED\n");

    test_tampered_message(
        keypair, message, MESSAGE_SIZE,
        signatures, signature_length);
    

    FILE *raw_csv = fopen("results/mldsa65_raw_samples.csv", "w");

    if (!raw_csv)
        fail("Could not open raw latency CSV file");

    fprintf(raw_csv, "operation,iteration,latency_ns\n");

    write_raw_samples(raw_csv, "key_generation",
                    keygen_samples, iterations);

    write_raw_samples(raw_csv, "signing",
                    sign_samples, iterations);

    write_raw_samples(raw_csv, "verification",
                    verify_samples, iterations);

    fclose(raw_csv);

    printf("Raw samples saved to results/mldsa65_raw_samples.csv\n");
    
    
    FILE *csv = fopen("results/mldsa65_latency_refined.csv", "w");

    if (!csv)
        fail("Could not open CSV output file");

    fprintf(csv,
            "operation,iterations,mean_ns,median_ns,stddev_ns,"
            "p95_ns,p99_ns,min_ns,max_ns\n");

    report_stats("key_generation", keygen_samples, iterations, csv);
    report_stats("signing", sign_samples, iterations, csv);
    report_stats("verification", verify_samples, iterations, csv);

    fclose(csv);

    printf("\nCSV saved to results/mldsa65_latency_refined.csv\n");

    OPENSSL_free(signatures);
    EVP_PKEY_free(keypair);

    free(keygen_samples);
    free(sign_samples);
    free(verify_samples);

    return EXIT_SUCCESS;
}
