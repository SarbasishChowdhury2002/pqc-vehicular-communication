#define _GNU_SOURCE

#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>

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
#define MUTATION_CASES 6

static const size_t MUTATION_OFFSETS[MUTATION_CASES] = {
    0, 1, 827, 1654, 3307, 3308
};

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




/*
 * Benchmark one verification scenario.
 *
 * expected_valid = 1: signature must be accepted.
 * expected_valid = 0: signature must be rejected.
 *
 * Context creation and initialization are excluded from timing.
 * Only EVP_DigestVerify() is measured.
 */
static void benchmark_verify_case(
    const char *operation,
    EVP_PKEY *keypair,
    const unsigned char *message,
    size_t message_length,
    const unsigned char *signature,
    size_t signature_length,
    int expected_valid,
    double *samples,
    size_t count)
{
    for (size_t i = 0; i < WARMUP_ITERATIONS + count; i++) {

        EVP_MD_CTX *ctx = EVP_MD_CTX_new();

        if (!ctx)
            fail("Could not create verification context");

        if (EVP_DigestVerifyInit_ex(
                ctx, NULL, NULL, NULL, NULL, keypair, NULL) <= 0)
            fail("Verification initialization failed");

        struct timespec start, end;

        clock_gettime(CLOCK_MONOTONIC_RAW, &start);

        int result = EVP_DigestVerify(
            ctx, signature, signature_length,
            message, message_length);

        clock_gettime(CLOCK_MONOTONIC_RAW, &end);

        if (expected_valid && result != 1) {
            EVP_MD_CTX_free(ctx);
            fail("Expected valid signature was rejected");
        }

        if (!expected_valid && result != 0) {
            EVP_MD_CTX_free(ctx);
            fail("Invalid signature verification returned an unexpected result");
        }

        if (i >= WARMUP_ITERATIONS) {
            samples[i - WARMUP_ITERATIONS] =
                elapsed_ns(start, end);
        }

        EVP_MD_CTX_free(ctx);

        if (!expected_valid)
            ERR_clear_error();
    }

    printf("%s: ALL CHECKS PASSED\n", operation);
}


/*
 * Benchmark independently generated random signature byte strings.
 * The warm-up uses the first random input.
 * Each measured iteration uses a different random input.
 */
static void benchmark_verify_random_case(
    EVP_PKEY *keypair,
    const unsigned char *message,
    size_t message_length,
    const unsigned char *random_signatures,
    size_t signature_length,
    double *samples,
    size_t count)
{
    for (size_t i = 0; i < WARMUP_ITERATIONS + count; i++) {

        EVP_MD_CTX *ctx = EVP_MD_CTX_new();

        if (!ctx)
            fail("Could not create random verification context");

        if (EVP_DigestVerifyInit_ex(
                ctx, NULL, NULL, NULL, NULL, keypair, NULL) <= 0)
            fail("Random verification initialization failed");

        size_t index = (i < WARMUP_ITERATIONS)
            ? 0 : i - WARMUP_ITERATIONS;

        const unsigned char *signature =
            random_signatures + index * signature_length;

        struct timespec start, end;

        clock_gettime(CLOCK_MONOTONIC_RAW, &start);

        int result = EVP_DigestVerify(
            ctx, signature, signature_length,
            message, message_length);

        clock_gettime(CLOCK_MONOTONIC_RAW, &end);

        if (result != 0) {
            EVP_MD_CTX_free(ctx);
            fail("Random signature was not rejected as expected");
        }

        if (i >= WARMUP_ITERATIONS) {
            samples[i - WARMUP_ITERATIONS] =
                elapsed_ns(start, end);
        }

        EVP_MD_CTX_free(ctx);
        ERR_clear_error();
    }

    printf("independent_random_signatures: ALL CHECKS PASSED\n");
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

    double *modified_signature_samples =
    calloc(iterations, sizeof(double));

    double *modified_message_samples =
        calloc(iterations, sizeof(double));

    double *random_signature_samples =
        calloc(iterations, sizeof(double));

    double *valid_case_samples =
        calloc(iterations, sizeof(double));


    double *mutation_samples[MUTATION_CASES] = {NULL};

    for (size_t m = 0; m < MUTATION_CASES; m++) {
        mutation_samples[m] = calloc(iterations, sizeof(double));

        if (!mutation_samples[m])
            fail("Could not allocate mutation timing samples");
    }


    if (!keygen_samples || !sign_samples || !verify_samples ||
            !modified_signature_samples || !modified_message_samples ||
            !random_signature_samples || !valid_case_samples)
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


    /* Prepare inputs for the additional verification scenarios. */

    unsigned char modified_signature[3309];
    unsigned char modified_message[MESSAGE_SIZE];

    if (iterations > SIZE_MAX / signature_length)
        fail("Random signature storage size overflow");

    unsigned char *random_signatures =
        OPENSSL_malloc(iterations * signature_length);

    if (!random_signatures)
        fail("Could not allocate random signatures");

    /* Generate independent random inputs before measurement. */
    for (size_t i = 0; i < iterations; i++) {

        if (RAND_bytes(
                random_signatures + i * signature_length,
                (int)signature_length) != 1)
            fail("Random signature generation failed");
    }

    printf("Generated %zu independent random signature inputs.\n",
        iterations);

    memcpy(modified_signature, signatures, signature_length);

    modified_signature[signature_length / 2] ^= 0x01;

    memcpy(modified_message, message, MESSAGE_SIZE);

    modified_message[0] ^= 0x01;

    //if (RAND_bytes(random_signature, (int)signature_length) != 1)
    //    fail("Random signature generation failed");


    /* Confirm the expected ML-DSA-65 signature size. */
    if (signature_length != sizeof(modified_signature))
        fail("Unexpected ML-DSA-65 signature size");



    unsigned char mutation_signatures[MUTATION_CASES][3309];

    for (size_t m = 0; m < MUTATION_CASES; m++) {
        memcpy(
            mutation_signatures[m],
            signatures,
            signature_length
        );

        mutation_signatures[m][MUTATION_OFFSETS[m]] ^= 0x01;
    }


    printf("\nOriginal hint cumulative-count bytes:\n");
    for (size_t j = 3303; j <= 3308; j++)
        printf("offset %zu = %u\n", j, (unsigned)signatures[j]);


    printf("\nHint position bytes around polynomial boundary:\n");
    for (size_t j = 28; j <= 42; j++) {
        printf("position_index=%zu, signature_offset=%zu, value=%u\n",
               j, 3248 + j, (unsigned)signatures[3248 + j]);
    }

    printf("\nMutated final count bytes:\n");
    printf("offset 3307: %u -> %u\n",
           (unsigned)signatures[3307],
           (unsigned)mutation_signatures[4][3307]);
    printf("offset 3308: %u -> %u\n",
           (unsigned)signatures[3308],
           (unsigned)mutation_signatures[5][3308]);

    printf("Prepared %d signature mutation cases.\n", MUTATION_CASES);


    /* Scenario 1: Valid signature and original message. */
    benchmark_verify_case(
        "valid_signature",
        keypair,
        message,
        MESSAGE_SIZE,
        signatures,
        signature_length,
        1,
        valid_case_samples,
        iterations);

    /* Scenario 2: Modified signature and original message. */
    benchmark_verify_case(
        "modified_signature",
        keypair,
        message,
        MESSAGE_SIZE,
        modified_signature,
        signature_length,
        0,
        modified_signature_samples,
        iterations);

    /* Scenario 3: Valid signature and modified message. */
    benchmark_verify_case(
        "modified_message",
        keypair,
        modified_message,
        MESSAGE_SIZE,
        signatures,
        signature_length,
        0,
        modified_message_samples,
        iterations);

    /* Scenario 4: Random signature and original message. */
    benchmark_verify_random_case(
        keypair,
        message,
        MESSAGE_SIZE,
        random_signatures,
        signature_length,
        random_signature_samples,
        iterations);



    /* Benchmark six single-bit signature mutation positions. */

    for (size_t m = 0; m < MUTATION_CASES; m++) {

        char operation[64];

        snprintf(
            operation,
            sizeof(operation),
            "mutation_offset_%zu",
            MUTATION_OFFSETS[m]
        );

        benchmark_verify_case(
            operation,
            keypair,
            message,
            MESSAGE_SIZE,
            mutation_signatures[m],
            signature_length,
            0,
            mutation_samples[m],
            iterations
        );
    }



    printf("\nCorrectness verification: ALL PASSED\n");

    test_tampered_message(
        keypair, message, MESSAGE_SIZE,
        signatures, signature_length);
    

    
    /* Write individual measurements before report_stats sorts arrays. */

    FILE *raw_csv =
        fopen("results/mldsa65_mutation_benchmark_raw.csv", "w");

    if (!raw_csv)
        fail("Could not open verification raw CSV");

    fprintf(raw_csv, "operation,iteration,latency_ns\n");

    write_raw_samples(raw_csv, "key_generation",
                    keygen_samples, iterations);

    write_raw_samples(raw_csv, "signing",
                    sign_samples, iterations);

    write_raw_samples(raw_csv, "original_valid_verification",
                    verify_samples, iterations);

    write_raw_samples(raw_csv, "valid_signature",
                    valid_case_samples, iterations);

    write_raw_samples(raw_csv, "modified_signature",
                    modified_signature_samples, iterations);

    write_raw_samples(raw_csv, "modified_message",
                    modified_message_samples, iterations);

    write_raw_samples(raw_csv, "random_signature",
                    random_signature_samples, iterations);




    for (size_t m = 0; m < MUTATION_CASES; m++) {

        char operation[64];

        snprintf(
            operation,
            sizeof(operation),
            "mutation_offset_%zu",
            MUTATION_OFFSETS[m]
        );

        write_raw_samples(
            raw_csv,
            operation,
            mutation_samples[m],
            iterations
        );
    }



    fclose(raw_csv);

    printf("\nRaw verification samples saved.\n");


    /* Write aggregate statistics. */

    FILE *csv =
        fopen("results/mldsa65_mutation_benchmark_summary.csv", "w");

    if (!csv)
        fail("Could not open verification summary CSV");

    fprintf(csv,
            "operation,iterations,mean_ns,median_ns,stddev_ns,"
            "p95_ns,p99_ns,min_ns,max_ns\n");

    report_stats("key_generation", keygen_samples, iterations, csv);
    report_stats("signing", sign_samples, iterations, csv);
    report_stats("original_valid_verification",
                verify_samples, iterations, csv);

    report_stats("valid_signature",
                valid_case_samples, iterations, csv);

    report_stats("modified_signature",
                modified_signature_samples, iterations, csv);

    report_stats("modified_message",
                modified_message_samples, iterations, csv);

    report_stats("random_signature",
                random_signature_samples, iterations, csv);



    for (size_t m = 0; m < MUTATION_CASES; m++) {

        char operation[64];

        snprintf(
            operation,
            sizeof(operation),
            "mutation_offset_%zu",
            MUTATION_OFFSETS[m]
        );

        report_stats(
            operation,
            mutation_samples[m],
            iterations,
            csv
        );
    }

    fclose(csv);

    printf("\nVerification summary saved.\n");


    OPENSSL_free(signatures);
    EVP_PKEY_free(keypair);
    OPENSSL_free(random_signatures);

    free(keygen_samples);
    free(sign_samples);
    free(verify_samples);
    free(modified_signature_samples);
    free(modified_message_samples);
    free(random_signature_samples);
    free(valid_case_samples);

    for (size_t m = 0; m < MUTATION_CASES; m++) {
        free(mutation_samples[m]);
    }

    return EXIT_SUCCESS;
}
