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
#define DEFAULT_ITERATIONS 1000
#define WARMUP_ITERATIONS 500
#define MESSAGE_SIZE 256
#define MUTATION_CASES 6
#define SIGNATURE_SIZE_EXPECTED 3309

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

static EVP_PKEY *generate_keypair(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, ALGORITHM, NULL);
    EVP_PKEY *keypair = NULL;

    if (ctx == NULL)
        fail("Could not create ML-DSA key-generation context");
    if (EVP_PKEY_keygen_init(ctx) <= 0)
        fail("ML-DSA key-generation initialization failed");
    if (EVP_PKEY_generate(ctx, &keypair) <= 0)
        fail("ML-DSA key generation failed");

    EVP_PKEY_CTX_free(ctx);
    return keypair;
}

/* Create distinct, deterministic 256-byte messages for each signature ID. */
static void create_message(unsigned char *message, size_t id)
{
    memset(message, 0, MESSAGE_SIZE);
    for (size_t b = 0; b < sizeof(uint64_t); b++)
        message[b] = (unsigned char)((uint64_t)id >> (8 * b));

    for (size_t j = sizeof(uint64_t); j < MESSAGE_SIZE; j++)
        message[j] = (unsigned char)((id * 131u + j * 17u + (id >> 3)) & 0xffu);
}

/* Signing is performed before the verification measurements begin. */
static void sign_message(EVP_PKEY *keypair,
                         const unsigned char *message,
                         unsigned char *signature,
                         size_t signature_capacity,
                         size_t *signature_length)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL)
        fail("Could not create signing context");

    if (EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, keypair, NULL) <= 0) {
        EVP_MD_CTX_free(ctx);
        fail("ML-DSA signing initialization failed");
    }

    *signature_length = signature_capacity;
    int result = EVP_DigestSign(ctx, signature, signature_length,
                                message, MESSAGE_SIZE);
    EVP_MD_CTX_free(ctx);

    if (result <= 0)
        fail("ML-DSA signing failed");
    if (*signature_length != signature_capacity)
        fail("Unexpected ML-DSA signature length");
}

/* Context creation/init is outside the timed interval. */
static double verify_and_time(EVP_PKEY *keypair,
                              const unsigned char *message,
                              const unsigned char *signature,
                              size_t signature_length,
                              int expected_valid)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL)
        fail("Could not create verification context");

    if (EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL,
                                keypair, NULL) <= 0) {
        EVP_MD_CTX_free(ctx);
        fail("ML-DSA verification initialization failed");
    }

    struct timespec start, end;
    clock_gettime(CLOCK_MONOTONIC_RAW, &start);
    int result = EVP_DigestVerify(ctx, signature, signature_length,
                                  message, MESSAGE_SIZE);
    clock_gettime(CLOCK_MONOTONIC_RAW, &end);

    EVP_MD_CTX_free(ctx);

    if (expected_valid && result != 1)
        fail("A generated valid signature was rejected");
    if (!expected_valid && result != 0)
        fail("A mutated signature was not rejected as expected");
    if (!expected_valid)
        ERR_clear_error();

    return elapsed_ns(start, end);
}


#define MLDSA65_HINT_POSITIONS_OFFSET 3248
#define MLDSA65_HINT_POSITIONS_BYTES 55
#define MLDSA65_HINT_COUNTS_OFFSET 3303
#define MLDSA65_HINT_POLYNOMIALS 6

typedef enum {
    HINT_VALID = 0,
    HINT_INVALID_COUNT_DECREASE,
    HINT_INVALID_COUNT_RANGE,
    HINT_INVALID_POSITION_ORDER,
    HINT_INVALID_PADDING
} hint_status_t;

typedef struct {
    hint_status_t status;
    int polynomial_index;
    int coeff_index;
    int previous_position;
    int current_position;
} hint_diagnostic_t;

static const char *hint_status_name(hint_status_t status)
{
    switch (status) {
    case HINT_VALID: return "HINT_VALID";
    case HINT_INVALID_COUNT_DECREASE: return "HINT_INVALID_COUNT_DECREASE";
    case HINT_INVALID_COUNT_RANGE: return "HINT_INVALID_COUNT_RANGE";
    case HINT_INVALID_POSITION_ORDER: return "HINT_INVALID_POSITION_ORDER";
    case HINT_INVALID_PADDING: return "HINT_INVALID_PADDING";
    default: return "HINT_UNKNOWN";
    }
}

/*
 * Diagnostic mirror of OpenSSL 3.5.9 hint_bits_decode() for ML-DSA-65.
 * This checks only the encoded hint region, not c_tilde/z decoding or
 * the mathematical ML-DSA verification equation.
 */
static hint_diagnostic_t classify_hint_encoding(const unsigned char *signature)
{
    hint_diagnostic_t d = { HINT_VALID, -1, -1, -1, -1 };
    const unsigned char *positions =
        signature + MLDSA65_HINT_POSITIONS_OFFSET;
    const unsigned char *limits =
        signature + MLDSA65_HINT_COUNTS_OFFSET;
    size_t coeff_index = 0;

    for (size_t poly = 0; poly < MLDSA65_HINT_POLYNOMIALS; poly++) {
        unsigned int limit = limits[poly];
        int last = -1;

        if (limit < coeff_index) {
            d.status = HINT_INVALID_COUNT_DECREASE;
            d.polynomial_index = (int)poly;
            d.coeff_index = (int)coeff_index;
            return d;
        }
        if (limit > MLDSA65_HINT_POSITIONS_BYTES) {
            d.status = HINT_INVALID_COUNT_RANGE;
            d.polynomial_index = (int)poly;
            d.coeff_index = (int)coeff_index;
            return d;
        }

        while (coeff_index < limit) {
            int byte = positions[coeff_index++];
            if (last >= 0 && byte <= last) {
                d.status = HINT_INVALID_POSITION_ORDER;
                d.polynomial_index = (int)poly;
                d.coeff_index = (int)(coeff_index - 1);
                d.previous_position = last;
                d.current_position = byte;
                return d;
            }
            last = byte;
        }
    }

    for (; coeff_index < MLDSA65_HINT_POSITIONS_BYTES; coeff_index++) {
        if (positions[coeff_index] != 0) {
            d.status = HINT_INVALID_PADDING;
            d.coeff_index = (int)coeff_index;
            d.current_position = positions[coeff_index];
            return d;
        }
    }

    return d;
}

static void write_hex(FILE *out, const unsigned char *data, size_t length)
{
    for (size_t i = 0; i < length; i++)
        fprintf(out, "%02x", data[i]);
}

static void report_stats(const char *operation, double *samples,
                         size_t count, FILE *summary)
{
    double sum = 0.0;
    double variance = 0.0;

    for (size_t i = 0; i < count; i++)
        sum += samples[i];
    double mean = sum / (double)count;

    for (size_t i = 0; i < count; i++) {
        double d = samples[i] - mean;
        variance += d * d;
    }
    double stddev = count > 1 ? sqrt(variance / (double)(count - 1)) : 0.0;

    qsort(samples, count, sizeof(double), compare_double);
    double median = (count % 2 == 0)
        ? (samples[count / 2 - 1] + samples[count / 2]) / 2.0
        : samples[count / 2];
    size_t p95_index = (size_t)ceil(0.95 * (double)count) - 1;
    size_t p99_index = (size_t)ceil(0.99 * (double)count) - 1;

    printf("\n%s (%zu samples)\n", operation, count);
    printf("  Mean       : %.2f ns\n", mean);
    printf("  Median     : %.2f ns\n", median);
    printf("  Std. dev.  : %.2f ns\n", stddev);
    printf("  P95        : %.2f ns\n", samples[p95_index]);
    printf("  P99        : %.2f ns\n", samples[p99_index]);
    printf("  Minimum    : %.2f ns\n", samples[0]);
    printf("  Maximum    : %.2f ns\n", samples[count - 1]);

    fprintf(summary, "%s,%zu,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f,%.2f\n",
            operation, count, mean, median, stddev,
            samples[p95_index], samples[p99_index],
            samples[0], samples[count - 1]);
}

int main(int argc, char **argv)
{
    size_t iterations = DEFAULT_ITERATIONS;

    if (argc > 1) {
        char *end = NULL;
        unsigned long long parsed = strtoull(argv[1], &end, 10);
        if (end == argv[1] || *end != '\0' || parsed < 2 || parsed > SIZE_MAX) {
            fprintf(stderr, "Usage: %s [number_of_signatures >= 2]\n", argv[0]);
            return EXIT_FAILURE;
        }
        iterations = (size_t)parsed;
    }

    if (iterations > SIZE_MAX / MESSAGE_SIZE ||
        iterations > SIZE_MAX / SIGNATURE_SIZE_EXPECTED ||
        iterations > SIZE_MAX / MUTATION_CASES / SIGNATURE_SIZE_EXPECTED ||
        iterations > SIZE_MAX / MUTATION_CASES / sizeof(double))
        fail("Requested population is too large");

    printf("ML-DSA-65 multi-signature mutation population experiment\n");
    printf("Signatures/messages: %zu\n", iterations);
    printf("Mutation positions: %d\n", MUTATION_CASES);
    printf("Warm-up verification calls: %d\n", WARMUP_ITERATIONS);
    printf("Message size: %d bytes\n", MESSAGE_SIZE);

    EVP_PKEY *keypair = generate_keypair();
    int key_signature_size = EVP_PKEY_get_size(keypair);
    if (key_signature_size != SIGNATURE_SIZE_EXPECTED)
        fail("Unexpected ML-DSA-65 signature size");
    const size_t signature_length = (size_t)key_signature_size;

    unsigned char *messages = OPENSSL_malloc(iterations * MESSAGE_SIZE);
    unsigned char *signatures = OPENSSL_malloc(iterations * signature_length);
    unsigned char *mutations = OPENSSL_malloc(
        iterations * MUTATION_CASES * signature_length);
    double *samples = calloc(iterations * MUTATION_CASES, sizeof(double));

    if (messages == NULL || signatures == NULL || mutations == NULL || samples == NULL)
        fail("Could not allocate experiment buffers");

    printf("\nGenerating distinct messages and valid signatures...\n");
    for (size_t i = 0; i < iterations; i++) {
        unsigned char *message = messages + i * MESSAGE_SIZE;
        unsigned char *signature = signatures + i * signature_length;
        size_t produced_length = 0;

        create_message(message, i);
        sign_message(keypair, message, signature, signature_length, &produced_length);

        /* Verify each generated signature once before preparing mutations. */
        (void)verify_and_time(keypair, message, signature, signature_length, 1);

        for (size_t m = 0; m < MUTATION_CASES; m++) {
            unsigned char *mutated = mutations
                + (i * MUTATION_CASES + m) * signature_length;
            memcpy(mutated, signature, signature_length);
            mutated[MUTATION_OFFSETS[m]] ^= 0x01;
        }
    }
    printf("Generated and validated %zu valid signatures.\n", iterations);
    printf("Prepared %zu mutated signature inputs.\n", iterations * MUTATION_CASES);

    printf("\nRunning warm-up verification calls...\n");
    for (size_t w = 0; w < WARMUP_ITERATIONS; w++) {
        size_t i = (w / MUTATION_CASES) % iterations;
        size_t m = w % MUTATION_CASES;
        const unsigned char *message = messages + i * MESSAGE_SIZE;
        const unsigned char *mutated = mutations
            + (i * MUTATION_CASES + m) * signature_length;
        (void)verify_and_time(keypair, message, mutated, signature_length, 0);
    }

    printf("\nMeasuring mutated-signature verification...\n");
    /* Rotate mutation order for each signature to reduce fixed order bias. */
    for (size_t i = 0; i < iterations; i++) {
        const unsigned char *message = messages + i * MESSAGE_SIZE;
        for (size_t step = 0; step < MUTATION_CASES; step++) {
            size_t m = (step + i) % MUTATION_CASES;
            const unsigned char *mutated = mutations
                + (i * MUTATION_CASES + m) * signature_length;
            samples[m * iterations + i] = verify_and_time(
                keypair, message, mutated, signature_length, 0);
        }
    }

    FILE *raw = fopen("results/mldsa65_mutation_population_instrumented_raw.csv", "w");
    if (raw == NULL)
        fail("Could not open population raw CSV; check that results/ exists");
    fprintf(raw,
            "signature_id,mutation_offset,original_byte,mutated_byte,"
            "hint_status,failing_polynomial,coeff_index,previous_position,"
            "current_position,positions_hex,original_counts_hex,"
            "mutated_counts_hex,latency_ns\n");
    for (size_t i = 0; i < iterations; i++) {
        const unsigned char *signature = signatures + i * signature_length;
        for (size_t m = 0; m < MUTATION_CASES; m++) {
            size_t offset = MUTATION_OFFSETS[m];
            const unsigned char *mutated = mutations
                + (i * MUTATION_CASES + m) * signature_length;
            unsigned int original_byte = signature[offset];
            unsigned int mutated_byte = mutated[offset];
            hint_diagnostic_t diag = classify_hint_encoding(mutated);
            const unsigned char *positions =
                mutated + MLDSA65_HINT_POSITIONS_OFFSET;
            const unsigned char *original_counts =
                signature + MLDSA65_HINT_COUNTS_OFFSET;
            const unsigned char *mutated_counts =
                mutated + MLDSA65_HINT_COUNTS_OFFSET;

            fprintf(raw, "%zu,%zu,%u,%u,%s,%d,%d,%d,%d,",
                    i + 1, offset, original_byte, mutated_byte,
                    hint_status_name(diag.status), diag.polynomial_index,
                    diag.coeff_index, diag.previous_position,
                    diag.current_position);
            write_hex(raw, positions, MLDSA65_HINT_POSITIONS_BYTES);
            fputc(',', raw);
            write_hex(raw, original_counts, MLDSA65_HINT_POLYNOMIALS);
            fputc(',', raw);
            write_hex(raw, mutated_counts, MLDSA65_HINT_POLYNOMIALS);
            fprintf(raw, ",%.2f\n", samples[m * iterations + i]);
        }
    }
    fclose(raw);

    FILE *summary = fopen("results/mldsa65_mutation_population_instrumented_summary.csv", "w");
    if (summary == NULL)
        fail("Could not open population summary CSV");
    fprintf(summary, "operation,samples,mean_ns,median_ns,stddev_ns,p95_ns,p99_ns,min_ns,max_ns\n");

    printf("\nAll %zu mutated-signature verifications were rejected as expected.\n",
           iterations * MUTATION_CASES);
    for (size_t m = 0; m < MUTATION_CASES; m++) {
        char operation[64];
        snprintf(operation, sizeof(operation), "mutation_offset_%zu",
                 MUTATION_OFFSETS[m]);
        report_stats(operation, samples + m * iterations, iterations, summary);
    }
    fclose(summary);

    printf("\nRaw samples: results/mldsa65_mutation_population_instrumented_raw.csv\n");
    printf("Summary:     results/mldsa65_mutation_population_instrumented_summary.csv\n");

    free(samples);
    OPENSSL_free(mutations);
    OPENSSL_free(signatures);
    OPENSSL_free(messages);
    EVP_PKEY_free(keypair);
    return EXIT_SUCCESS;
}
