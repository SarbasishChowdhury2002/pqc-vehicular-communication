#define _GNU_SOURCE

#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/crypto.h>

#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define ALGORITHM "ML-DSA-65"
#define MESSAGE_SIZE 256U
#define SIGNATURE_SIZE 3309U
#define INPUT_POOL_SIZE 256U
#define WARMUP_ITERATIONS 500U
#define MEASURED_ITERATIONS 1000U
#define WORKER_CPU 8

static const size_t mutation_offsets[4] = {0U, 1U, 827U, 1654U};

typedef struct {
    unsigned char message[MESSAGE_SIZE];
    unsigned char signature[SIGNATURE_SIZE];
} Input;

typedef struct {
    EVP_PKEY *key;
    const Input *pool;
    int rotating;
    clockid_t clock_id;
    uint64_t samples[MEASURED_ITERATIONS];
    int failed;
} TrialArgs;

static void fail(const char *message)
{
    fprintf(stderr, "ERROR: %s\n", message);
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

static void pin_current_thread(void)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(WORKER_CPU, &set);

    int rc = pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
    if (rc != 0) {
        fprintf(stderr, "ERROR: could not pin thread to CPU %d: %s\n",
                WORKER_CPU, strerror(rc));
        exit(EXIT_FAILURE);
    }
}

static EVP_PKEY *generate_key(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, ALGORITHM, NULL);
    EVP_PKEY *key = NULL;

    if (ctx == NULL)
        fail("EVP_PKEY_CTX_new_from_name failed");
    if (EVP_PKEY_keygen_init(ctx) <= 0)
        fail("EVP_PKEY_keygen_init failed");
    if (EVP_PKEY_generate(ctx, &key) <= 0)
        fail("EVP_PKEY_generate failed");

    EVP_PKEY_CTX_free(ctx);
    return key;
}

static void prepare_pool(EVP_PKEY *key, Input *pool)
{
    for (size_t i = 0; i < INPUT_POOL_SIZE; i++) {
        for (size_t j = 0; j < MESSAGE_SIZE; j++)
            pool[i].message[j] = (unsigned char)((i * 31U + j * 17U + (i >> 2)) & 0xffU);

        EVP_MD_CTX *sign_ctx = EVP_MD_CTX_new();
        if (sign_ctx == NULL)
            fail("EVP_MD_CTX_new failed during signing");

        if (EVP_DigestSignInit_ex(sign_ctx, NULL, NULL, NULL, NULL,
                                  key, NULL) <= 0)
            fail("EVP_DigestSignInit_ex failed");

        size_t signature_length = sizeof(pool[i].signature);
        if (EVP_DigestSign(sign_ctx, pool[i].signature, &signature_length,
                           pool[i].message, sizeof(pool[i].message)) <= 0)
            fail("EVP_DigestSign failed");

        EVP_MD_CTX_free(sign_ctx);

        if (signature_length != SIGNATURE_SIZE)
            fail("Unexpected ML-DSA-65 signature length");

        pool[i].signature[mutation_offsets[i % 4U]] ^= 0x01U;
    }

    /* Confirm every prepared mutation is rejected before timing. */
    for (size_t i = 0; i < INPUT_POOL_SIZE; i++) {
        EVP_MD_CTX *verify_ctx = EVP_MD_CTX_new();
        if (verify_ctx == NULL)
            fail("EVP_MD_CTX_new failed during pre-validation");

        if (EVP_DigestVerifyInit_ex(verify_ctx, NULL, NULL, NULL, NULL,
                                    key, NULL) <= 0)
            fail("EVP_DigestVerifyInit_ex failed during pre-validation");

        int rc = EVP_DigestVerify(verify_ctx, pool[i].signature,
                                  SIGNATURE_SIZE, pool[i].message,
                                  MESSAGE_SIZE);
        EVP_MD_CTX_free(verify_ctx);
        ERR_clear_error();

        if (rc != 0)
            fail("A prepared mutated signature was not rejected");
    }
}

static int64_t elapsed_ns(const struct timespec *start,
                          const struct timespec *end)
{
    return (int64_t)(end->tv_sec - start->tv_sec) * INT64_C(1000000000)
         + (int64_t)(end->tv_nsec - start->tv_nsec);
}

static int compare_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static uint64_t percentile(const uint64_t *sorted, size_t n, double p)
{
    size_t index = (size_t)ceil(p * (double)n) - 1U;
    if (index >= n)
        index = n - 1U;
    return sorted[index];
}

static void report_stats(const char *label, const uint64_t *samples)
{
    uint64_t sorted[MEASURED_ITERATIONS];
    memcpy(sorted, samples, sizeof(sorted));
    qsort(sorted, MEASURED_ITERATIONS, sizeof(sorted[0]), compare_u64);

    long double sum = 0.0L;
    for (size_t i = 0; i < MEASURED_ITERATIONS; i++)
        sum += (long double)samples[i];

    printf("%-34s mean=%8.2f us median=%8.2f us "
           "p95=%8.2f us p99=%8.2f us min=%8.2f us max=%8.2f us\n",
           label,
           (double)(sum / (long double)MEASURED_ITERATIONS) / 1000.0,
           (double)percentile(sorted, MEASURED_ITERATIONS, 0.50) / 1000.0,
           (double)percentile(sorted, MEASURED_ITERATIONS, 0.95) / 1000.0,
           (double)percentile(sorted, MEASURED_ITERATIONS, 0.99) / 1000.0,
           (double)sorted[0] / 1000.0,
           (double)sorted[MEASURED_ITERATIONS - 1U] / 1000.0);
}

static void run_trials(TrialArgs *args)
{
    for (size_t i = 0; i < WARMUP_ITERATIONS + MEASURED_ITERATIONS; i++) {
        size_t index = args->rotating ? (i % INPUT_POOL_SIZE) : 3U;
        const Input *input = &args->pool[index];

        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        if (ctx == NULL) {
            args->failed = 1;
            return;
        }

        if (EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL,
                                    args->key, NULL) <= 0) {
            EVP_MD_CTX_free(ctx);
            args->failed = 1;
            return;
        }

        struct timespec start, end;
        if (clock_gettime(args->clock_id, &start) != 0) {
            EVP_MD_CTX_free(ctx);
            args->failed = 1;
            return;
        }

        int verify_rc = EVP_DigestVerify(ctx, input->signature,
                                         SIGNATURE_SIZE, input->message,
                                         MESSAGE_SIZE);

        if (clock_gettime(args->clock_id, &end) != 0) {
            EVP_MD_CTX_free(ctx);
            args->failed = 1;
            return;
        }

        EVP_MD_CTX_free(ctx);
        ERR_clear_error();

        if (verify_rc != 0) {
            args->failed = 1;
            return;
        }

        if (i >= WARMUP_ITERATIONS) {
            int64_t duration = elapsed_ns(&start, &end);
            if (duration < 0) {
                args->failed = 1;
                return;
            }
            args->samples[i - WARMUP_ITERATIONS] = (uint64_t)duration;
        }
    }
}

static void *worker_entry(void *opaque)
{
    TrialArgs *args = opaque;

    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(WORKER_CPU, &set);
    int rc = pthread_setaffinity_np(pthread_self(), sizeof(set), &set);
    if (rc != 0) {
        fprintf(stderr, "ERROR: worker affinity failed: %s\n", strerror(rc));
        args->failed = 1;
        return NULL;
    }

    run_trials(args);
    return NULL;
}

static void run_case(const char *label, EVP_PKEY *key, const Input *pool,
                     int rotating, clockid_t clock_id, int use_worker)
{
    TrialArgs args;
    memset(&args, 0, sizeof(args));
    args.key = key;
    args.pool = pool;
    args.rotating = rotating;
    args.clock_id = clock_id;

    if (use_worker) {
        pthread_t thread;
        int rc = pthread_create(&thread, NULL, worker_entry, &args);
        if (rc != 0) {
            fprintf(stderr, "ERROR: pthread_create failed: %s\n", strerror(rc));
            exit(EXIT_FAILURE);
        }
        rc = pthread_join(thread, NULL);
        if (rc != 0) {
            fprintf(stderr, "ERROR: pthread_join failed: %s\n", strerror(rc));
            exit(EXIT_FAILURE);
        }
    } else {
        run_trials(&args);
    }

    if (args.failed)
        fail("Calibration verification failed");

    report_stats(label, args.samples);
}

int main(void)
{
    printf("ML-DSA-65 verification calibration\n");
    printf("OpenSSL: %s\n", OpenSSL_version(OPENSSL_VERSION));
    printf("CPU affinity: logical CPU %d\n", WORKER_CPU);
    printf("Warm-up: %u | measured: %u | input pool: %u\n\n",
           WARMUP_ITERATIONS, MEASURED_ITERATIONS, INPUT_POOL_SIZE);

    pin_current_thread();

    EVP_PKEY *key = generate_key();
    Input *pool = calloc(INPUT_POOL_SIZE, sizeof(*pool));
    if (pool == NULL)
        fail("Could not allocate input pool");

    printf("Preparing and pre-validating %u distinct mutated signatures...\n",
           INPUT_POOL_SIZE);
    prepare_pool(key, pool);
    printf("Input preparation and pre-validation passed.\n\n");

    printf("Each case creates and initializes a fresh EVP_MD_CTX outside "
           "the timed interval.\n");
    printf("Only EVP_DigestVerify() is timed. Invalid results are checked "
           "and the OpenSSL error queue is cleared outside timing.\n\n");

    run_case("MAIN fixed / MONOTONIC_RAW", key, pool, 0,
             CLOCK_MONOTONIC_RAW, 0);
    run_case("MAIN fixed / MONOTONIC", key, pool, 0,
             CLOCK_MONOTONIC, 0);
    run_case("WORKER fixed / MONOTONIC_RAW", key, pool, 0,
             CLOCK_MONOTONIC_RAW, 1);
    run_case("WORKER fixed / MONOTONIC", key, pool, 0,
             CLOCK_MONOTONIC, 1);
    run_case("WORKER rotating / MONOTONIC_RAW", key, pool, 1,
             CLOCK_MONOTONIC_RAW, 1);
    run_case("WORKER rotating / MONOTONIC", key, pool, 1,
             CLOCK_MONOTONIC, 1);

    free(pool);
    EVP_PKEY_free(key);

    printf("\nAll calibration cases completed successfully.\n");
    return EXIT_SUCCESS;
}
