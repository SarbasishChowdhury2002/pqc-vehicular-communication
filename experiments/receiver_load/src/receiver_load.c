#define _GNU_SOURCE

#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/rand.h>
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
#include <unistd.h>

#define ALGORITHM "ML-DSA-65"
#define MESSAGE_SIZE 256U
#define SIGNATURE_SIZE 3309U
#define INPUT_POOL_SIZE 256U
#define DEFAULT_QUEUE_CAPACITY 1024U
#define DEFAULT_CPU 8
#define DEFAULT_WARMUP_SECONDS 5.0
#define DEFAULT_DURATION_SECONDS 30.0
#define MAX_PLANNED_MESSAGES 2000000ULL
#define MUTATION_COUNT 4U

static const size_t mutation_offsets[MUTATION_COUNT] = {0U, 1U, 827U, 1654U};

typedef enum {
    SCENARIO_C1 = 1,
    SCENARIO_C2,
    SCENARIO_C3,
    SCENARIO_C4
} Scenario;

typedef enum {
    CLASS_VALID = 1,
    CLASS_RANDOM_INVALID,
    CLASS_EXPENSIVE_INVALID
} TrafficClass;

typedef struct {
    unsigned char message[MESSAGE_SIZE];
    unsigned char valid_signature[SIGNATURE_SIZE];
    unsigned char random_signature[SIGNATURE_SIZE];
    unsigned char expensive_signature[SIGNATURE_SIZE];
    size_t mutation_offset;
} InputSet;

typedef struct {
    const unsigned char *message;
    const unsigned char *signature;
    int expected_valid;
    TrafficClass traffic_class;
    uint64_t sequence_id;
    int64_t scheduled_arrival_ns;
    int64_t enqueue_attempt_ns;
    int64_t enqueued_ns;
    struct Result *result;
} WorkItem;

typedef struct Result {
    uint64_t sequence_id;
    TrafficClass traffic_class;
    int64_t scheduled_arrival_ns;
    int64_t enqueue_attempt_ns;
    int64_t enqueued_ns;
    int64_t dequeue_ns;
    int64_t verification_start_ns;
    int64_t verification_end_ns;
    int64_t completion_ns;
    uint64_t queue_wait_ns;
    uint64_t verification_latency_ns;
    uint64_t service_time_ns;
    int expected_valid;
    int actual_valid;
    char status[16];
} Result;

typedef struct {
    WorkItem *items;
    size_t capacity;
    size_t head;
    size_t tail;
    size_t count;
    pthread_mutex_t mutex;
    pthread_cond_t not_empty;
    pthread_cond_t drained;
    int stopping;
    int worker_busy;
    int fatal_error;
    char fatal_message[256];
    uint64_t enqueued;
    uint64_t dropped;
    uint64_t completed;
    uint64_t shutdown_discarded;
    size_t backlog_at_arrival_end;
    pthread_t worker;
    int cpu_id;
    EVP_PKEY *key;
    int64_t measurement_start_ns;
    int64_t measurement_end_ns;
    struct timespec worker_cpu_start;
    struct timespec worker_cpu_end;
    clockid_t worker_cpu_clock;
    int worker_cpu_valid;
    int worker_started;
} Receiver;

typedef struct {
    Scenario scenario;
    double rate_per_second;
    double duration_seconds;
    double warmup_seconds;
    size_t queue_capacity;
    int cpu_id;
    char run_id[128];
    char output_path[512];
    uint64_t measured_count;
    uint64_t warmup_count;
} Config;

static int64_t monotonic_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        perror("clock_gettime(CLOCK_MONOTONIC)");
        exit(EXIT_FAILURE);
    }
    return (int64_t)ts.tv_sec * INT64_C(1000000000) + (int64_t)ts.tv_nsec;
}

static uint64_t elapsed_ns(int64_t start, int64_t end)
{
    return end >= start ? (uint64_t)(end - start) : 0U;
}

static void sleep_until_ns(int64_t deadline_ns)
{
    struct timespec deadline;
    deadline.tv_sec = (time_t)(deadline_ns / INT64_C(1000000000));
    deadline.tv_nsec = (long)(deadline_ns % INT64_C(1000000000));

    int rc;
    do {
        rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &deadline, NULL);
    } while (rc == EINTR);

    if (rc != 0) {
        fprintf(stderr, "clock_nanosleep failed: %s\n", strerror(rc));
        exit(EXIT_FAILURE);
    }
}

static void fail_openssl(const char *message)
{
    fprintf(stderr, "OpenSSL error: %s\n", message);
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

static void check_pthread(int rc, const char *operation)
{
    if (rc != 0) {
        fprintf(stderr, "%s failed: %s\n", operation, strerror(rc));
        exit(EXIT_FAILURE);
    }
}

static void create_message(unsigned char *message, uint64_t id)
{
    memset(message, 0, MESSAGE_SIZE);
    for (size_t b = 0; b < sizeof(id); ++b)
        message[b] = (unsigned char)(id >> (8U * b));

    for (size_t j = sizeof(id); j < MESSAGE_SIZE; ++j)
        message[j] = (unsigned char)((id * 131U + j * 17U + (id >> 3U)) & 0xffU);
}

static EVP_PKEY *generate_keypair(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, ALGORITHM, NULL);
    EVP_PKEY *key = NULL;

    if (ctx == NULL)
        fail_openssl("EVP_PKEY_CTX_new_from_name");
    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        fail_openssl("EVP_PKEY_keygen_init");
    }
    if (EVP_PKEY_generate(ctx, &key) <= 0) {
        EVP_PKEY_CTX_free(ctx);
        fail_openssl("EVP_PKEY_generate");
    }

    EVP_PKEY_CTX_free(ctx);
    return key;
}

static void sign_message(EVP_PKEY *key, const unsigned char *message,
                         unsigned char *signature, size_t signature_capacity)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL)
        fail_openssl("EVP_MD_CTX_new for signing");

    if (EVP_DigestSignInit_ex(ctx, NULL, NULL, NULL, NULL, key, NULL) <= 0) {
        EVP_MD_CTX_free(ctx);
        fail_openssl("EVP_DigestSignInit_ex");
    }

    size_t signature_length = signature_capacity;
    int rc = EVP_DigestSign(ctx, signature, &signature_length,
                            message, MESSAGE_SIZE);
    EVP_MD_CTX_free(ctx);

    if (rc <= 0)
        fail_openssl("EVP_DigestSign");
    if (signature_length != SIGNATURE_SIZE) {
        fprintf(stderr, "Unexpected signature length: %zu\n", signature_length);
        exit(EXIT_FAILURE);
    }
}

static int verify_once(EVP_PKEY *key, const unsigned char *message,
                       const unsigned char *signature, int expected_valid)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (ctx == NULL)
        fail_openssl("EVP_MD_CTX_new for verification");

    if (EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, key, NULL) <= 0) {
        EVP_MD_CTX_free(ctx);
        fail_openssl("EVP_DigestVerifyInit_ex");
    }

    int rc = EVP_DigestVerify(ctx, signature, SIGNATURE_SIZE,
                              message, MESSAGE_SIZE);
    EVP_MD_CTX_free(ctx);

    if (rc < 0)
        fail_openssl("EVP_DigestVerify returned an operational error");

    if (expected_valid && rc != 1) {
        fprintf(stderr, "A genuine signature failed pre-validation.\n");
        exit(EXIT_FAILURE);
    }
    if (!expected_valid && rc != 0) {
        fprintf(stderr, "An invalid signature passed pre-validation.\n");
        exit(EXIT_FAILURE);
    }

    if (!expected_valid)
        ERR_clear_error();

    return rc;
}

static InputSet *prepare_inputs(EVP_PKEY *key)
{
    InputSet *pool = calloc(INPUT_POOL_SIZE, sizeof(*pool));
    if (pool == NULL) {
        perror("calloc input pool");
        exit(EXIT_FAILURE);
    }

    for (size_t i = 0; i < INPUT_POOL_SIZE; ++i) {
        create_message(pool[i].message, (uint64_t)i + 1U);
        sign_message(key, pool[i].message, pool[i].valid_signature,
                     sizeof(pool[i].valid_signature));

        if (RAND_bytes(pool[i].random_signature,
                       (int)sizeof(pool[i].random_signature)) != 1)
            fail_openssl("RAND_bytes for random invalid signature");

        pool[i].mutation_offset = mutation_offsets[i % MUTATION_COUNT];
        memcpy(pool[i].expensive_signature, pool[i].valid_signature,
               SIGNATURE_SIZE);
        pool[i].expensive_signature[pool[i].mutation_offset] ^= 0x01U;

        (void)verify_once(key, pool[i].message, pool[i].valid_signature, 1);
        (void)verify_once(key, pool[i].message, pool[i].random_signature, 0);
        (void)verify_once(key, pool[i].message, pool[i].expensive_signature, 0);
    }

    printf("Input preparation and pre-validation passed: %u input sets.\n",
           INPUT_POOL_SIZE);
    return pool;
}

static const char *scenario_name(Scenario scenario)
{
    switch (scenario) {
    case SCENARIO_C1: return "C1";
    case SCENARIO_C2: return "C2";
    case SCENARIO_C3: return "C3";
    case SCENARIO_C4: return "C4";
    default: return "UNKNOWN";
    }
}

static const char *class_name(TrafficClass traffic_class)
{
    switch (traffic_class) {
    case CLASS_VALID: return "VALID";
    case CLASS_RANDOM_INVALID: return "RANDOM_INVALID";
    case CLASS_EXPENSIVE_INVALID: return "EXPENSIVE_INVALID";
    default: return "UNKNOWN";
    }
}

static void select_input(const InputSet *pool, Scenario scenario,
                         uint64_t sequence_id, WorkItem *item)
{
    const InputSet *input = &pool[sequence_id % INPUT_POOL_SIZE];
    item->message = input->message;

    TrafficClass traffic_class;
    if (scenario == SCENARIO_C1) {
        traffic_class = CLASS_VALID;
    } else if (scenario == SCENARIO_C2) {
        traffic_class = CLASS_RANDOM_INVALID;
    } else if (scenario == SCENARIO_C3) {
        traffic_class = CLASS_EXPENSIVE_INVALID;
    } else {
        traffic_class = (sequence_id % 2U == 0U)
            ? CLASS_VALID : CLASS_EXPENSIVE_INVALID;
    }

    item->traffic_class = traffic_class;
    item->expected_valid = (traffic_class == CLASS_VALID);
    if (traffic_class == CLASS_VALID)
        item->signature = input->valid_signature;
    else if (traffic_class == CLASS_RANDOM_INVALID)
        item->signature = input->random_signature;
    else
        item->signature = input->expensive_signature;
}

static void set_fatal(Receiver *receiver, const char *message)
{
    check_pthread(pthread_mutex_lock(&receiver->mutex), "pthread_mutex_lock");
    receiver->fatal_error = 1;
    (void)snprintf(receiver->fatal_message, sizeof(receiver->fatal_message),
                   "%s", message);
    receiver->stopping = 1;
    check_pthread(pthread_cond_broadcast(&receiver->not_empty),
                  "pthread_cond_broadcast");
    check_pthread(pthread_cond_broadcast(&receiver->drained),
                  "pthread_cond_broadcast");
    check_pthread(pthread_mutex_unlock(&receiver->mutex), "pthread_mutex_unlock");
}

static void *verification_worker(void *arg)
{
    Receiver *receiver = arg;

    if (receiver->cpu_id >= 0) {
        cpu_set_t cpuset;
        CPU_ZERO(&cpuset);
        CPU_SET(receiver->cpu_id, &cpuset);
        int affinity_rc = pthread_setaffinity_np(pthread_self(),
                                                  sizeof(cpuset), &cpuset);
        if (affinity_rc != 0) {
            char message[256];
            (void)snprintf(message, sizeof(message),
                           "Could not pin worker to CPU %d: %s",
                           receiver->cpu_id, strerror(affinity_rc));
            set_fatal(receiver, message);
            return NULL;
        }
    }

    for (;;) {
        WorkItem item;

        check_pthread(pthread_mutex_lock(&receiver->mutex), "pthread_mutex_lock");
        while (receiver->count == 0U && !receiver->stopping)
            check_pthread(pthread_cond_wait(&receiver->not_empty,
                                            &receiver->mutex),
                          "pthread_cond_wait");

        if (receiver->count == 0U && receiver->stopping) {
            check_pthread(pthread_mutex_unlock(&receiver->mutex),
                          "pthread_mutex_unlock");
            break;
        }

        item = receiver->items[receiver->head];
        receiver->head = (receiver->head + 1U) % receiver->capacity;
        receiver->count--;
        receiver->worker_busy = 1;
        check_pthread(pthread_mutex_unlock(&receiver->mutex),
                      "pthread_mutex_unlock");

        int64_t dequeue_ns = monotonic_ns();
        int64_t service_start_ns = dequeue_ns;
        int64_t verify_start_ns = 0;
        int64_t verify_end_ns = 0;
        int64_t completion_ns = 0;
        int actual_valid = -1;
        char status[16] = "ERROR";

        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        if (ctx == NULL) {
            ERR_print_errors_fp(stderr);
            set_fatal(receiver, "EVP_MD_CTX_new failed in worker");
        } else if (EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL,
                                           receiver->key, NULL) <= 0) {
            EVP_MD_CTX_free(ctx);
            ERR_print_errors_fp(stderr);
            set_fatal(receiver, "EVP_DigestVerifyInit_ex failed in worker");
        } else {
            verify_start_ns = monotonic_ns();
            int verify_rc = EVP_DigestVerify(ctx, item.signature,
                                             SIGNATURE_SIZE, item.message,
                                             MESSAGE_SIZE);
            verify_end_ns = monotonic_ns();
            EVP_MD_CTX_free(ctx);

            if (verify_rc < 0) {
                ERR_print_errors_fp(stderr);
                set_fatal(receiver, "EVP_DigestVerify returned an operational error");
            } else {
                actual_valid = (verify_rc == 1);
                if (actual_valid != item.expected_valid) {
                    set_fatal(receiver, "Verification result disagreed with pre-validation");
                } else {
                    (void)snprintf(status, sizeof(status), "COMPLETED");
                    if (!actual_valid)
                        ERR_clear_error();
                }
            }
        }

        completion_ns = monotonic_ns();

        if (item.result != NULL) {
            Result *result = item.result;
            result->sequence_id = item.sequence_id;
            result->traffic_class = item.traffic_class;
            result->scheduled_arrival_ns = item.scheduled_arrival_ns;
            result->enqueue_attempt_ns = item.enqueue_attempt_ns;
            result->enqueued_ns = item.enqueued_ns;
            result->dequeue_ns = dequeue_ns;
            result->verification_start_ns = verify_start_ns;
            result->verification_end_ns = verify_end_ns;
            result->completion_ns = completion_ns;
            result->queue_wait_ns = elapsed_ns(item.enqueued_ns, dequeue_ns);
            result->verification_latency_ns =
                (verify_start_ns > 0 && verify_end_ns >= verify_start_ns)
                ? elapsed_ns(verify_start_ns, verify_end_ns) : 0U;
            result->service_time_ns = elapsed_ns(service_start_ns, completion_ns);
            result->expected_valid = item.expected_valid;
            result->actual_valid = actual_valid;
            (void)snprintf(result->status, sizeof(result->status), "%s", status);
        }

        check_pthread(pthread_mutex_lock(&receiver->mutex), "pthread_mutex_lock");
        receiver->completed++;
        receiver->worker_busy = 0;
        if (receiver->count == 0U)
            check_pthread(pthread_cond_broadcast(&receiver->drained),
                          "pthread_cond_broadcast");
        check_pthread(pthread_mutex_unlock(&receiver->mutex),
                      "pthread_mutex_unlock");
    }

    return NULL;
}

static int queue_push(Receiver *receiver, const WorkItem *item)
{
    check_pthread(pthread_mutex_lock(&receiver->mutex), "pthread_mutex_lock");
    if (receiver->fatal_error || receiver->stopping) {
        check_pthread(pthread_mutex_unlock(&receiver->mutex),
                      "pthread_mutex_unlock");
        return -1;
    }

    if (receiver->count == receiver->capacity) {
        receiver->dropped++;
        check_pthread(pthread_mutex_unlock(&receiver->mutex),
                      "pthread_mutex_unlock");
        return 0;
    }

    WorkItem queued_item = *item;
    queued_item.enqueued_ns = monotonic_ns();
    receiver->items[receiver->tail] = queued_item;
    receiver->tail = (receiver->tail + 1U) % receiver->capacity;
    receiver->count++;
    receiver->enqueued++;
    check_pthread(pthread_cond_signal(&receiver->not_empty),
                  "pthread_cond_signal");
    check_pthread(pthread_mutex_unlock(&receiver->mutex), "pthread_mutex_unlock");
    return 1;
}

static void wait_until_drained(Receiver *receiver)
{
    check_pthread(pthread_mutex_lock(&receiver->mutex), "pthread_mutex_lock");
    while (receiver->count != 0U || receiver->worker_busy) {
        check_pthread(pthread_cond_wait(&receiver->drained, &receiver->mutex),
                      "pthread_cond_wait");
    }
    check_pthread(pthread_mutex_unlock(&receiver->mutex), "pthread_mutex_unlock");
}

static uint64_t planned_messages(double rate, double duration)
{
    long double product = (long double)rate * (long double)duration;
    if (!isfinite((double)product) || product < 1.0L ||
        product > (long double)MAX_PLANNED_MESSAGES) {
        fprintf(stderr,
                "rate * duration must be between 1 and %" PRIu64 " messages.\n",
                (uint64_t)MAX_PLANNED_MESSAGES);
        exit(EXIT_FAILURE);
    }
    return (uint64_t)ceill(product);
}

static int64_t scheduled_deadline(int64_t start_ns, uint64_t index,
                                  double rate)
{
    long double offset = ((long double)index * 1000000000.0L) /
                         (long double)rate;
    if (offset > (long double)INT64_MAX ||
        (long double)start_ns + offset > (long double)INT64_MAX) {
        fprintf(stderr, "Arrival schedule timestamp overflow.\n");
        exit(EXIT_FAILURE);
    }
    return start_ns + (int64_t)llroundl(offset);
}

static void run_phase(Receiver *receiver, const InputSet *pool,
                      const Config *config, uint64_t count,
                      int64_t start_ns, Result *results, int measured)
{
    for (uint64_t i = 0; i < count; ++i) {
        int64_t deadline_ns = scheduled_deadline(start_ns, i,
                                                  config->rate_per_second);
        sleep_until_ns(deadline_ns);

        WorkItem item;
        memset(&item, 0, sizeof(item));
        item.sequence_id = i;
        item.scheduled_arrival_ns = deadline_ns;
        item.enqueue_attempt_ns = monotonic_ns();
        select_input(pool, config->scenario, i, &item);

        if (measured)
            item.result = &results[i];

        int pushed = queue_push(receiver, &item);
        if (pushed < 0) {
            fprintf(stderr, "Producer stopped because receiver reported an error.\n");
            if (measured) {
                Result *r = &results[i];
                r->sequence_id = i;
                r->traffic_class = item.traffic_class;
                r->scheduled_arrival_ns = deadline_ns;
                r->enqueue_attempt_ns = item.enqueue_attempt_ns;
                r->expected_valid = item.expected_valid;
                r->actual_valid = -1;
                (void)snprintf(r->status, sizeof(r->status), "ABORTED");
                for (uint64_t j = i + 1U; j < count; ++j) {
                    WorkItem skipped;
                    Result *skipped_result = &results[j];
                    memset(&skipped, 0, sizeof(skipped));
                    skipped.sequence_id = j;
                    select_input(pool, config->scenario, j, &skipped);
                    skipped_result->sequence_id = j;
                    skipped_result->traffic_class = skipped.traffic_class;
                    skipped_result->expected_valid = skipped.expected_valid;
                    skipped_result->actual_valid = -1;
                    (void)snprintf(skipped_result->status,
                                   sizeof(skipped_result->status), "NOT_OFFERED");
                }
            }
            break;
        }
        if (pushed == 0 && measured) {
            Result *r = &results[i];
            r->sequence_id = i;
            r->traffic_class = item.traffic_class;
            r->scheduled_arrival_ns = deadline_ns;
            r->enqueue_attempt_ns = item.enqueue_attempt_ns;
            r->expected_valid = item.expected_valid;
            r->actual_valid = -1;
            (void)snprintf(r->status, sizeof(r->status), "DROPPED");
        }
    }
}

static void csv_write_quoted(FILE *fp, const char *value)
{
    fputc('"', fp);
    for (const char *p = value; *p != '\0'; ++p) {
        if (*p == '"')
            fputc('"', fp);
        fputc(*p, fp);
    }
    fputc('"', fp);
}

/* All *_ns CSV fields are CLOCK_MONOTONIC nanoseconds since an unspecified boot-time origin. */
static void write_csv(const Config *config, const Result *results)
{
    FILE *fp = fopen(config->output_path, "w");
    if (fp == NULL) {
        perror("fopen output CSV");
        exit(EXIT_FAILURE);
    }

    fprintf(fp, "run_id,scenario,sequence_id,traffic_class,"
                "scheduled_arrival_ns,enqueue_attempt_ns,enqueued_ns,dequeue_ns,"
                "verification_start_ns,verification_end_ns,completion_ns,"
                "queue_wait_ns,verification_latency_ns,service_time_ns,"
                "expected_valid,actual_valid,status\n");

    for (uint64_t i = 0; i < config->measured_count; ++i) {
        const Result *r = &results[i];
        csv_write_quoted(fp, config->run_id);
        fprintf(fp, ",%s,%" PRIu64 ",%s,%" PRId64 ",%" PRId64 ","
                    "%" PRId64 ",%" PRId64 ",%" PRId64 ",%" PRId64 ",%" PRId64 ","
                    "%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%d,%d,%s\n",
                scenario_name(config->scenario), r->sequence_id,
                class_name(r->traffic_class), r->scheduled_arrival_ns,
                r->enqueue_attempt_ns, r->enqueued_ns, r->dequeue_ns,
                r->verification_start_ns, r->verification_end_ns,
                r->completion_ns, r->queue_wait_ns,
                r->verification_latency_ns, r->service_time_ns,
                r->expected_valid, r->actual_valid, r->status);
    }

    if (fclose(fp) != 0) {
        perror("fclose output CSV");
        exit(EXIT_FAILURE);
    }
}

static int compare_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void summarize_metric(const char *name, uint64_t *values, size_t count)
{
    if (count == 0U) {
        printf("%s: n=0 (not available)\n", name);
        return;
    }

    long double sum = 0.0L;
    for (size_t i = 0; i < count; ++i)
        sum += (long double)values[i];

    qsort(values, count, sizeof(*values), compare_u64);
    size_t p95_index = (size_t)ceill(0.95L * (long double)count) - 1U;

    printf("%s: n=%zu mean=%.2f us p95=%.2f us\n",
           name, count,
           (double)(sum / (long double)count) / 1000.0,
           (double)values[p95_index] / 1000.0);
}

static void print_summary(const Config *config, const Result *results,
                          const Receiver *receiver, uint64_t warmup_drops)
{
    uint64_t offered = config->measured_count;
    uint64_t enqueued = receiver->enqueued;
    uint64_t dropped = receiver->dropped;
    uint64_t completed = 0U;
    uint64_t valid_completed = 0U;
    uint64_t invalid_completed = 0U;
    uint64_t completed_in_window = 0U;
    uint64_t producer_attempts_in_window = 0U;
    size_t valid_latency_count = 0U;
    size_t metric_count = 0U;

    uint64_t *queue_wait = calloc((size_t)offered, sizeof(uint64_t));
    uint64_t *verify_latency = calloc((size_t)offered, sizeof(uint64_t));
    uint64_t *service_time = calloc((size_t)offered, sizeof(uint64_t));
    uint64_t *legitimate_response = calloc((size_t)offered, sizeof(uint64_t));
    if (queue_wait == NULL || verify_latency == NULL ||
        service_time == NULL || legitimate_response == NULL) {
        perror("calloc summary arrays");
        exit(EXIT_FAILURE);
    }

    for (uint64_t i = 0; i < offered; ++i) {
        const Result *r = &results[i];
        if (r->enqueue_attempt_ns > 0 &&
            r->enqueue_attempt_ns <= receiver->measurement_end_ns)
            producer_attempts_in_window++;
        if (strcmp(r->status, "COMPLETED") != 0)
            continue;

        completed++;
        if (r->actual_valid == 1)
            valid_completed++;
        else if (r->actual_valid == 0)
            invalid_completed++;

        if (r->completion_ns <= receiver->measurement_end_ns)
            completed_in_window++;

        queue_wait[metric_count] = r->queue_wait_ns;
        verify_latency[metric_count] = r->verification_latency_ns;
        service_time[metric_count] = r->service_time_ns;
        metric_count++;

        if (r->expected_valid && r->completion_ns >= r->scheduled_arrival_ns) {
            legitimate_response[valid_latency_count++] =
                elapsed_ns(r->scheduled_arrival_ns, r->completion_ns);
        }
    }

    double duration = config->duration_seconds;
    printf("\n===== RECEIVER LOAD SUMMARY =====\n");
    printf("Run ID: %s\n", config->run_id);
    printf("Scenario: %s\n", scenario_name(config->scenario));
    printf("Requested arrival rate: %.2f messages/s\n",
           config->rate_per_second);
    printf("Measurement duration: %.3f s\n", duration);
    printf("Scheduled offered messages: %" PRIu64 "\n", offered);
    printf("Producer enqueue attempts within measurement window: %" PRIu64
           " (%.2f attempts/s)\n", producer_attempts_in_window,
           (double)producer_attempts_in_window / duration);
    printf("Enqueued messages: %" PRIu64 "\n", enqueued);
    printf("Queue overflow drops: %" PRIu64 "\n", dropped);
    printf("Completed messages: %" PRIu64 "\n", completed);
    printf("Valid messages completed: %" PRIu64 "\n", valid_completed);
    printf("Invalid messages completed: %" PRIu64 "\n", invalid_completed);
    printf("Completions within arrival window: %" PRIu64 "\n",
           completed_in_window);
    printf("Completion throughput within arrival window: %.2f messages/s\n",
           (double)completed_in_window / duration);
    printf("Warm-up queue drops (excluded from measured counters): %" PRIu64 "\n",
           warmup_drops);
    printf("Queued backlog at arrival-window end: %zu\n", receiver->backlog_at_arrival_end);
    printf("Shutdown-discarded queued messages: %" PRIu64 "\n",
           receiver->shutdown_discarded);
    printf("Unprocessed measured messages: %" PRIu64 "\n",
           offered - completed - dropped);
    summarize_metric("Queue wait", queue_wait, metric_count);
    summarize_metric("Verification latency", verify_latency, metric_count);
    summarize_metric("Service time", service_time, metric_count);
    summarize_metric("Legitimate scheduled-arrival-to-completion response",
                     legitimate_response, valid_latency_count);

    if (receiver->worker_cpu_valid) {
        uint64_t cpu_ns =
            (uint64_t)receiver->worker_cpu_end.tv_sec * UINT64_C(1000000000) +
            (uint64_t)receiver->worker_cpu_end.tv_nsec -
            ((uint64_t)receiver->worker_cpu_start.tv_sec * UINT64_C(1000000000) +
             (uint64_t)receiver->worker_cpu_start.tv_nsec);
        printf("Worker CPU time (measurement plus queue drain): %.3f ms\n",
               (double)cpu_ns / 1e6);
    } else {
        printf("Worker CPU time: unavailable\n");
    }

    free(queue_wait);
    free(verify_latency);
    free(service_time);
    free(legitimate_response);
}

static void usage(const char *program)
{
    fprintf(stderr,
        "Usage: %s --scenario C1|C2|C3|C4 --rate MSG_PER_SEC "
        "--duration SECONDS [options]\n"
        "Options:\n"
        "  --warmup SECONDS          Warm-up traffic duration (default %.1f)\n"
        "  --queue-capacity N        Bounded FIFO capacity (default %u)\n"
        "  --cpu N                   Worker CPU affinity; -1 disables pinning "
        "(default %d)\n"
        "  --run-id ID               Run identifier (default run1)\n"
        "  --output PATH             Per-message CSV path (default receiver_load.csv)\n"
        "  --help                    Show this help\n",
        program, DEFAULT_WARMUP_SECONDS, DEFAULT_QUEUE_CAPACITY, DEFAULT_CPU);
}

static double parse_double(const char *text, const char *name)
{
    char *end = NULL;
    errno = 0;
    double value = strtod(text, &end);
    if (errno != 0 || end == text || *end != '\0' || !isfinite(value)) {
        fprintf(stderr, "Invalid %s: %s\n", name, text);
        exit(EXIT_FAILURE);
    }
    return value;
}

static uint64_t parse_u64(const char *text, const char *name)
{
    char *end = NULL;
    errno = 0;
    unsigned long long value = strtoull(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0') {
        fprintf(stderr, "Invalid %s: %s\n", name, text);
        exit(EXIT_FAILURE);
    }
    return (uint64_t)value;
}

static int parse_int(const char *text, const char *name)
{
    char *end = NULL;
    errno = 0;
    long value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' ||
        value < -1L || value > (long)CPU_SETSIZE - 1L) {
        fprintf(stderr, "Invalid %s: %s\n", name, text);
        exit(EXIT_FAILURE);
    }
    return (int)value;
}

static Config parse_args(int argc, char **argv)
{
    Config config;
    memset(&config, 0, sizeof(config));
    config.warmup_seconds = DEFAULT_WARMUP_SECONDS;
    config.queue_capacity = DEFAULT_QUEUE_CAPACITY;
    config.cpu_id = DEFAULT_CPU;
    (void)snprintf(config.run_id, sizeof(config.run_id), "run1");
    (void)snprintf(config.output_path, sizeof(config.output_path),
                   "receiver_load.csv");

    int have_scenario = 0;
    int have_rate = 0;
    int have_duration = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--help") == 0) {
            usage(argv[0]);
            exit(EXIT_SUCCESS);
        } else if (i + 1 < argc && strcmp(argv[i], "--scenario") == 0) {
            const char *s = argv[++i];
            if (strcmp(s, "C1") == 0) config.scenario = SCENARIO_C1;
            else if (strcmp(s, "C2") == 0) config.scenario = SCENARIO_C2;
            else if (strcmp(s, "C3") == 0) config.scenario = SCENARIO_C3;
            else if (strcmp(s, "C4") == 0) config.scenario = SCENARIO_C4;
            else {
                fprintf(stderr, "Scenario must be C1, C2, C3 or C4.\n");
                exit(EXIT_FAILURE);
            }
            have_scenario = 1;
        } else if (i + 1 < argc && strcmp(argv[i], "--rate") == 0) {
            config.rate_per_second = parse_double(argv[++i], "rate");
            have_rate = 1;
        } else if (i + 1 < argc && strcmp(argv[i], "--duration") == 0) {
            config.duration_seconds = parse_double(argv[++i], "duration");
            have_duration = 1;
        } else if (i + 1 < argc && strcmp(argv[i], "--warmup") == 0) {
            config.warmup_seconds = parse_double(argv[++i], "warmup");
        } else if (i + 1 < argc && strcmp(argv[i], "--queue-capacity") == 0) {
            uint64_t n = parse_u64(argv[++i], "queue capacity");
            if (n == 0U || n > 10000000U) {
                fprintf(stderr, "Queue capacity must be 1..10000000.\n");
                exit(EXIT_FAILURE);
            }
            config.queue_capacity = (size_t)n;
        } else if (i + 1 < argc && strcmp(argv[i], "--cpu") == 0) {
            config.cpu_id = parse_int(argv[++i], "CPU");
        } else if (i + 1 < argc && strcmp(argv[i], "--run-id") == 0) {
            const char *id = argv[++i];
            if (*id == '\0' || strlen(id) >= sizeof(config.run_id)) {
                fprintf(stderr, "Run ID must contain 1..127 characters.\n");
                exit(EXIT_FAILURE);
            }
            (void)snprintf(config.run_id, sizeof(config.run_id), "%s", id);
        } else if (i + 1 < argc && strcmp(argv[i], "--output") == 0) {
            const char *path = argv[++i];
            if (*path == '\0' || strlen(path) >= sizeof(config.output_path)) {
                fprintf(stderr, "Output path must contain 1..511 characters.\n");
                exit(EXIT_FAILURE);
            }
            (void)snprintf(config.output_path, sizeof(config.output_path), "%s", path);
        } else {
            fprintf(stderr, "Unknown or incomplete argument: %s\n", argv[i]);
            usage(argv[0]);
            exit(EXIT_FAILURE);
        }
    }

    if (!have_scenario || !have_rate || !have_duration) {
        usage(argv[0]);
        exit(EXIT_FAILURE);
    }
    if (config.rate_per_second <= 0.0 ||
        config.duration_seconds <= 0.0 ||
        config.warmup_seconds < 0.0) {
        fprintf(stderr, "Rate and duration must be positive; warm-up cannot be negative.\n");
        exit(EXIT_FAILURE);
    }
    if (config.cpu_id >= 0 && config.cpu_id >= CPU_SETSIZE) {
        fprintf(stderr, "CPU ID exceeds CPU_SETSIZE.\n");
        exit(EXIT_FAILURE);
    }

    config.measured_count = planned_messages(config.rate_per_second,
                                              config.duration_seconds);
    config.warmup_count = config.warmup_seconds > 0.0
        ? planned_messages(config.rate_per_second, config.warmup_seconds) : 0U;
    return config;
}

int main(int argc, char **argv)
{
    Config config = parse_args(argc, argv);

    printf("ML-DSA-65 bounded receiver-load simulation\n");
    printf("OpenSSL: %s\n", OpenSSL_version(OPENSSL_VERSION));
    printf("Scenario: %s | rate: %.2f msg/s | duration: %.2f s\n",
           scenario_name(config.scenario), config.rate_per_second,
           config.duration_seconds);
    printf("Warm-up: %.2f s | queue capacity: %zu | worker CPU: %d\n",
           config.warmup_seconds, config.queue_capacity, config.cpu_id);
    printf("Pre-generating cryptographic input pool...\n");

    EVP_PKEY *key = generate_keypair();
    if (EVP_PKEY_get_size(key) != (int)SIGNATURE_SIZE) {
        fprintf(stderr, "Unexpected ML-DSA-65 signature size.\n");
        EVP_PKEY_free(key);
        return EXIT_FAILURE;
    }
    InputSet *pool = prepare_inputs(key);

    Result *results = calloc((size_t)config.measured_count, sizeof(*results));
    if (results == NULL) {
        perror("calloc result array");
        free(pool);
        EVP_PKEY_free(key);
        return EXIT_FAILURE;
    }

    Receiver receiver;
    memset(&receiver, 0, sizeof(receiver));
    receiver.capacity = config.queue_capacity;
    receiver.cpu_id = config.cpu_id;
    receiver.key = key;
    receiver.items = calloc(receiver.capacity, sizeof(*receiver.items));
    if (receiver.items == NULL) {
        perror("calloc queue");
        free(results);
        free(pool);
        EVP_PKEY_free(key);
        return EXIT_FAILURE;
    }

    check_pthread(pthread_mutex_init(&receiver.mutex, NULL),
                  "pthread_mutex_init");
    check_pthread(pthread_cond_init(&receiver.not_empty, NULL),
                  "pthread_cond_init not_empty");
    check_pthread(pthread_cond_init(&receiver.drained, NULL),
                  "pthread_cond_init drained");

    /* Calibration: isolate producer from worker's physical core. */
    cpu_set_t producer_cpuset;
    CPU_ZERO(&producer_cpuset);
    CPU_SET(10, &producer_cpuset);

    int producer_affinity_rc = pthread_setaffinity_np(
        pthread_self(), sizeof(producer_cpuset), &producer_cpuset);

    if (producer_affinity_rc != 0) {
        fprintf(stderr, "Could not pin producer to CPU 10: %s\\n",
                strerror(producer_affinity_rc));
        return EXIT_FAILURE;
    }

    printf("Producer CPU: 10 | Verification worker CPU: %d\\n",
           config.cpu_id);

    int rc = pthread_create(&receiver.worker, NULL, verification_worker,
                            &receiver);
    check_pthread(rc, "pthread_create worker");
    receiver.worker_started = 1;

    /* Warm-up uses the same open-loop producer and receiver, then fully drains. */
    uint64_t warmup_drops = 0U;
    if (config.warmup_count > 0U) {
        int64_t warmup_start = monotonic_ns() + INT64_C(100000000);
        uint64_t drops_before = receiver.dropped;
        run_phase(&receiver, pool, &config, config.warmup_count,
                  warmup_start, NULL, 0);
        long double warmup_ns_ld =
            (long double)config.warmup_seconds * 1000000000.0L;
        if (warmup_ns_ld > (long double)INT64_MAX ||
            (long double)warmup_start + warmup_ns_ld > (long double)INT64_MAX) {
            fprintf(stderr, "Warm-up end timestamp overflow.\n");
            exit(EXIT_FAILURE);
        }
        sleep_until_ns(warmup_start + (int64_t)llroundl(warmup_ns_ld));
        wait_until_drained(&receiver);
        warmup_drops = receiver.dropped - drops_before;
    }

    check_pthread(pthread_mutex_lock(&receiver.mutex), "pthread_mutex_lock");
    receiver.enqueued = 0U;
    receiver.dropped = 0U;
    receiver.completed = 0U;
    receiver.shutdown_discarded = 0U;
    check_pthread(pthread_mutex_unlock(&receiver.mutex), "pthread_mutex_unlock");

    receiver.measurement_start_ns = monotonic_ns() + INT64_C(100000000);
    long double duration_ns_ld =
        (long double)config.duration_seconds * 1000000000.0L;
    if (duration_ns_ld > (long double)INT64_MAX ||
        (long double)receiver.measurement_start_ns + duration_ns_ld >
            (long double)INT64_MAX) {
        fprintf(stderr, "Measurement end timestamp overflow.\n");
        exit(EXIT_FAILURE);
    }
    receiver.measurement_end_ns = receiver.measurement_start_ns +
                                  (int64_t)llroundl(duration_ns_ld);

    receiver.worker_cpu_valid =
        (pthread_getcpuclockid(receiver.worker, &receiver.worker_cpu_clock) == 0 &&
         clock_gettime(receiver.worker_cpu_clock,
                       &receiver.worker_cpu_start) == 0);

    run_phase(&receiver, pool, &config, config.measured_count,
              receiver.measurement_start_ns, results, 1);
    /* Keep the arrival window equal to the configured duration even when the
       final scheduled packet arrives before its nominal end. */
    sleep_until_ns(receiver.measurement_end_ns);

    /* Snapshot queued work at the end of the arrival window, before draining. */
    check_pthread(pthread_mutex_lock(&receiver.mutex), "pthread_mutex_lock");
    receiver.backlog_at_arrival_end = receiver.count;
    check_pthread(pthread_mutex_unlock(&receiver.mutex), "pthread_mutex_unlock");

    wait_until_drained(&receiver);

    if (receiver.worker_cpu_valid) {
        receiver.worker_cpu_valid =
            (clock_gettime(receiver.worker_cpu_clock,
                           &receiver.worker_cpu_end) == 0);
    }

    check_pthread(pthread_mutex_lock(&receiver.mutex), "pthread_mutex_lock");
    receiver.stopping = 1;
    check_pthread(pthread_cond_broadcast(&receiver.not_empty),
                  "pthread_cond_broadcast");
    check_pthread(pthread_mutex_unlock(&receiver.mutex), "pthread_mutex_unlock");

    if (receiver.worker_started)
        check_pthread(pthread_join(receiver.worker, NULL), "pthread_join worker");

    if (receiver.fatal_error) {
        fprintf(stderr, "Receiver worker failed: %s\n", receiver.fatal_message);
        fprintf(stderr, "Partial output may contain incomplete records.\n");
    }

    write_csv(&config, results);
    print_summary(&config, results, &receiver, warmup_drops);

    pthread_cond_destroy(&receiver.drained);
    pthread_cond_destroy(&receiver.not_empty);
    pthread_mutex_destroy(&receiver.mutex);
    free(receiver.items);
    free(results);
    free(pool);
    EVP_PKEY_free(key);

    return receiver.fatal_error ? EXIT_FAILURE : EXIT_SUCCESS;
}
