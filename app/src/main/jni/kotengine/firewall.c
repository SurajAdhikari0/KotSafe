#define _POSIX_C_SOURCE 200809L
#include "firewall.h"
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <pthread.h>

#define INITIAL_BUCKETS 65536
#define MAX_BUCKETS 2097152u

typedef struct domain_node {
    struct domain_node *next;
    char domain[];
} domain_node_t;

struct netcap_firewall {
    int32_t *blocked_uids;
    uint32_t blocked_uids_count;

    domain_node_t **domain_buckets;
    uint32_t domain_bucket_mask;
    uint32_t domain_count;

    pthread_mutex_t lock;
};

static uint32_t hash_str(const char *str) {
    uint32_t h = 2166136261u;
    while (*str) {
        h ^= (uint8_t)tolower((unsigned char)*str);
        h *= 16777619u;
        str++;
    }
    return h;
}

static uint32_t next_pow2_buckets(size_t needed) {
    uint32_t cap = INITIAL_BUCKETS;
    while (cap < MAX_BUCKETS && (size_t)cap < needed) {
        cap <<= 1;
    }
    return cap;
}

/* Caller must hold fw->lock. */
static void ensure_domain_capacity_locked(netcap_firewall_t *fw, size_t extra) {
    size_t target = (size_t)fw->domain_count + extra;
    size_t cur_cap = (size_t)fw->domain_bucket_mask + 1;
    if (cur_cap >= MAX_BUCKETS || target * 4 <= cur_cap * 3) return;
    uint32_t new_cap = next_pow2_buckets((target * 4) / 3 + 1);
    if (new_cap <= cur_cap) return;
    domain_node_t **new_buckets = calloc(new_cap, sizeof(domain_node_t *));
    if (!new_buckets) return;
    uint32_t new_mask = new_cap - 1;
    for (uint32_t i = 0; i < cur_cap; i++) {
        domain_node_t *node = fw->domain_buckets[i];
        while (node) {
            domain_node_t *next = node->next;
            uint32_t b = hash_str(node->domain) & new_mask;
            node->next = new_buckets[b];
            new_buckets[b] = node;
            node = next;
        }
    }
    free(fw->domain_buckets);
    fw->domain_buckets = new_buckets;
    fw->domain_bucket_mask = new_mask;
}

static int uid_cmp(const void *a, const void *b) {
    int32_t ia = *(const int32_t *)a;
    int32_t ib = *(const int32_t *)b;
    return (ia > ib) - (ia < ib);
}

netcap_firewall_t *netcap_firewall_create(void) {
    netcap_firewall_t *fw = calloc(1, sizeof(*fw));
    if (!fw) return NULL;

    fw->domain_buckets = calloc(INITIAL_BUCKETS, sizeof(domain_node_t *));
    if (!fw->domain_buckets) {
        free(fw);
        return NULL;
    }
    fw->domain_bucket_mask = INITIAL_BUCKETS - 1;
    pthread_mutex_init(&fw->lock, NULL);
    return fw;
}

void netcap_firewall_destroy(netcap_firewall_t *fw) {
    if (!fw) return;
    pthread_mutex_lock(&fw->lock);

    free(fw->blocked_uids);
    fw->blocked_uids = NULL;

    for (uint32_t i = 0; i <= fw->domain_bucket_mask; i++) {
        domain_node_t *node = fw->domain_buckets[i];
        while (node) {
            domain_node_t *next = node->next;
            free(node);
            node = next;
        }
    }
    free(fw->domain_buckets);

    pthread_mutex_unlock(&fw->lock);
    pthread_mutex_destroy(&fw->lock);
    free(fw);
}

void netcap_firewall_set_blocked_uids(netcap_firewall_t *fw, const int32_t *uids, uint32_t count) {
    if (!fw) return;
    int32_t *replacement = NULL;
    if (uids && count > 0) {
        replacement = calloc(count, sizeof(*replacement));
        if (!replacement) return; /* Keep the active policy on allocation failure. */
        memcpy(replacement, uids, count * sizeof(*replacement));
        qsort(replacement, count, sizeof(*replacement), uid_cmp);
    }
    pthread_mutex_lock(&fw->lock);

    free(fw->blocked_uids);
    fw->blocked_uids = replacement;
    fw->blocked_uids_count = replacement ? count : 0;

    pthread_mutex_unlock(&fw->lock);
}

bool netcap_firewall_is_uid_blocked(const netcap_firewall_t *fw, int32_t uid) {
    if (!fw || uid < 0) return false;

    pthread_mutex_lock((pthread_mutex_t *)&fw->lock);
    bool blocked = fw->blocked_uids_count > 0 && fw->blocked_uids &&
        bsearch(&uid, fw->blocked_uids, fw->blocked_uids_count, sizeof(int32_t), uid_cmp) != NULL;
    pthread_mutex_unlock((pthread_mutex_t *)&fw->lock);
    return blocked;
}

static size_t normalized_domain_len(const char *domain) {
    if (!domain) return 0;
    size_t len = strlen(domain);
    while (len > 0 && domain[len - 1] == '.') len--;
    return len;
}

static void write_lower_domain(char *dst, const char *src, size_t len) {
    for (size_t i = 0; i < len; i++) {
        dst[i] = (char)tolower((unsigned char)src[i]);
    }
    dst[len] = '\0';
}

static char *normalize_domain_into(const char *domain, char *stack_buf, size_t stack_cap, size_t *out_len) {
    size_t len = normalized_domain_len(domain);
    if (len == 0) return NULL;
    char *dst = (len + 1 <= stack_cap) ? stack_buf : malloc(len + 1);
    if (!dst) return NULL;
    write_lower_domain(dst, domain, len);
    if (out_len) *out_len = len;
    return dst;
}

bool netcap_firewall_add_blocked_domain(netcap_firewall_t *fw, const char *domain) {
    if (!fw || !domain || domain[0] == '\0') return false;

    char stack_buf[256];
    size_t len = 0;
    char *norm = normalize_domain_into(domain, stack_buf, sizeof(stack_buf), &len);
    if (!norm) return false;

    uint32_t h = hash_str(norm);

    pthread_mutex_lock(&fw->lock);
    ensure_domain_capacity_locked(fw, 1);
    uint32_t b = h & fw->domain_bucket_mask;

    /* Check duplicate */
    domain_node_t *node = fw->domain_buckets[b];
    while (node) {
        if (strcmp(node->domain, norm) == 0) {
            pthread_mutex_unlock(&fw->lock);
            if (norm != stack_buf) free(norm);
            return true;
        }
        node = node->next;
    }

    domain_node_t *new_node = malloc(sizeof(*new_node) + len + 1);
    if (new_node) {
        memcpy(new_node->domain, norm, len + 1);
        new_node->next = fw->domain_buckets[b];
        fw->domain_buckets[b] = new_node;
        fw->domain_count++;
    }

    pthread_mutex_unlock(&fw->lock);
    if (norm != stack_buf) free(norm);
    return new_node != NULL;
}

bool netcap_firewall_add_blocked_domains_batch(netcap_firewall_t *fw, const char *const *domains, size_t count) {
    if (!fw || !domains) return false;
    if (count == 0) return true;

    char stack_buf[256];

    pthread_mutex_lock(&fw->lock);
    ensure_domain_capacity_locked(fw, count);
    for (size_t i = 0; i < count; i++) {
        const char *dom = domains[i];
        if (!dom || dom[0] == '\0') continue;

        size_t len = 0;
        char *norm = normalize_domain_into(dom, stack_buf, sizeof(stack_buf), &len);
        if (!norm) continue;

        uint32_t h = hash_str(norm);
        uint32_t b = h & fw->domain_bucket_mask;

        /* Check duplicate in bucket */
        domain_node_t *node = fw->domain_buckets[b];
        bool dup = false;
        while (node) {
            if (strcmp(node->domain, norm) == 0) {
                dup = true;
                break;
            }
            node = node->next;
        }

        if (!dup) {
            domain_node_t *new_node = malloc(sizeof(*new_node) + len + 1);
            if (new_node) {
                memcpy(new_node->domain, norm, len + 1);
                new_node->next = fw->domain_buckets[b];
                fw->domain_buckets[b] = new_node;
                fw->domain_count++;
            }
        }
        if (norm != stack_buf) free(norm);
    }
    pthread_mutex_unlock(&fw->lock);
    return true;
}

void netcap_firewall_remove_blocked_domain(netcap_firewall_t *fw, const char *domain) {
    if (!fw || !domain) return;
    char stack_buf[256];
    char *norm = normalize_domain_into(domain, stack_buf, sizeof(stack_buf), NULL);
    if (!norm) return;

    uint32_t h = hash_str(norm);
    pthread_mutex_lock(&fw->lock);
    uint32_t b = h & fw->domain_bucket_mask;

    domain_node_t *node = fw->domain_buckets[b];
    domain_node_t *prev = NULL;

    while (node) {
        if (strcmp(node->domain, norm) == 0) {
            if (prev) prev->next = node->next;
            else fw->domain_buckets[b] = node->next;
            free(node);
            fw->domain_count--;
            break;
        }
        prev = node;
        node = node->next;
    }

    pthread_mutex_unlock(&fw->lock);
    if (norm != stack_buf) free(norm);
}

void netcap_firewall_clear_blocked_domains(netcap_firewall_t *fw) {
    if (!fw) return;
    pthread_mutex_lock(&fw->lock);

    for (uint32_t i = 0; i <= fw->domain_bucket_mask; i++) {
        domain_node_t *node = fw->domain_buckets[i];
        while (node) {
            domain_node_t *next = node->next;
            free(node);
            node = next;
        }
        fw->domain_buckets[i] = NULL;
    }
    fw->domain_count = 0;

    pthread_mutex_unlock(&fw->lock);
}

bool netcap_firewall_is_domain_blocked(const netcap_firewall_t *fw, const char *domain) {
    if (!fw || !domain || domain[0] == '\0') return false;

    char stack_buf[256];
    char *norm = normalize_domain_into(domain, stack_buf, sizeof(stack_buf), NULL);
    if (!norm) return false;

    bool blocked = false;
    const char *curr = norm;

    pthread_mutex_lock((pthread_mutex_t *)&fw->lock);

    /*
     * Check exact match first, then parent domain suffixes:
     * e.g. "ad.tracker.xyz" -> checks "ad.tracker.xyz", then "tracker.xyz"
     */
    while (curr && *curr) {
        uint32_t h = hash_str(curr);
        uint32_t b = h & fw->domain_bucket_mask;
        domain_node_t *node = fw->domain_buckets[b];
        while (node) {
            if (strcmp(node->domain, curr) == 0) {
                blocked = true;
                break;
            }
            node = node->next;
        }
        if (blocked) break;

        /* Move to next label after dot */
        const char *next_dot = strchr(curr, '.');
        if (next_dot && *(next_dot + 1)) {
            curr = next_dot + 1;
        } else {
            break;
        }
    }

    pthread_mutex_unlock((pthread_mutex_t *)&fw->lock);
    if (norm != stack_buf) free(norm);
    return blocked;
}

uint32_t netcap_firewall_blocked_domains_count(const netcap_firewall_t *fw) {
    if (!fw) return 0;
    pthread_mutex_lock((pthread_mutex_t *)&fw->lock);
    uint32_t c = fw->domain_count;
    pthread_mutex_unlock((pthread_mutex_t *)&fw->lock);
    return c;
}
