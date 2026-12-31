#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <errno.h>
#include <unistd.h>
#include <string.h>
#include <strings.h>
#include <netdb.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <stdint.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include <json-c/json.h>

#include "gtp_latency.skel.h"
#include "gtp_latency.h"
#include "tcp_repeat.h"
#include "tcp_rtt_variation.h"
#include "tcp_recovery.h"

static volatile sig_atomic_t exiting = 0;

static int map_fd_teid_slice = -1;
static __u8 debug_match_enabled = 0;
static __u8 packet_pairing_enabled_runtime = 0;
static __u8 configured_probe_role = PROBE_ROLE_GNB;
static int packet_collector_fd = -1;
static struct sockaddr_storage packet_collector_addr;
static socklen_t packet_collector_addrlen = 0;
static const char *probe_pod_name = NULL;
static const char *probe_node_name = NULL;
static const char *probe_target_name = NULL;

#define MAX_SLICE_LABELS 2048
#define MAX_SLICE_LABEL_LEN 32
#define MAX_MAP_SIZE_OPTIONS 16

/* Probe settings, set from the command line; the defaults are the values the image always used. */
static long tcp_corr_max_flows = 1024;
static long tcp_corr_window = 2048;
static long tcp_corr_sample_ttl_ms = 5000;
static __u64 tcp_corr_sample_ttl_ns;
static long latency_perf_pages = 8;
static long tcp_obs_perf_pages = 256;
static long poll_timeout_ms = 10;
/* Three switches for many tunnels, each off by default so that their effects can be measured apart
 * (--lean-events sets all three):
 * --no-teid-flow-events: the kernel sends no per-packet TEID and flow events (they only feed debug output);
 * --keyed-lookup: the correlator lookup compares flow keys only; samples expire in the flow found, and in a
 *   sweep over every flow each second, not over every flow's window on every packet;
 * --epoll-reader: one epoll wait over every perf buffer instead of polling them one after another. */
static __u8 no_teid_flow_events = 0;
static __u8 keyed_lookup = 0;
static __u8 epoll_reader = 0;
/* Accuracy checks against a capture:
 * --entry-timestamp: the kernel times each packet once, when its TC program starts, so the probe's own work
 *   (events emitted before the data's timestamp or after the ACK's) is not counted in the RTT;
 * --sample-times: each latency record also carries the data and ACK times (CLOCK_MONOTONIC, ns) and the ACK
 *   number (ICMP: echo sequence), so its samples can be paired with captured packets one by one. */
static __u8 entry_timestamp = 0;
static __u8 sample_times = 0;
/* Export cost (2026-12-29: one socket per record and one wakeup per event took most of the loader's time):
 * --batch-export: one socket kept open, records joined by newlines into datagrams of up to EXPORT_BATCH_BYTES,
 *   sent when full and once per read loop (the exporter splits them);
 * --poll-interval-us N: read every buffer, then sleep N us, instead of waiting for a wakeup per event. */
#define EXPORT_BATCH_BYTES 32768
static __u8 batch_export = 0;
/* --sampling: latency events through one BPF ring buffer whose fill level drives the kernel's sampling (all samples
 * while under a quarter full; above, each tunnel's first sample per 100 ms and 1 in N of the rest, N = 2, 8 or 32
 * as it fills); each record then carries its weight (itself and the samples skipped before it). Read by the polling
 * loop (1 ms unless --poll-interval-us). A sample the full ring refuses is counted as a lost latency event.
 * --sampling-spikes: --sampling that also sends each tunnel's spikes (above its smoothed RTT + 4 x variation, up to
 *   4 per 100 ms) with the flag "spike". */
static __u8 sampling = 0;
/* --sampling-budget N --sampling-policy adaptive|fair: random sampling held to N latency samples per second, the
 * probabilities set every 100 ms by update_sampling_budget. adaptive: one probability for every tunnel, budget /
 * predicted samples (Estan et al., "Building a better NetFlow", SIGCOMM 2004; Choi, Park and Zhang, ICC 2003). fair:
 * one per tunnel, min(1, c / predicted samples of the tunnel), c the level that spends the budget (max-min fair
 * shares): quiet tunnels keep every sample. A new tunnel gets the common probability until it has a prediction.
 * The budget behind both is corrected by what was sent (x 1/2 to 2 per window, within 1/4 to 4 budgets). Each
 * sample carries 1 / p as its weight. Implies the ring buffer reader. */
#define BUDGET_WINDOW_NS 100000000ULL
#define BUDGET_TUNNELS 8192  /* open-addressing table of the tunnels' counts, twice tunnel_counts' size */
static long sampling_budget = 0;
static int sampling_fair = 0;static struct ring_buffer *rb_latency = NULL;
static int map_fd_ring_lost = -1;
static __u64 ring_lost_reported = 0;
static long poll_interval_us = 0;
static int export_fd = -1;
static char export_batch[EXPORT_BATCH_BYTES];
static size_t export_used = 0;

struct count_option_t {
    const char *name;
    long max;
    long *value;
};

static struct count_option_t count_options[] = {
    {"--latency-perf-pages", 1L << 16, &latency_perf_pages},
    {"--tcp-obs-perf-pages", 1L << 16, &tcp_obs_perf_pages},
    {"--poll-timeout-ms", 1000, &poll_timeout_ms},
    {"--tcp-corr-window", 1L << 20, &tcp_corr_window},
    {"--tcp-corr-flows", 1L << 16, &tcp_corr_max_flows},
    {"--tcp-corr-ttl-ms", 3600000, &tcp_corr_sample_ttl_ms},
};

struct slice_label_entry_t {
    __u32 teid;
    char slice[MAX_SLICE_LABEL_LEN];
};

static struct slice_label_entry_t slice_labels[MAX_SLICE_LABELS];
static int slice_label_count = 0;

struct tcp_corr_key_t {
    __u8 mode;
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
};

struct tcp_corr_sample_t {
    __u64 timestamp_ns;
    __u32 outer_dst_ip;
    __u32 expected_ack;
    __u32 teid;
    __u32 src_ip;
    __u32 dst_ip;
    __u32 seq;
    __u32 payload_len;
    __u16 src_port;
    __u16 dst_port;
    __u8 flags;
    __u8 active;
    __u8 repeated;
};

struct tcp_corr_flow_t {
    int in_use;
    struct tcp_corr_key_t key;
    __u64 last_seen_ns;
    __u32 next_slot;
    __u32 highest_ack;
    __u8 has_ack;
    struct tcp_rtt_variation_state rtt_variation;
    struct tcp_recovery recovery;
    struct tcp_corr_sample_t *samples; /* tcp_corr_window entries, kept when the flow is reset */
};

static struct tcp_corr_flow_t *tcp_corr_flows;
static struct tcp_repeat_entry tcp_repeat_table[TCP_REPEAT_SLOTS];
static __u64 tcp_corr_last_flush_ns = 0;

struct tcp_corr_metric_totals_t {
    __u64 data_observed;
    __u64 ack_observed;
    __u64 rtt_emitted;
    __u64 pending_evicted_overwrite;
    __u64 pending_evicted_ttl;
    __u64 pending_evicted_flow_reuse;
    __u64 repeat_history_evicted;
    __u64 ack_no_match;
    __u64 recovery_held; /* ACKs released by a retransmission: loss recovery, not reported as RTT */
};

static struct tcp_corr_metric_totals_t tcp_corr_metrics_core = {};
static struct tcp_corr_metric_totals_t tcp_corr_metrics_ran = {};

// Globals used by cleanup/signal handler
static struct gtp_latency_bpf *skel = NULL;
static struct bpf_tc_hook hook = { .sz = sizeof(struct bpf_tc_hook) };
static struct bpf_tc_opts opts_ingress = { .sz = sizeof(struct bpf_tc_opts) };
static struct bpf_tc_opts opts_egress  = { .sz = sizeof(struct bpf_tc_opts) };
static const char *iface = NULL;
static int priority = 1;

static const char *latency_mode_name(__u8 mode) {
    switch (mode) {
        case LATENCY_MODE_CORE:
            return "core";
        case LATENCY_MODE_RAN:
            return "ran";
        case LATENCY_MODE_BOTH:
            return "both";
        default:
            return "unknown";
    }
}

static const char *latency_kind_name(__u8 kind) {
    switch (kind) {
        case LATENCY_KIND_TCP_ACK:
            return "tcp_ack";
        case LATENCY_KIND_ICMP_ECHO:
            return "icmp_echo";
        case LATENCY_KIND_TCP_RECOVERY:
            return "tcp_recovery";
        default:
            return "unknown";
    }
}

static const char *probe_role_name(__u8 role) {
    switch (role) {
        case PROBE_ROLE_GNB:
            return "gnb";
        case PROBE_ROLE_UPF:
            return "upf";
        default:
            return "unknown";
    }
}

static __u8 parse_latency_mode(const char *value) {
    if (strcasecmp(value, "core") == 0)
        return LATENCY_MODE_CORE;
    if (strcasecmp(value, "ran") == 0)
        return LATENCY_MODE_RAN;
    if (strcasecmp(value, "both") == 0 || strcasecmp(value, "e2e") == 0)
        return LATENCY_MODE_BOTH;

    return 0;
}

static __u8 parse_probe_role(const char *value) {
    if (strcasecmp(value, "gnb") == 0)
        return PROBE_ROLE_GNB;
    if (strcasecmp(value, "upf") == 0)
        return PROBE_ROLE_UPF;

    return 0;
}

static const char *icmp_debug_action_name(__u8 action) {
    switch (action) {
        case ICMP_DEBUG_CORE_STORE:
            return "core_store";
        case ICMP_DEBUG_CORE_MATCH:
            return "core_match";
        case ICMP_DEBUG_CORE_MISS:
            return "core_miss";
        case ICMP_DEBUG_RAN_STORE:
            return "ran_store";
        case ICMP_DEBUG_RAN_MATCH:
            return "ran_match";
        case ICMP_DEBUG_RAN_MISS:
            return "ran_miss";
        default:
            return "unknown";
    }
}

static const char *tcp_observation_name(__u8 observation) {
    switch (observation) {
        case TCP_OBS_CORE_DATA:
            return "core_data";
        case TCP_OBS_CORE_ACK:
            return "core_ack";
        case TCP_OBS_RAN_DATA:
            return "ran_data";
        case TCP_OBS_RAN_ACK:
            return "ran_ack";
        default:
            return "unknown";
    }
}

static const char *ip_proto_name(__u8 proto) {
    switch (proto) {
        case IPPROTO_TCP:
            return "tcp";
        case IPPROTO_UDP:
            return "udp";
        case IPPROTO_ICMP:
            return "icmp";
        default:
            return "unknown";
    }
}

static const char *mode_direction_name(__u8 mode) {
    switch (mode) {
        case LATENCY_MODE_CORE:
            return "uplink";
        case LATENCY_MODE_RAN:
            return "downlink";
        default:
            return "unknown";
    }
}

static __u64 monotonic_time_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
}

static struct tcp_corr_metric_totals_t *tcp_corr_metrics_for_mode(__u8 mode) {
    switch (mode) {
        case LATENCY_MODE_CORE:
            return &tcp_corr_metrics_core;
        case LATENCY_MODE_RAN:
            return &tcp_corr_metrics_ran;
        default:
            return NULL;
    }
}

static void format_ipv4(__u32 ip, char *buf, size_t len) {
    snprintf(buf, len, "%u.%u.%u.%u",
             ip & 0xff, (ip >> 8) & 0xff,
             (ip >> 16) & 0xff, (ip >> 24) & 0xff);
}

static __u32 slice_numeric_id(const char *slice_label) {
    if (!slice_label || !slice_label[0])
        return 0;

    __u32 hash = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)slice_label; *p; p++) {
        hash ^= *p;
        hash *= 16777619u;
    }

    return hash ? hash : 1;
}

static void remember_slice_label(__u32 teid, const char *slice_label) {
    if (!slice_label || !slice_label[0])
        return;

    for (int i = 0; i < slice_label_count; i++) {
        if (slice_labels[i].teid == teid) {
            snprintf(slice_labels[i].slice, sizeof(slice_labels[i].slice), "%s", slice_label);
            return;
        }
    }

    if (slice_label_count >= MAX_SLICE_LABELS)
        return;

    slice_labels[slice_label_count].teid = teid;
    snprintf(slice_labels[slice_label_count].slice, sizeof(slice_labels[slice_label_count].slice), "%s", slice_label);
    slice_label_count++;
}

static const char *lookup_slice_label(__u32 teid, __u32 numeric_slice, char *fallback, size_t fallback_len) {
    for (int i = 0; i < slice_label_count; i++) {
        if (slice_labels[i].teid == teid)
            return slice_labels[i].slice;
    }

    snprintf(fallback, fallback_len, "%u", numeric_slice);
    return fallback;
}

static int tcp_seq_gte_user(__u32 lhs, __u32 rhs) {
    return (__s32)(lhs - rhs) >= 0;
}

static int tcp_seq_gt_user(__u32 lhs, __u32 rhs) {
    return (__s32)(lhs - rhs) > 0;
}

static int tcp_corr_key_equal(const struct tcp_corr_key_t *a, const struct tcp_corr_key_t *b) {
    return a->mode == b->mode &&
           a->src_ip == b->src_ip &&
           a->dst_ip == b->dst_ip &&
           a->src_port == b->src_port &&
           a->dst_port == b->dst_port;
}

static void expire_tcp_corr_samples(struct tcp_corr_flow_t *flow, __u64 now_ns) {
    struct tcp_corr_metric_totals_t *metrics = tcp_corr_metrics_for_mode(flow->key.mode);

    for (int i = 0; i < tcp_corr_window; i++) {
        if (!flow->samples[i].active)
            continue;
        if (now_ns >= flow->samples[i].timestamp_ns &&
            now_ns - flow->samples[i].timestamp_ns > tcp_corr_sample_ttl_ns) {
            flow->samples[i].active = 0;
            if (metrics)
                metrics->pending_evicted_ttl++;
        }
    }
}

static int tcp_corr_flow_has_active_samples(const struct tcp_corr_flow_t *flow) {
    for (int i = 0; i < tcp_corr_window; i++) {
        if (flow->samples[i].active)
            return 1;
    }
    return 0;
}

static int tcp_corr_flow_active_sample_count(const struct tcp_corr_flow_t *flow) {
    int count = 0;

    for (int i = 0; i < tcp_corr_window; i++) {
        if (flow->samples[i].active)
            count++;
    }

    return count;
}

static void reset_tcp_corr_flow(struct tcp_corr_flow_t *flow) {
    struct tcp_corr_sample_t *samples = flow->samples;

    memset(samples, 0, (size_t)tcp_corr_window * sizeof(*samples));
    memset(flow, 0, sizeof(*flow));
    flow->samples = samples;
}

static int init_tcp_corr_flows(void) {
    struct tcp_corr_sample_t *samples = calloc((size_t)tcp_corr_max_flows * tcp_corr_window, sizeof(*samples));

    tcp_corr_flows = calloc(tcp_corr_max_flows, sizeof(*tcp_corr_flows));
    if (!samples || !tcp_corr_flows) {
        free(samples);
        free(tcp_corr_flows);
        return -1;
    }
    for (int i = 0; i < tcp_corr_max_flows; i++)
        tcp_corr_flows[i].samples = samples + (size_t)i * tcp_corr_window;
    return 0;
}

static struct tcp_corr_flow_t *lookup_tcp_corr_flow(const struct tcp_corr_key_t *key, __u64 now_ns, int create) {
    int free_index = -1;
    int reusable_index = -1;
    int oldest_index = -1;
    __u64 oldest_last_seen = 0;

    for (int i = 0; i < tcp_corr_max_flows; i++) {
        struct tcp_corr_flow_t *flow = &tcp_corr_flows[i];

        if (!flow->in_use) {
            if (free_index < 0)
                free_index = i;
            continue;
        }

        if (keyed_lookup) {
            if (tcp_corr_key_equal(&flow->key, key)) {
                expire_tcp_corr_samples(flow, now_ns);
                flow->last_seen_ns = now_ns;
                return flow;
            }
            if (oldest_index < 0 || flow->last_seen_ns < oldest_last_seen) {
                oldest_index = i;
                oldest_last_seen = flow->last_seen_ns;
            }
            continue;
        }

        expire_tcp_corr_samples(flow, now_ns);
        if (!tcp_corr_flow_has_active_samples(flow) &&
            now_ns >= flow->last_seen_ns &&
            now_ns - flow->last_seen_ns > tcp_corr_sample_ttl_ns) {
            reset_tcp_corr_flow(flow);
            if (free_index < 0)
                free_index = i;
            continue;
        }

        if (tcp_corr_key_equal(&flow->key, key)) {
            flow->last_seen_ns = now_ns;
            return flow;
        }

        if (!tcp_corr_flow_has_active_samples(flow) && reusable_index < 0)
            reusable_index = i;

        if (oldest_index < 0 || flow->last_seen_ns < oldest_last_seen) {
            oldest_index = i;
            oldest_last_seen = flow->last_seen_ns;
        }
    }

    if (!create)
        return NULL;

    int index = free_index;
    if (index < 0)
        index = reusable_index;
    if (index < 0)
        index = oldest_index;
    if (index < 0)
        return NULL;

    if (tcp_corr_flows[index].in_use) {
        int active_count = tcp_corr_flow_active_sample_count(&tcp_corr_flows[index]);
        struct tcp_corr_metric_totals_t *metrics = tcp_corr_metrics_for_mode(tcp_corr_flows[index].key.mode);
        if (active_count > 0 && metrics)
            metrics->pending_evicted_flow_reuse += (__u64)active_count;
    }

    reset_tcp_corr_flow(&tcp_corr_flows[index]);
    tcp_corr_flows[index].in_use = 1;
    tcp_corr_flows[index].key = *key;
    tcp_corr_flows[index].last_seen_ns = now_ns;
    return &tcp_corr_flows[index];
}

/* --keyed-lookup: what the lookup no longer does on every packet, once a second over every flow. */
static void sweep_tcp_corr_flows(void) {
    static __u64 last_sweep_ns = 0;
    __u64 now_ns = monotonic_time_ns();  /* the clock of the samples' kernel timestamps */

    if (now_ns - last_sweep_ns < 1000000000ULL)
        return;
    last_sweep_ns = now_ns;
    for (int i = 0; i < tcp_corr_max_flows; i++) {
        struct tcp_corr_flow_t *flow = &tcp_corr_flows[i];
        if (!flow->in_use)
            continue;
        expire_tcp_corr_samples(flow, now_ns);
        if (!tcp_corr_flow_has_active_samples(flow) && now_ns >= flow->last_seen_ns &&
            now_ns - flow->last_seen_ns > tcp_corr_sample_ttl_ns)
            reset_tcp_corr_flow(flow);
    }
}

static void cleanup(void) {
    if (!iface) {
        fprintf(stderr, "cleanup: iface is NULL\n");
        return;
    }

    fprintf(stderr, "\n🧼 Cleaning up eBPF filters on interface %s...\n", iface);

    hook.ifindex = if_nametoindex(iface);
    if (hook.ifindex == 0) {
        fprintf(stderr, "⚠️ cleanup: could not resolve ifindex for %s\n", iface);
        goto destroy_skel;
    }

    // Detach ingress
    hook.attach_point = BPF_TC_INGRESS;
    if (bpf_tc_detach(&hook, &opts_ingress) != 0) {
        fprintf(stderr, "⚠️ bpf_tc_detach failed on ingress. Trying tc fallback...\n");
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "tc filter del dev %s ingress prio %u", iface, (unsigned)priority);
        system(cmd);
    }

    // Detach egress
    hook.attach_point = BPF_TC_EGRESS;
    if (bpf_tc_detach(&hook, &opts_egress) != 0) {
        fprintf(stderr, "⚠️ bpf_tc_detach failed on egress. Trying tc fallback...\n");
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "tc filter del dev %s egress prio %u", iface, (unsigned)priority);
        system(cmd);
    }

destroy_skel:
    if (skel) {
        gtp_latency_bpf__destroy(skel);
        skel = NULL;
    }
    if (packet_collector_fd >= 0) {
        close(packet_collector_fd);
        packet_collector_fd = -1;
    }

    fprintf(stderr, "✅ Cleanup complete.\n");
}

static void sig_handler(int signo) {
    (void)signo;
    exiting = 1;
    cleanup();
}

static void handle_teid_event(void *ctx, int cpu, void *data, __u32 size) {
    (void)ctx; (void)cpu; (void)size;
    const struct teid_event_t *evt = data;
    const char *src = (evt->source == 0) ? "INGRESS" : "EGRESS ";
    // printf("[%s] TEID: 0x%08x\n", src, evt->teid);
}

static void add_common_event_fields(json_object *root, __u32 teid, __u8 mode) {
    __u32 slice_id = 0;
    char teid_str[16];
    char slice_fallback[16];
    const char *slice_label;

    if (map_fd_teid_slice >= 0)
        bpf_map_lookup_elem(map_fd_teid_slice, &teid, &slice_id);

    snprintf(teid_str, sizeof(teid_str), "0x%08x", teid);
    slice_label = lookup_slice_label(teid, slice_id, slice_fallback, sizeof(slice_fallback));

    json_object_object_add(root, "teid", json_object_new_string(teid_str));
    json_object_object_add(root, "slice", json_object_new_string(slice_label));
    json_object_object_add(root, "mode", json_object_new_string(latency_mode_name(mode)));
}

static void send_export_datagram(const char *payload, size_t length) {
    if (export_fd < 0) {
        struct sockaddr_un addr = {.sun_family = AF_UNIX};
        strncpy(addr.sun_path, "/tmp/gtp_latency.sock", sizeof(addr.sun_path) - 1);
        export_fd = socket(AF_UNIX, SOCK_DGRAM, 0);
        if (export_fd >= 0 && connect(export_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
            close(export_fd);
            export_fd = -1;
        }
    }
    if (export_fd >= 0 && send(export_fd, payload, length, 0) < 0 && errno != EAGAIN) {
        close(export_fd);  /* the exporter restarted: connect again on the next datagram */
        export_fd = -1;
    }
}

static void flush_export_batch(void) {
    if (export_used > 0)
        send_export_datagram(export_batch, export_used);
    export_used = 0;
}

static void send_json_to_exporter(json_object *root) {
    if (batch_export) {
        size_t length = 0;
        const char *payload = json_object_to_json_string_length(root, JSON_C_TO_STRING_PLAIN, &length);
        if (export_used + length + 1 > sizeof(export_batch))
            flush_export_batch();
        if (length + 1 > sizeof(export_batch)) {
            send_export_datagram(payload, length);
            return;
        }
        if (export_used > 0)
            export_batch[export_used++] = '\n';
        memcpy(export_batch + export_used, payload, length);
        export_used += length;
        return;
    }
    int sock = socket(AF_UNIX, SOCK_DGRAM, 0);
    if (sock >= 0) {
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        strncpy(addr.sun_path, "/tmp/gtp_latency.sock", sizeof(addr.sun_path) - 1);

        const char *payload = json_object_to_json_string(root);
        (void)sendto(sock, payload, strlen(payload), 0, (struct sockaddr *)&addr, sizeof(addr));
        close(sock);
    }
}

static int init_packet_collector_socket(const char *host, const char *port) {
    struct addrinfo hints;
    struct addrinfo *result = NULL;
    struct addrinfo *rp;
    int fd = -1;
    int rc;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_protocol = IPPROTO_UDP;

    rc = getaddrinfo(host, port, &hints, &result);
    if (rc != 0) {
        fprintf(stderr, "Could not resolve packet collector %s:%s: %s\n",
                host, port, gai_strerror(rc));
        return -1;
    }

    for (rp = result; rp != NULL; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0)
            continue;

        memcpy(&packet_collector_addr, rp->ai_addr, rp->ai_addrlen);
        packet_collector_addrlen = rp->ai_addrlen;
        break;
    }

    freeaddrinfo(result);

    if (fd < 0) {
        fprintf(stderr, "Could not create UDP socket for packet collector %s:%s\n", host, port);
        return -1;
    }

    return fd;
}

static void send_json_to_packet_collector(json_object *root) {
    if (packet_collector_fd < 0 || packet_collector_addrlen == 0)
        return;

    const char *payload = json_object_to_json_string(root);
    (void)sendto(packet_collector_fd, payload, strlen(payload), 0,
                 (struct sockaddr *)&packet_collector_addr, packet_collector_addrlen);
}

static void emit_latency_json(const struct latency_event_t *evt) {
    __u32 teid = evt->teid;
    __u8 mode = evt->mode;
    __u8 kind = evt->kind;
    __u64 latency_ns = evt->latency_ns;
    __u32 outer_dst_ip = evt->outer_dst_ip;
    json_object *root = json_object_new_object();
    char endpoint[16];
    format_ipv4(outer_dst_ip, endpoint, sizeof(endpoint));
    json_object_object_add(root, "outer_dst_ip", json_object_new_string(endpoint));
    json_object_object_add(root, "event_type", json_object_new_string("latency"));
    add_common_event_fields(root, teid, mode);
    json_object_object_add(root, "latency_ns", json_object_new_int64((int64_t)latency_ns));
    json_object_object_add(root, "kind", json_object_new_string(latency_kind_name(kind)));
    if (sampling == 3) {
        double probability = evt->probability / 4294967295.0;
        json_object_object_add(root, "probability", json_object_new_double(probability));
        json_object_object_add(root, "weight", json_object_new_double(probability > 0 ? 1.0 / probability : 0));
    } else if (sampling) {
        json_object_object_add(root, "weight", json_object_new_int((int)evt->weight));
        json_object_object_add(root, "spike", json_object_new_int((int)evt->spike));
    }
    if (sample_times) {
        json_object_object_add(root, "sent_ns", json_object_new_int64((int64_t)evt->sent_ns));
        json_object_object_add(root, "acked_ns", json_object_new_int64((int64_t)evt->acked_ns));
        json_object_object_add(root, "ack", json_object_new_int64((int64_t)evt->ack));
    }
    send_json_to_exporter(root);
    json_object_put(root);
}

static void emit_tcp_path_signal(const struct tcp_observation_event_t *evt, const char *signal) {
    json_object *root = json_object_new_object();
    char endpoint[16];
    format_ipv4(evt->outer_dst_ip, endpoint, sizeof(endpoint));
    json_object_object_add(root, "event_type", json_object_new_string("tcp_path_signal"));
    json_object_object_add(root, "outer_dst_ip", json_object_new_string(endpoint));
    json_object_object_add(root, "signal", json_object_new_string(signal));
    json_object_object_add(root, "direction", json_object_new_string(
        evt->mode == LATENCY_MODE_CORE ? "uplink" : "downlink"));
    add_common_event_fields(root, evt->teid, evt->mode);
    send_json_to_exporter(root);
    json_object_put(root);
}

static void emit_tcp_rtt_variation(const struct tcp_corr_sample_t *sample, __u8 mode,
                                    uint64_t variation_ns) {
    json_object *root = json_object_new_object();
    char endpoint[16];
    format_ipv4(sample->outer_dst_ip, endpoint, sizeof(endpoint));
    json_object_object_add(root, "event_type", json_object_new_string("tcp_rtt_variation"));
    json_object_object_add(root, "outer_dst_ip", json_object_new_string(endpoint));
    json_object_object_add(root, "direction", json_object_new_string(mode_direction_name(mode)));
    json_object_object_add(root, "variation_ns", json_object_new_int64((int64_t)variation_ns));
    add_common_event_fields(root, sample->teid, mode);
    send_json_to_exporter(root);
    json_object_put(root);
}

static void emit_debug_json(__u32 teid, __u8 mode, const char *debug_proto, const char *debug_action) {
    json_object *root = json_object_new_object();
    json_object_object_add(root, "event_type", json_object_new_string("latency_debug"));
    add_common_event_fields(root, teid, mode);
    json_object_object_add(root, "debug_proto", json_object_new_string(debug_proto));
    json_object_object_add(root, "debug_action", json_object_new_string(debug_action));
    send_json_to_exporter(root);
    json_object_put(root);
}

static void emit_lost_json(const char *stream, __u64 lost_count) {
    json_object *root = json_object_new_object();
    json_object_object_add(root, "event_type", json_object_new_string("latency_lost"));
    json_object_object_add(root, "stream", json_object_new_string(stream));
    json_object_object_add(root, "lost_count", json_object_new_int64((int64_t)lost_count));
    send_json_to_exporter(root);
    json_object_put(root);
}

static void emit_tcp_corr_stats_json(__u8 mode, const struct tcp_corr_metric_totals_t *metrics) {
    json_object *root = json_object_new_object();

    json_object_object_add(root, "event_type", json_object_new_string("tcp_corr_stats"));
    json_object_object_add(root, "mode", json_object_new_string(latency_mode_name(mode)));
    json_object_object_add(root, "data_observed_count", json_object_new_int64((int64_t)metrics->data_observed));
    json_object_object_add(root, "ack_observed_count", json_object_new_int64((int64_t)metrics->ack_observed));
    json_object_object_add(root, "rtt_emitted_count", json_object_new_int64((int64_t)metrics->rtt_emitted));
    json_object_object_add(root, "pending_evicted_overwrite_count", json_object_new_int64((int64_t)metrics->pending_evicted_overwrite));
    json_object_object_add(root, "pending_evicted_ttl_count", json_object_new_int64((int64_t)metrics->pending_evicted_ttl));
    json_object_object_add(root, "pending_evicted_flow_reuse_count", json_object_new_int64((int64_t)metrics->pending_evicted_flow_reuse));
    json_object_object_add(root, "repeat_history_evicted_count", json_object_new_int64((int64_t)metrics->repeat_history_evicted));
    json_object_object_add(root, "ack_no_match_count", json_object_new_int64((int64_t)metrics->ack_no_match));
    json_object_object_add(root, "recovery_held_count", json_object_new_int64((int64_t)metrics->recovery_held));
    send_json_to_exporter(root);
    json_object_put(root);
}

static void flush_tcp_corr_metrics(int force) {
    __u64 now_ns = monotonic_time_ns();

    if (!force) {
        if (tcp_corr_last_flush_ns == 0) {
            tcp_corr_last_flush_ns = now_ns;
            return;
        }
        if (now_ns - tcp_corr_last_flush_ns < 1000000000ULL)
            return;
    }

    struct {
        __u8 mode;
        struct tcp_corr_metric_totals_t *metrics;
    } groups[] = {
        { LATENCY_MODE_CORE, &tcp_corr_metrics_core },
        { LATENCY_MODE_RAN,  &tcp_corr_metrics_ran  },
    };

    for (size_t i = 0; i < sizeof(groups) / sizeof(groups[0]); i++) {
        struct tcp_corr_metric_totals_t *metrics = groups[i].metrics;
        if (!metrics->data_observed &&
            !metrics->ack_observed &&
            !metrics->rtt_emitted &&
            !metrics->pending_evicted_overwrite &&
            !metrics->pending_evicted_ttl &&
            !metrics->pending_evicted_flow_reuse &&
            !metrics->repeat_history_evicted &&
            !metrics->ack_no_match &&
            !metrics->recovery_held) {
            continue;
        }

        emit_tcp_corr_stats_json(groups[i].mode, metrics);
        memset(metrics, 0, sizeof(*metrics));
    }

    tcp_corr_last_flush_ns = now_ns;
}

static void emit_packet_rtt_sample_json(const struct tcp_corr_sample_t *sample, __u8 mode, __u64 latency_ns) {
    __u32 slice_id = 0;
    char teid_str[16];
    char slice_fallback[16];
    const char *slice_label;
    char src_ip[16];
    char dst_ip[16];
    json_object *root = json_object_new_object();

    if (!packet_pairing_enabled_runtime || packet_collector_fd < 0)
        return;

    if (map_fd_teid_slice >= 0)
        bpf_map_lookup_elem(map_fd_teid_slice, &sample->teid, &slice_id);

    snprintf(teid_str, sizeof(teid_str), "0x%08x", sample->teid);
    slice_label = lookup_slice_label(sample->teid, slice_id, slice_fallback, sizeof(slice_fallback));
    char endpoint[16];
    format_ipv4(sample->outer_dst_ip, endpoint, sizeof(endpoint));
    json_object_object_add(root, "outer_dst_ip", json_object_new_string(endpoint));
    format_ipv4(sample->src_ip, src_ip, sizeof(src_ip));
    format_ipv4(sample->dst_ip, dst_ip, sizeof(dst_ip));

    json_object_object_add(root, "event_type", json_object_new_string("packet_rtt_sample"));
    json_object_object_add(root, "observer_role", json_object_new_string(probe_role_name(configured_probe_role)));
    json_object_object_add(root, "teid", json_object_new_string(teid_str));
    json_object_object_add(root, "slice", json_object_new_string(slice_label));
    json_object_object_add(root, "mode", json_object_new_string(latency_mode_name(mode)));
    json_object_object_add(root, "logical_direction", json_object_new_string(mode_direction_name(mode)));
    json_object_object_add(root, "proto", json_object_new_string(ip_proto_name(IPPROTO_TCP)));
    json_object_object_add(root, "src_ip", json_object_new_string(src_ip));
    json_object_object_add(root, "dst_ip", json_object_new_string(dst_ip));
    json_object_object_add(root, "src_port", json_object_new_int((int)sample->src_port));
    json_object_object_add(root, "dst_port", json_object_new_int((int)sample->dst_port));
    json_object_object_add(root, "seq", json_object_new_int64((int64_t)sample->seq));
    json_object_object_add(root, "payload_len", json_object_new_int64((int64_t)sample->payload_len));
    json_object_object_add(root, "tcp_flags", json_object_new_int((int)sample->flags));
    json_object_object_add(root, "local_rtt_ns", json_object_new_int64((int64_t)latency_ns));

    if (probe_pod_name && *probe_pod_name)
        json_object_object_add(root, "observer_pod", json_object_new_string(probe_pod_name));
    if (probe_node_name && *probe_node_name)
        json_object_object_add(root, "observer_node", json_object_new_string(probe_node_name));
    if (probe_target_name && *probe_target_name)
        json_object_object_add(root, "observer_target", json_object_new_string(probe_target_name));

    send_json_to_packet_collector(root);
    json_object_put(root);
}

struct tunnel_rate_t {
    __u32 teid;
    int used;
    __u64 seen;
    __u64 sent;
    double predicted;  /* samples per window, moving average with gain 1/8 */
};

static struct tunnel_rate_t tunnel_rates[BUDGET_TUNNELS];
static __u64 budget_window_start_ns = 0;
static double budget_target = 0;  /* the budget per window, corrected by what was sent */

static struct tunnel_rate_t *tunnel_rate(__u32 teid) {
    for (__u32 i = 0; i < BUDGET_TUNNELS; i++) {
        struct tunnel_rate_t *entry = &tunnel_rates[(teid * 2654435761u + i) % BUDGET_TUNNELS];
        if (!entry->used || entry->teid == teid) {
            if (!entry->used)
                *entry = (struct tunnel_rate_t){.teid = teid, .used = 1, .predicted = -1};
            return entry;
        }
    }
    return NULL;
}

static int compare_doubles(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

/* The level c such that the sum of min(rate, c) is the budget; a large value if every rate fits. */
static double water_level(double *rates, int count, double budget) {
    qsort(rates, (size_t)count, sizeof(*rates), compare_doubles);
    for (int i = 0; i < count; i++) {
        if (rates[i] * (count - i) > budget)
            return budget / (count - i);
        budget -= rates[i];
    }
    return 1e18;
}

/* Every 100 ms: each tunnel's samples in the window, their moving average, then the probabilities. */
static void update_sampling_budget(void) {
    static double rates[BUDGET_TUNNELS];
    __u64 now = monotonic_time_ns();
    if (budget_window_start_ns == 0) {
        budget_window_start_ns = now;
        budget_target = sampling_budget * (BUDGET_WINDOW_NS / 1e9);
        return;
    }
    if (now - budget_window_start_ns < BUDGET_WINDOW_NS)
        return;
    double window_budget = sampling_budget * ((now - budget_window_start_ns) / 1e9);
    budget_window_start_ns = now;

    int counts_fd = bpf_map__fd(skel->maps.tunnel_counts);
    int probability_fd = bpf_map__fd(skel->maps.tunnel_probability);
    __u32 key, next, *previous = NULL;
    double total = 0, sent = 0;
    int count = 0;
    while (count < BUDGET_TUNNELS / 2 && bpf_map_get_next_key(counts_fd, previous, &next) == 0) {
        struct tunnel_counts_t counts;
        key = next;
        previous = &key;
        struct tunnel_rate_t *rate = tunnel_rate(key);
        if (!rate || bpf_map_lookup_elem(counts_fd, &key, &counts) != 0)
            continue;
        double seen = (double)(counts.seen - rate->seen);
        sent += (double)(counts.sent - rate->sent);
        rate->seen = counts.seen;
        rate->sent = counts.sent;
        rate->predicted = rate->predicted < 0 ? seen : rate->predicted + (seen - rate->predicted) / 8;
        total += rate->predicted;
        rates[count++] = rate->predicted;
    }
    if (sent > 0) {
        double correction = window_budget / sent;
        budget_target *= correction < 0.5 ? 0.5 : correction > 2 ? 2 : correction;
    }
    if (budget_target > 4 * window_budget)
        budget_target = 4 * window_budget;
    if (budget_target < window_budget / 4)
        budget_target = window_budget / 4;
    double level = sampling_fair ? water_level(rates, count, budget_target) : 0;
    double common = total > budget_target ? budget_target / total : 1;
    __u32 zero = 0, common_threshold = common >= 1 ? 0xffffffff : (__u32)(common * 4294967295.0) | 1;
    bpf_map_update_elem(bpf_map__fd(skel->maps.default_probability), &zero, &common_threshold, BPF_ANY);

    previous = NULL;
    while (bpf_map_get_next_key(counts_fd, previous, &next) == 0) {
        key = next;
        previous = &key;
        struct tunnel_rate_t *rate = tunnel_rate(key);
        if (!rate || rate->predicted < 0)
            continue;
        double p = sampling_fair ? (rate->predicted > level ? level / rate->predicted : 1) : common;
        __u32 threshold = p >= 1 ? 0xffffffff : (__u32)(p * 4294967295.0);
        if (threshold == 0)
            threshold = 1;
        bpf_map_update_elem(probability_fd, &key, &threshold, BPF_ANY);
    }
}

static int handle_ring_latency_event(void *ctx, void *data, size_t size) {
    (void)ctx; (void)size;
    emit_latency_json((const struct latency_event_t *)data);
    return 0;
}

/* --sampling: events the full ring buffer refused, summed over CPUs, reported as they grow (stream "latency"). */
static void report_ring_lost(void) {
    int cpus = libbpf_num_possible_cpus();
    __u64 values[cpus > 0 ? cpus : 1];
    __u32 key = 0;
    __u64 total = 0;

    if (map_fd_ring_lost < 0 || cpus <= 0 || bpf_map_lookup_elem(map_fd_ring_lost, &key, values) != 0)
        return;
    for (int i = 0; i < cpus; i++)
        total += values[i];
    if (total > ring_lost_reported) {
        emit_lost_json("latency", total - ring_lost_reported);
        ring_lost_reported = total;
    }
}

static void handle_latency_event(void *ctx, int cpu, void *data, __u32 size) {
    (void)ctx; (void)cpu; (void)size;

    const struct latency_event_t *evt = data;
    emit_latency_json(evt);
}

static void handle_flow_event(void *ctx, int cpu, void *data, __u32 size) {
    (void)ctx; (void)cpu; (void)size;

    if (!debug_match_enabled)
        return;

    const struct flow_event_t *evt = data;
    const char *dir = (evt->direction == 0) ? "INGRESS" : "EGRESS";

    if (evt->proto == 255) {
        printf("[FLOW-FAIL] %s TEID 0x%08x: failed to parse flow headers\n", dir, evt->teid);
        return;
    }

    char src_ip[16], dst_ip[16];
    snprintf(src_ip, sizeof(src_ip), "%u.%u.%u.%u",
             evt->src_ip & 0xff, (evt->src_ip >> 8) & 0xff,
             (evt->src_ip >> 16) & 0xff, (evt->src_ip >> 24) & 0xff);

    snprintf(dst_ip, sizeof(dst_ip), "%u.%u.%u.%u",
             evt->dst_ip & 0xff, (evt->dst_ip >> 8) & 0xff,
             (evt->dst_ip >> 16) & 0xff, (evt->dst_ip >> 24) & 0xff);

    printf("[FLOW] %s TEID 0x%08x @ %llu ns: %s:%u → %s:%u (proto %u)\n",
           dir, evt->teid, (unsigned long long)evt->timestamp_ns,
           src_ip, evt->src_port, dst_ip, evt->dst_port, evt->proto);
}

static void handle_tcp_observation_event(void *ctx, int cpu, void *data, __u32 size) {
    (void)ctx; (void)cpu;
    if (size < sizeof(struct tcp_observation_event_t))
        return;

    const struct tcp_observation_event_t *evt = data;
    if (evt->observation == TCP_OBS_RESET) {
        emit_tcp_path_signal(evt, "reset");
        return;
    }
    struct tcp_corr_key_t key = {};
    struct tcp_corr_flow_t *flow;
    struct tcp_corr_metric_totals_t *metrics = tcp_corr_metrics_for_mode(evt->mode);
    char src_ip[16], dst_ip[16];

    format_ipv4(evt->src_ip, src_ip, sizeof(src_ip));
    format_ipv4(evt->dst_ip, dst_ip, sizeof(dst_ip));

    if (evt->observation == TCP_OBS_CORE_DATA || evt->observation == TCP_OBS_RAN_DATA) {
        if (metrics)
            metrics->data_observed++;

        int repeated = 0;
        if (evt->payload_len && !(evt->flags & 0x06)) {
            struct tcp_repeat_key repeat_key = {
                .teid = evt->teid, .outer_dst_ip = evt->outer_dst_ip,
                .src_ip = evt->src_ip, .dst_ip = evt->dst_ip,
                .ports = ((__u32)evt->src_port << 16) | evt->dst_port,
                .seq = evt->seq, .payload_len = evt->payload_len, .mode = evt->mode,
            };
            uint32_t evicted_mode;
            repeated = tcp_repeat_observe(tcp_repeat_table, &repeat_key, evt->timestamp_ns, &evicted_mode);
            struct tcp_corr_metric_totals_t *victim_metrics = tcp_corr_metrics_for_mode(evicted_mode);
            if (victim_metrics)
                victim_metrics->repeat_history_evicted++;
            if (repeated)
                emit_tcp_path_signal(evt, "retransmission_candidate");
        }

        key.mode = evt->mode;
        key.src_ip = evt->src_ip;
        key.dst_ip = evt->dst_ip;
        key.src_port = evt->src_port;
        key.dst_port = evt->dst_port;

        flow = lookup_tcp_corr_flow(&key, evt->timestamp_ns, 1);
        if (!flow)
            return;

        if (repeated) {
            for (int i = 0; i < tcp_corr_window; i++) {
                struct tcp_corr_sample_t *pending = &flow->samples[i];
                if (pending->active && pending->seq == evt->seq &&
                    pending->teid == evt->teid && pending->outer_dst_ip == evt->outer_dst_ip)
                    pending->repeated = 1;
            }
        }

        if (evt->seq_advance)
            tcp_recovery_on_data(&flow->recovery, evt->seq, evt->seq + evt->seq_advance, evt->timestamp_ns);

        /* Events reach user space through per-CPU buffers, so an ACK can come before the data it acknowledges.
         * Such data is not stored: a later ACK would match it and report its age as a round-trip time. */
        if (flow->has_ack && tcp_seq_gte_user(flow->highest_ack, evt->seq + evt->seq_advance)) {
            if (debug_match_enabled) {
                printf("[TCP-CORR] %s mode=%s action=late TEID 0x%08x %s:%u -> %s:%u "
                       "flags=0x%02x seq=%u ack=%u expected=%u payload=%u\n",
                       tcp_observation_name(evt->observation), latency_mode_name(evt->mode), evt->teid,
                       src_ip, evt->src_port, dst_ip, evt->dst_port,
                       evt->flags, evt->seq, evt->ack_seq, evt->seq + evt->seq_advance, evt->payload_len);
                emit_debug_json(evt->teid, evt->mode, "tcp",
                                evt->mode == LATENCY_MODE_CORE ? "core_late" : "ran_late");
            }
            return;
        }

        int slot_index = -1;
        for (int i = 0; i < tcp_corr_window; i++) {
            if (!flow->samples[i].active) {
                slot_index = i;
                break;
            }
        }
        if (slot_index < 0)
            slot_index = flow->next_slot % tcp_corr_window;

        if (flow->samples[slot_index].active && metrics)
            metrics->pending_evicted_overwrite++;

        flow->samples[slot_index].timestamp_ns = evt->timestamp_ns;
        flow->samples[slot_index].expected_ack = evt->seq + evt->seq_advance;
        flow->samples[slot_index].teid = evt->teid;
        flow->samples[slot_index].outer_dst_ip = evt->outer_dst_ip;
        flow->samples[slot_index].src_ip = evt->src_ip;
        flow->samples[slot_index].dst_ip = evt->dst_ip;
        flow->samples[slot_index].seq = evt->seq;
        flow->samples[slot_index].payload_len = evt->payload_len;
        flow->samples[slot_index].src_port = evt->src_port;
        flow->samples[slot_index].dst_port = evt->dst_port;
        flow->samples[slot_index].flags = evt->flags;
        flow->samples[slot_index].active = 1;
        flow->samples[slot_index].repeated = repeated;
        flow->next_slot = (slot_index + 1) % tcp_corr_window;
        flow->last_seen_ns = evt->timestamp_ns;

        if (debug_match_enabled) {
            printf("[TCP-CORR] %s mode=%s action=store TEID 0x%08x %s:%u -> %s:%u "
                   "flags=0x%02x seq=%u ack=%u expected=%u payload=%u\n",
                   tcp_observation_name(evt->observation), latency_mode_name(evt->mode), evt->teid,
                   src_ip, evt->src_port, dst_ip, evt->dst_port,
                   evt->flags, evt->seq, evt->ack_seq, evt->seq + evt->seq_advance, evt->payload_len);
            emit_debug_json(evt->teid, evt->mode, "tcp",
                            evt->mode == LATENCY_MODE_CORE ? "core_store" : "ran_store");
        }
        return;
    }

    if (metrics)
        metrics->ack_observed++;

    key.mode = evt->mode;
    key.src_ip = evt->dst_ip;
    key.dst_ip = evt->src_ip;
    key.src_port = evt->dst_port;
    key.dst_port = evt->src_port;

    flow = lookup_tcp_corr_flow(&key, evt->timestamp_ns, 0);
    if (!flow) {
        if (metrics)
            metrics->ack_no_match++;
        if (debug_match_enabled) {
            printf("[TCP-CORR] %s mode=%s action=miss TEID 0x%08x %s:%u -> %s:%u "
                   "flags=0x%02x seq=%u ack=%u expected=0 payload=%u\n",
                   tcp_observation_name(evt->observation), latency_mode_name(evt->mode), evt->teid,
                   src_ip, evt->src_port, dst_ip, evt->dst_port,
                   evt->flags, evt->seq, evt->ack_seq, evt->payload_len);
            emit_debug_json(evt->teid, evt->mode, "tcp",
                            evt->mode == LATENCY_MODE_CORE ? "core_miss" : "ran_miss");
        }
        return;
    }

    int matched = 0;
    int best_index = -1;

    /* The ACK retires every sample it covers and is matched to the newest of them. */
    for (int i = 0; i < tcp_corr_window; i++) {
        struct tcp_corr_sample_t *sample = &flow->samples[i];
        struct tcp_corr_sample_t *best_sample;

        if (!sample->active)
            continue;
        if (!tcp_seq_gte_user(evt->ack_seq, sample->expected_ack))
            continue;
        sample->active = 0;

        if (best_index < 0) {
            best_index = i;
            continue;
        }

        best_sample = &flow->samples[best_index];
        if (tcp_seq_gt_user(sample->expected_ack, best_sample->expected_ack) ||
            (sample->expected_ack == best_sample->expected_ack &&
             sample->timestamp_ns > best_sample->timestamp_ns)) {
            best_index = i;
        }
    }

    if (!flow->has_ack || tcp_seq_gt_user(evt->ack_seq, flow->highest_ack)) {
        flow->highest_ack = evt->ack_seq;
        flow->has_ack = 1;
    }
    /* Data timestamped after its ACK gives no round-trip time. */
    if (best_index >= 0 && flow->samples[best_index].timestamp_ns > evt->timestamp_ns)
        best_index = -1;

    /* An ACK released by a retransmission measures the loss recovery, not the path: no RTT sample. */
    int held = 0;
    if (best_index >= 0 && tcp_recovery_held(&flow->recovery, flow->samples[best_index].expected_ack,
                                             flow->samples[best_index].timestamp_ns)) {
        struct tcp_corr_sample_t *sample = &flow->samples[best_index];
        held = 1;
        if (metrics)
            metrics->recovery_held++;
        if (debug_match_enabled) {
            printf("[TCP-CORR] %s mode=%s action=recovery TEID 0x%08x %s:%u -> %s:%u "
                   "flags=0x%02x seq=%u ack=%u expected=%u payload=%u latency=%llu\n",
                   tcp_observation_name(evt->observation), latency_mode_name(evt->mode), sample->teid,
                   src_ip, evt->src_port, dst_ip, evt->dst_port,
                   evt->flags, evt->seq, evt->ack_seq, sample->expected_ack, evt->payload_len,
                   (unsigned long long)(evt->timestamp_ns - sample->timestamp_ns));
            emit_debug_json(sample->teid, evt->mode, "tcp",
                            evt->mode == LATENCY_MODE_CORE ? "core_recovery" : "ran_recovery");
        }
        best_index = -1;
    }
    tcp_recovery_on_ack(&flow->recovery, evt->ack_seq);

    if (best_index >= 0) {
        struct tcp_corr_sample_t *sample = &flow->samples[best_index];
        __u64 latency_ns = evt->timestamp_ns - sample->timestamp_ns;

        emit_packet_rtt_sample_json(sample, evt->mode, latency_ns);
        /* Variation uses exact data ACKs only, without changing legacy RTT matching. */
        if (!sample->repeated && sample->payload_len && !(sample->flags & 0x07) &&
            !(evt->flags & 0x04) &&
            evt->ack_seq == sample->expected_ack && evt->timestamp_ns > sample->timestamp_ns) {
            uint64_t variation_ns;
            if (tcp_rtt_variation_observe(&flow->rtt_variation, sample->teid, sample->outer_dst_ip,
                                          evt->timestamp_ns, latency_ns, &variation_ns))
                emit_tcp_rtt_variation(sample, evt->mode, variation_ns);
        }
        matched = 1;
        if (metrics)
            metrics->rtt_emitted++;

        if (debug_match_enabled) {
            printf("[TCP-CORR] %s mode=%s action=match TEID 0x%08x %s:%u -> %s:%u "
                   "flags=0x%02x seq=%u ack=%u expected=%u payload=%u latency=%llu\n",
                   tcp_observation_name(evt->observation), latency_mode_name(evt->mode), sample->teid,
                   src_ip, evt->src_port, dst_ip, evt->dst_port,
                   evt->flags, evt->seq, evt->ack_seq, sample->expected_ack, evt->payload_len,
                   (unsigned long long)latency_ns);
            emit_debug_json(sample->teid, evt->mode, "tcp",
                            evt->mode == LATENCY_MODE_CORE ? "core_match" : "ran_match");
        }
    }

    flow->last_seen_ns = evt->timestamp_ns;

    if (!matched && !held && debug_match_enabled) {
        printf("[TCP-CORR] %s mode=%s action=miss TEID 0x%08x %s:%u -> %s:%u "
               "flags=0x%02x seq=%u ack=%u expected=0 payload=%u\n",
               tcp_observation_name(evt->observation), latency_mode_name(evt->mode), evt->teid,
               src_ip, evt->src_port, dst_ip, evt->dst_port,
               evt->flags, evt->seq, evt->ack_seq, evt->payload_len);
        emit_debug_json(evt->teid, evt->mode, "tcp",
                        evt->mode == LATENCY_MODE_CORE ? "core_miss" : "ran_miss");
    }
    if (!matched && !held && metrics)
        metrics->ack_no_match++;
}

static void handle_icmp_debug_event(void *ctx, int cpu, void *data, __u32 size) {
    (void)ctx; (void)cpu; (void)size;

    const struct icmp_debug_event_t *evt = data;
    const char *dir = (evt->direction == 0) ? "INGRESS" : "EGRESS";
    char src_ip[16], dst_ip[16];

    format_ipv4(evt->src_ip, src_ip, sizeof(src_ip));
    format_ipv4(evt->dst_ip, dst_ip, sizeof(dst_ip));

    printf("[ICMP-DEBUG] %s mode=%s action=%s TEID 0x%08x %s -> %s "
           "type=%u id=%u seq=%u\n",
           dir, latency_mode_name(evt->mode), icmp_debug_action_name(evt->action),
           evt->teid, src_ip, dst_ip, evt->type, evt->id, evt->sequence);

    json_object *root = json_object_new_object();
    json_object_object_add(root, "event_type", json_object_new_string("latency_debug"));
    add_common_event_fields(root, evt->teid, evt->mode);
    json_object_object_add(root, "debug_proto", json_object_new_string("icmp"));
    json_object_object_add(root, "debug_action", json_object_new_string(icmp_debug_action_name(evt->action)));
    send_json_to_exporter(root);
    json_object_put(root);
}

/* The context of each perf buffer is its stream name, which labels the lost-events counter. */
static void handle_lost_events(void *ctx, int cpu, __u64 lost_cnt) {
    const char *stream = ctx;

    fprintf(stderr, "lost %llu %s events on cpu %d\n", (unsigned long long)lost_cnt, stream, cpu);
    emit_lost_json(stream, lost_cnt);
}

/* Reads a whole number in [1, max]; returns -1 if the text is not one. */
static long parse_count(const char *text, long max) {
    char *end;
    long value = strtol(text, &end, 10);

    if (end == text || *end || value < 1 || value > max)
        return -1;
    return value;
}

static int is_power_of_two(long value) {
    return value > 0 && (value & (value - 1)) == 0;
}

static struct count_option_t *find_count_option(const char *name) {
    for (size_t i = 0; i < sizeof(count_options) / sizeof(count_options[0]); i++) {
        if (strcmp(count_options[i].name, name) == 0)
            return &count_options[i];
    }
    return NULL;
}

/* Applies "name=entries" options to the BPF maps before they are created. */
static int set_map_sizes(char **options, int count) {
    for (int i = 0; i < count; i++) {
        char *separator = strchr(options[i], '=');
        long entries = separator ? parse_count(separator + 1, 1L << 24) : -1;
        struct bpf_map *map;

        if (entries < 0) {
            fprintf(stderr, "Bad --map-entries value: %s\n", options[i]);
            return -1;
        }
        *separator = '\0';
        map = bpf_object__find_map_by_name(skel->obj, options[i]);
        if (!map || bpf_map__set_max_entries(map, (__u32)entries)) {
            fprintf(stderr, "Cannot resize BPF map: %s\n", options[i]);
            return -1;
        }
        printf("BPF map %s: %ld entries\n", options[i], entries);
    }
    return 0;
}

static int populate_allowed_tunnels(int fd, const char *metadata)
{
    if (!metadata)
        return -1;
    struct json_object *map = json_tokener_parse(metadata);
    int result = -1;
    if (!map || !json_object_is_type(map, json_type_object) || !json_object_object_length(map))
        goto out;

    json_object_object_foreach(map, text, value) {
        const char *separator = strchr(text, '|');
        char address[INET_ADDRSTRLEN], *end;
        struct in_addr ip;
        if (!separator || separator - text >= (int)sizeof(address) ||
            !json_object_is_type(value, json_type_object))
            goto out;
        memcpy(address, text, separator - text);
        address[separator - text] = '\0';
        const char *number = separator + 1;
        unsigned long teid = strtoul(number, &end, 0);
        if (inet_pton(AF_INET, address, &ip) != 1 || end == number || *end ||
            teid == 0 || teid > UINT32_MAX)
            goto out;
        struct latency_tunnel_key key = {ip.s_addr, (__u32)teid};
        __u8 present = 1;
        if (bpf_map_update_elem(fd, &key, &present, BPF_ANY))
            goto out;
    }
    result = 0;
out:
    if (map)
        json_object_put(map);
    return result;
}

int main(int argc, char **argv) {
    iface = (argc > 1) ? argv[1] : "n3";

    int prio = 1, hndl = 1;
    int argi = 2;
    __u8 latency_mode = LATENCY_MODE_CORE;
    __u8 probe_role = PROBE_ROLE_GNB;
    __u8 debug_match = 0;
    __u8 packet_correlation = 0;
    char *map_size_options[MAX_MAP_SIZE_OPTIONS];
    int map_size_count = 0;
    struct count_option_t *count_option;

    while (argi < argc) {
        if (strcmp(argv[argi], "--prio") == 0 && argi + 1 < argc) {
            prio = atoi(argv[++argi]);
        } else if (strcmp(argv[argi], "--handle") == 0 && argi + 1 < argc) {
            hndl = atoi(argv[++argi]);
        } else if (strcmp(argv[argi], "--mode") == 0 && argi + 1 < argc) {
            latency_mode = parse_latency_mode(argv[++argi]);
            if (latency_mode == 0) {
                fprintf(stderr, "Unknown latency mode: %s\n", argv[argi]);
                return 1;
            }
        } else if (strcmp(argv[argi], "--role") == 0 && argi + 1 < argc) {
            probe_role = parse_probe_role(argv[++argi]);
            if (probe_role == 0) {
                fprintf(stderr, "Unknown probe role: %s\n", argv[argi]);
                return 1;
            }
        } else if (strcmp(argv[argi], "--debug-match") == 0) {
            debug_match = 1;
        } else if (strcmp(argv[argi], "--no-teid-flow-events") == 0) {
            no_teid_flow_events = 1;
        } else if (strcmp(argv[argi], "--keyed-lookup") == 0) {
            keyed_lookup = 1;
        } else if (strcmp(argv[argi], "--epoll-reader") == 0) {
            epoll_reader = 1;
        } else if (strcmp(argv[argi], "--entry-timestamp") == 0) {
            entry_timestamp = 1;
        } else if (strcmp(argv[argi], "--sample-times") == 0) {
            sample_times = 1;
        } else if (strcmp(argv[argi], "--sampling") == 0) {
            sampling = sampling ? sampling : 1;
        } else if (strcmp(argv[argi], "--sampling-spikes") == 0) {
            sampling = 2;
        } else if (strcmp(argv[argi], "--sampling-budget") == 0 && argi + 1 < argc) {
            sampling = 3;
            sampling_budget = parse_count(argv[++argi], 100000000);
            if (sampling_budget < 0) {
                fprintf(stderr, "--sampling-budget must be 1 to 100000000 samples per second\n");
                return 1;
            }
        } else if (strcmp(argv[argi], "--sampling-policy") == 0 && argi + 1 < argc) {
            argi++;
            if (strcmp(argv[argi], "fair") == 0) {
                sampling_fair = 1;
            } else if (strcmp(argv[argi], "adaptive") != 0) {
                fprintf(stderr, "--sampling-policy must be adaptive or fair\n");
                return 1;
            }
        } else if (strcmp(argv[argi], "--batch-export") == 0) {
            batch_export = 1;
        } else if (strcmp(argv[argi], "--poll-interval-us") == 0 && argi + 1 < argc) {
            poll_interval_us = strtol(argv[++argi], NULL, 10);
            if (poll_interval_us <= 0 || poll_interval_us > 1000000) {
                fprintf(stderr, "--poll-interval-us must be 1 to 1000000\n");
                return 1;
            }
        } else if (strcmp(argv[argi], "--lean-events") == 0) {
            no_teid_flow_events = keyed_lookup = epoll_reader = 1;
        } else if (strcmp(argv[argi], "--packet-correlation") == 0 ||
                   strcmp(argv[argi], "--packet-pairing") == 0) {
            packet_correlation = 1;
        } else if (strcmp(argv[argi], "--map-entries") == 0 && argi + 1 < argc) {
            if (map_size_count == MAX_MAP_SIZE_OPTIONS) {
                fprintf(stderr, "At most %d --map-entries options\n", MAX_MAP_SIZE_OPTIONS);
                return 1;
            }
            map_size_options[map_size_count++] = argv[++argi];
        } else if ((count_option = find_count_option(argv[argi])) && argi + 1 < argc) {
            *count_option->value = parse_count(argv[++argi], count_option->max);
            if (*count_option->value < 0) {
                fprintf(stderr, "%s needs a whole number from 1 to %ld\n", count_option->name, count_option->max);
                return 1;
            }
        } else {
            break;
        }
        argi++;
    }

    if (!is_power_of_two(latency_perf_pages) || !is_power_of_two(tcp_obs_perf_pages)) {
        fprintf(stderr, "Perf buffer pages must be a power of two\n");
        return 1;
    }
    tcp_corr_sample_ttl_ns = (__u64)tcp_corr_sample_ttl_ms * 1000000ULL;
    if (init_tcp_corr_flows()) {
        fprintf(stderr, "Cannot allocate the TCP correlator (%ld flows x %ld samples)\n",
                tcp_corr_max_flows, tcp_corr_window);
        return 1;
    }

    priority = prio;
    debug_match_enabled = debug_match;
    packet_pairing_enabled_runtime = packet_correlation;
    configured_probe_role = probe_role;
    probe_pod_name = getenv("PROBE_POD");
    probe_node_name = getenv("PROBE_NODE");
    probe_target_name = getenv("PROBE_TARGET");

    hook.ifindex = if_nametoindex(iface);
    if (hook.ifindex == 0) {
        fprintf(stderr, "Could not find interface: %s\n", iface);
        return 1;
    }

    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    skel = gtp_latency_bpf__open();
    if (!skel) {
        fprintf(stderr, "Failed to open BPF skeleton\n");
        return 1;
    }
    if (!sampling)  /* unused: the smallest ring buffer */
        bpf_map__set_max_entries(skel->maps.latency_ring, (__u32)sysconf(_SC_PAGESIZE));
    if (set_map_sizes(map_size_options, map_size_count) || gtp_latency_bpf__load(skel)) {
        fprintf(stderr, "Failed to load BPF skeleton\n");
        gtp_latency_bpf__destroy(skel);
        return 1;
    }

    map_fd_teid_slice = bpf_map__fd(skel->maps.teid_slice_map);

    const char *filter_flag = getenv("RTT_FILTER_TUNNELS");
    __u8 filter_tunnels = filter_flag && !strcmp(filter_flag, "1");
    if (filter_tunnels &&
        populate_allowed_tunnels(bpf_map__fd(skel->maps.allowed_latency_tunnels), getenv("TEID_UE_MAP"))) {
        fprintf(stderr, "Cannot configure the external RTT tunnel allowlist; refusing to attach\n");
        gtp_latency_bpf__destroy(skel);
        return 1;
    }

    int map_fd_latency_config = bpf_map__fd(skel->maps.latency_config_map);
    if (map_fd_latency_config >= 0) {
        __u32 config_key = 0;
        struct latency_config_t cfg = {};
        cfg.mode = latency_mode;
        cfg.debug = debug_match;
        cfg.role = probe_role;
        cfg.filter_tunnels = filter_tunnels;
        cfg.no_teid_flow_events = no_teid_flow_events;
        cfg.entry_timestamp = entry_timestamp;
        cfg.sampling = sampling;
        if (bpf_map_update_elem(map_fd_latency_config, &config_key, &cfg, BPF_ANY) != 0) {
            fprintf(stderr, "Failed to set latency config\n");
            cleanup();
            return 1;
        }
    }

    if (packet_correlation) {
        const char *collector_host = getenv("PACKET_PAIRER_HOST");
        const char *collector_port = getenv("PACKET_PAIRER_PORT");

        if (!collector_host || !collector_host[0])
            collector_host = getenv("PACKET_COLLECTOR_HOST");
        if (!collector_port || !collector_port[0])
            collector_port = getenv("PACKET_COLLECTOR_PORT");

        if (!collector_host || !collector_host[0])
            collector_host = "127.0.0.1";
        if (!collector_port || !collector_port[0])
            collector_port = "9201";

        packet_collector_fd = init_packet_collector_socket(collector_host, collector_port);
        if (packet_collector_fd < 0) {
            cleanup();
            return 1;
        }

        printf("Same-packet RTT forwarding enabled -> %s:%s\n", collector_host, collector_port);
    }

    // Parse TEID args: "UL:DL@slice" or "TEID@slice" (kept from your code)
    for (int i = argi; i < argc; i++) {
        char *arg = argv[i];
        char *at = strchr(arg, '@');
        char *colon = strchr(arg, ':');

        __u32 slice_id = 0;
        const char *slice_label = "";

        if (at) {
            *at = '\0';
            slice_label = at + 1;
            slice_id = slice_numeric_id(slice_label);
        }

        if (colon) {
            *colon = '\0';
            __u32 ul = strtoul(arg, NULL, 0);
            __u32 dl = strtoul(colon + 1, NULL, 0);

            bpf_map_update_elem(bpf_map__fd(skel->maps.teid_pair_map), &ul, &dl, BPF_ANY);
            printf("Tracking UL TEID 0x%08x → DL TEID 0x%08x", ul, dl);

            if (slice_id) {
                bpf_map_update_elem(bpf_map__fd(skel->maps.teid_slice_map), &ul, &slice_id, BPF_ANY);
                bpf_map_update_elem(bpf_map__fd(skel->maps.teid_slice_map), &dl, &slice_id, BPF_ANY);
                remember_slice_label(ul, slice_label);
                remember_slice_label(dl, slice_label);
                printf(" [Slice %s]", slice_label);
            }
            printf("\n");
        } else {
            __u32 teid = strtoul(arg, NULL, 0);
            __u8 one = 1;
            bpf_map_update_elem(bpf_map__fd(skel->maps.tracked_teids), &teid, &one, BPF_ANY);
            printf("Tracking single TEID 0x%08x", teid);

            if (slice_id) {
                bpf_map_update_elem(bpf_map__fd(skel->maps.teid_slice_map), &teid, &slice_id, BPF_ANY);
                remember_slice_label(teid, slice_label);
                printf(" [Slice %s]", slice_label);
            }
            printf("\n");
        }
    }

    // Attach ingress
    opts_ingress.handle = hndl;
    opts_ingress.priority = prio;
    opts_ingress.prog_fd = bpf_program__fd(skel->progs.tc_gtp_teid_ingress);

    hook.attach_point = BPF_TC_INGRESS;
    if (bpf_tc_attach(&hook, &opts_ingress)) {
        fprintf(stderr, "Failed to attach ingress program\n");
        cleanup();
        return 1;
    }

    // Attach egress
    opts_egress.handle = hndl + 1;
    opts_egress.priority = prio;
    opts_egress.prog_fd = bpf_program__fd(skel->progs.tc_gtp_teid_egress);

    hook.attach_point = BPF_TC_EGRESS;
    if (bpf_tc_attach(&hook, &opts_egress)) {
        fprintf(stderr, "Failed to attach egress program\n");
        cleanup();
        return 1;
    }

    // Perf buffers
    struct perf_buffer *pb_latency =
        perf_buffer__new(bpf_map__fd(skel->maps.latency_events), latency_perf_pages,
                         handle_latency_event, handle_lost_events, "latency", NULL);

    struct perf_buffer *pb_teid =
        perf_buffer__new(bpf_map__fd(skel->maps.teid_events), 8,
                         handle_teid_event, handle_lost_events, "teid", NULL);

    struct perf_buffer *pb_flow =
        perf_buffer__new(bpf_map__fd(skel->maps.flow_events), 8,
                         handle_flow_event, handle_lost_events, "flow", NULL);

    struct perf_buffer *pb_tcp_observation =
        perf_buffer__new(bpf_map__fd(skel->maps.tcp_observation_events), tcp_obs_perf_pages,
                         handle_tcp_observation_event, handle_lost_events, "tcp_observation", NULL);

    struct perf_buffer *pb_icmp_debug = NULL;

    if (debug_match) {
        pb_icmp_debug =
            perf_buffer__new(bpf_map__fd(skel->maps.icmp_debug_events), 8,
                             handle_icmp_debug_event, handle_lost_events, "icmp_debug", NULL);
    }

    if (!pb_latency || !pb_teid || !pb_flow || !pb_tcp_observation || (debug_match && !pb_icmp_debug)) {
        fprintf(stderr, "Failed to open perf buffers\n");
        cleanup();
        return 1;
    }

    if (sampling) {
        rb_latency = ring_buffer__new(bpf_map__fd(skel->maps.latency_ring), handle_ring_latency_event, NULL, NULL);
        map_fd_ring_lost = bpf_map__fd(skel->maps.latency_ring_lost);
        if (!rb_latency) {
            fprintf(stderr, "Failed to open the latency ring buffer\n");
            cleanup();
            return 1;
        }
        if (poll_interval_us == 0)  /* the ring buffer is read by the polling loop */
            poll_interval_us = 1000;
    }

    printf("Monitoring GTP TEID + latency + flow on %s in %s mode as %s%s%s...\n",
           iface, latency_mode_name(latency_mode), probe_role_name(probe_role),
           debug_match ? " with match debug" : "",
           packet_correlation ? " with same-packet RTT forwarding" : "");

    if (poll_interval_us > 0) {
        struct perf_buffer *buffers[] = {pb_latency, pb_teid, pb_flow, pb_tcp_observation, pb_icmp_debug};
        int count = pb_icmp_debug ? 5 : 4;
        while (!exiting) {
            for (int i = 0; i < count; i++)
                perf_buffer__consume(buffers[i]);
            if (rb_latency) {
                ring_buffer__consume(rb_latency);
                report_ring_lost();
            }
            if (sampling == 3)
                update_sampling_budget();
            flush_export_batch();
            flush_tcp_corr_metrics(0);
            if (keyed_lookup)
                sweep_tcp_corr_flows();
            usleep((useconds_t)poll_interval_us);
        }
    } else if (epoll_reader) {
        /* One wait over every buffer: a busy buffer is read as soon as it has data, never behind the timeout of
         * an empty one. */
        struct perf_buffer *buffers[] = {pb_latency, pb_teid, pb_flow, pb_tcp_observation, pb_icmp_debug};
        int count = pb_icmp_debug ? 5 : 4;
        int epoll_fd = epoll_create1(0);
        struct epoll_event ready[8];

        for (int i = 0; epoll_fd >= 0 && i < count; i++) {
            struct epoll_event event = {.events = EPOLLIN, .data.u32 = (__u32)i};
            if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, perf_buffer__epoll_fd(buffers[i]), &event) < 0) {
                close(epoll_fd);
                epoll_fd = -1;
            }
        }
        if (epoll_fd < 0) {
            fprintf(stderr, "Cannot wait on the perf buffers\n");
            cleanup();
            return 1;
        }
        while (!exiting) {
            int n = epoll_wait(epoll_fd, ready, 8, (int)poll_timeout_ms);
            for (int i = 0; i < n; i++)
                perf_buffer__consume(buffers[ready[i].data.u32]);
            flush_export_batch();
            flush_tcp_corr_metrics(0);
            if (keyed_lookup)
                sweep_tcp_corr_flows();
        }
        close(epoll_fd);
    } else {
        while (!exiting) {
            perf_buffer__poll(pb_latency, poll_timeout_ms);
            perf_buffer__poll(pb_teid, poll_timeout_ms);
            perf_buffer__poll(pb_flow, poll_timeout_ms);
            perf_buffer__poll(pb_tcp_observation, poll_timeout_ms);
            if (pb_icmp_debug)
                perf_buffer__poll(pb_icmp_debug, poll_timeout_ms);
            flush_export_batch();
            flush_tcp_corr_metrics(0);
            if (keyed_lookup)
                sweep_tcp_corr_flows();
        }
    }

    flush_tcp_corr_metrics(1);
    flush_export_batch();
    ring_buffer__free(rb_latency);
    cleanup();
    return 0;
}
