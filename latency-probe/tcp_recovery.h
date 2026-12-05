#ifndef NADOR_TCP_RECOVERY_H
#define NADOR_TCP_RECOVERY_H

/* Karn's rule (RFC 6298 §3) for the RTT probe, per TCP flow and data direction, shared by the eBPF program and the
 * userspace correlator. When a segment is lost, the receiver acknowledges the data after it only once the
 * retransmission fills the gap: that ACK measures the loss recovery, not the path. Data seen behind the highest data
 * of the flow is a retransmission (or reordering); data stored before it and ending past the gap was held by it.
 * The caller provides __u32 and __u64 (linux/types.h). */

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

struct tcp_recovery {
    __u64 retransmit_ns; /* last retransmission seen */
    __u32 highest_end;   /* highest sequence number + length of the data seen */
    __u32 hole_seq;      /* first sequence number retransmitted in this recovery */
    __u32 recovery_end;  /* highest data seen at the last retransmission: an ACK reaching it ends the recovery */
    __u8 has_data;
    __u8 active;
};

static __always_inline int tcp_recovery_before(__u32 a, __u32 b)
{
    return (int)(a - b) < 0;
}

/* Data from seq to end (seq + length) seen at now_ns. */
static __always_inline void tcp_recovery_on_data(struct tcp_recovery *r, __u32 seq, __u32 end, __u64 now_ns)
{
    if (r->has_data && tcp_recovery_before(seq, r->highest_end)) {
        if (!r->active || tcp_recovery_before(seq, r->hole_seq))
            r->hole_seq = seq;
        r->recovery_end = r->highest_end;
        r->retransmit_ns = now_ns;
        r->active = 1;
    }
    if (!r->has_data || tcp_recovery_before(r->highest_end, end)) {
        r->highest_end = end;
        r->has_data = 1;
    }
}

/* Whether data ending at sample_end, stored at stored_ns, waited for a retransmission. */
static __always_inline int tcp_recovery_held(const struct tcp_recovery *r, __u32 sample_end, __u64 stored_ns)
{
    return r->active && stored_ns < r->retransmit_ns && tcp_recovery_before(r->hole_seq, sample_end);
}

/* Every ACK: one reaching the data seen at the last retransmission ends the recovery. */
static __always_inline void tcp_recovery_on_ack(struct tcp_recovery *r, __u32 ack)
{
    if (r->active && !tcp_recovery_before(ack, r->recovery_end))
        r->active = 0;
}

#endif
