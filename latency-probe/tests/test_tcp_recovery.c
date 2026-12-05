/* cc -I.. -o /tmp/test_tcp_recovery test_tcp_recovery.c && /tmp/test_tcp_recovery */
#include <assert.h>
#include <stdint.h>

typedef uint32_t __u32;
typedef uint64_t __u64;
typedef uint8_t __u8;

#include "tcp_recovery.h"

#define MS UINT64_C(1000000)

/* qhat01's TCP echo flow at the gNB anchor, OCUDU capacity run of 2026-12-04 (times in ms into the uplink test):
 * 390384531 is lost before the anchor, and its retransmission releases the server's ACK 1553 ms after the data. */
static void test_ocudu_trace(void)
{
    struct tcp_recovery r = {0};

    tcp_recovery_on_data(&r, 390384431u, 390384531u, 6168 * MS);
    assert(!tcp_recovery_held(&r, 390384531u, 6168 * MS)); /* before the loss: an RTT sample */
    tcp_recovery_on_ack(&r, 390384531u);

    tcp_recovery_on_data(&r, 390384631u, 390384731u, 6326 * MS); /* 390384531 never passes */
    tcp_recovery_on_data(&r, 390384731u, 390384831u, 6367 * MS);
    tcp_recovery_on_data(&r, 390387331u, 390387531u, 7903 * MS);
    assert(!r.active);

    tcp_recovery_on_data(&r, 390384531u, 390384631u, 7903 * MS + 1); /* the retransmission */
    tcp_recovery_on_data(&r, 390384831u, 390384931u, 7903 * MS + 2);
    assert(r.active && r.hole_seq == 390384531u && r.recovery_end == 390387531u);

    assert(tcp_recovery_held(&r, 390384831u, 6367 * MS)); /* the 1553 ms match: recovery, not RTT */
    tcp_recovery_on_ack(&r, 390384831u);
    assert(r.active);

    tcp_recovery_on_ack(&r, 390387531u); /* reaches the data seen at the retransmission */
    assert(!r.active);

    tcp_recovery_on_data(&r, 390387531u, 390388331u, 7914 * MS);
    assert(!tcp_recovery_held(&r, 390388331u, 7914 * MS)); /* after the recovery: an RTT sample again */
}

/* Data ending at the gap did not wait for it; data stored after the retransmission did not either. */
static void test_not_held(void)
{
    struct tcp_recovery r = {0};
    tcp_recovery_on_data(&r, 100, 200, 1 * MS);
    tcp_recovery_on_data(&r, 300, 400, 2 * MS);
    tcp_recovery_on_data(&r, 200, 300, 3 * MS);
    assert(!tcp_recovery_held(&r, 200, 1 * MS));
    assert(tcp_recovery_held(&r, 400, 2 * MS));
    assert(!tcp_recovery_held(&r, 400, 4 * MS));
}

/* Sequence numbers wrap at 2^32. */
static void test_wrap(void)
{
    struct tcp_recovery r = {0};
    tcp_recovery_on_data(&r, 0xffffff00u, 0xffffff64u, 1 * MS);
    tcp_recovery_on_data(&r, 0xffffffc8u, 0x0000002cu, 2 * MS);
    tcp_recovery_on_data(&r, 0xffffff64u, 0xffffffc8u, 3 * MS);
    assert(r.active && r.recovery_end == 0x0000002cu);
    assert(tcp_recovery_held(&r, 0x0000002cu, 2 * MS));
    tcp_recovery_on_ack(&r, 0x0000002cu);
    assert(!r.active);
}

int main(void)
{
    test_ocudu_trace();
    test_not_held();
    test_wrap();
    return 0;
}
