/*
 * This file is part of libtrace
 *
 * Copyright (c) 2026 The University of Waikato, Hamilton, New Zealand.
 *
 * All rights reserved.
 *
 * This code has been developed by the University of Waikato WAND
 * research group. For further information please see http://www.wand.net.nz/
 *
 * libtrace is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * libtrace is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with libtrace; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 *
 */

/*
 * Regression tests for the IPv6 extension-header walk in
 * lib/protocols_l3.c, exercised end-to-end through
 * trace_create() / trace_read_packet() / trace_get_transport().
 *
 * Traces (in test/traces/):
 *   ah_misparse_eth.pcap       IPv6 + 24-byte Authentication Header + TCP.
 *                              The AH length field must be interpreted in
 *                              4-byte units minus 2 (RFC 4302 section 2),
 *                              so the TCP header starts at offset 78.
 *   control_hopopts_eth.pcap   IPv6 + hop-by-hop options + TCP (well-formed
 *                              baseline that must not change).
 *   oob_ip6_truncated_eth.pcap Ethernet frame whose capture ends at the
 *                              IPv6 fixed header, nxt = hop-by-hop. The
 *                              extension-header walk must return no
 *                              transport instead of walking into the
 *                              bytes after the packet.
 *   oob_ip6_truncated.pcap     the same packet, LINKTYPE_RAW, snaplen 40.
 *
 * In addition to the traces, two checks hand trace_get_payload_from_ip6()
 * an exactly-sized heap buffer (base IPv6 header only, and base header
 * plus one truncated extension-header byte). Those buffers end where the
 * capture ends, so when the tree is built with "make address-san" they
 * reproduce the one-byte over-read of the extension-header length field
 * (heap-buffer-overflow READ of size 1) that existed before the bounds
 * check was added.
 */

#ifndef WIN32
#    include <netinet/in.h>
#    include <arpa/inet.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "libtrace.h"

static int failures = 0;

static void expect(const char *what, long got, long want)
{
    if (got == want) {
        printf("  ok: %s = %ld\n", what, got);
    } else {
        printf("  FAIL: %s = %ld (expected %ld)\n", what, got, want);
        failures++;
    }
}

/* Opens 'uri' and reads exactly one packet into *pkt_out. The trace
 * handle is stored in *trace_out and must stay alive for as long as
 * the packet is used (packets reference their trace internally);
 * the caller destroys both when finished. Returns 0 on success. */
static int read_one(const char *uri, libtrace_t **trace_out,
                    libtrace_packet_t **pkt_out)
{
    libtrace_t *trace = trace_create(uri);
    libtrace_packet_t *packet;

    if (trace_is_err(trace)) {
        trace_perror(trace, "trace_create %s", uri);
        trace_destroy(trace);
        return -1;
    }
    if (trace_start(trace) == -1) {
        trace_perror(trace, "trace_start %s", uri);
        trace_destroy(trace);
        return -1;
    }

    packet = trace_create_packet();
    if (trace_read_packet(trace, packet) <= 0) {
        libtrace_err_t err = trace_get_err(trace);
        printf("  FAIL: could not read a packet from %s (%s)\n", uri,
               err.err_num ? err.problem : "eof");
        trace_destroy_packet(packet);
        trace_destroy(trace);
        return -1;
    }

    *trace_out = trace;
    *pkt_out = packet;
    return 0;
}

/* IPv6 + AH + TCP and IPv6 + hop-by-hop + TCP: the transport pointer
 * must land exactly on the TCP header and report the real ports. */
static void check_tcp(const char *name, const char *uri, long want_offset,
                      uint32_t want_remaining)
{
    libtrace_t *trace;
    libtrace_packet_t *packet;
    uint8_t proto = 0;
    uint32_t remaining = 0;
    libtrace_linktype_t linktype;
    void *transport;
    const unsigned char *tp;

    if (read_one(uri, &trace, &packet) != 0) {
        failures++;
        return;
    }

    transport = trace_get_transport(packet, &proto, &remaining);
    if (!transport) {
        printf("  FAIL: %s: trace_get_transport() returned NULL\n", name);
        failures++;
        trace_destroy_packet(packet);
        trace_destroy(trace);
        return;
    }

    tp = (const unsigned char *)transport;
    expect("linktype", (long)trace_get_link_type(packet),
           (long)TRACE_TYPE_ETH);
    expect("proto", (long)proto, (long)TRACE_IPPROTO_TCP);
    expect("transport_offset",
           (long)((unsigned char *)transport -
                  (unsigned char *)trace_get_packet_buffer(packet, &linktype,
                                                          NULL)),
           want_offset);
    expect("remaining", (long)remaining, (long)want_remaining);
    expect("srcport", (long)((tp[0] << 8) | tp[1]), 80);
    expect("dstport", (long)((tp[2] << 8) | tp[3]), 4660);

    trace_destroy_packet(packet);
    trace_destroy(trace);
}

/* Captures that end inside/at an extension header: no transport may
 * be returned and no memory outside the packet may be read. */
static void check_truncated(const char *name, const char *uri)
{
    libtrace_t *trace;
    libtrace_packet_t *packet;
    uint8_t proto = 0xAA;
    uint32_t remaining = 0;
    void *transport;

    if (read_one(uri, &trace, &packet) != 0) {
        failures++;
        return;
    }

    transport = trace_get_transport(packet, &proto, &remaining);
    if (transport != NULL) {
        printf("  FAIL: %s: expected NULL transport, got offset %ld\n", name,
               (long)((unsigned char *)transport -
                      (unsigned char *)trace_get_packet_buffer(
                          packet, NULL, NULL)));
        failures++;
    } else if (remaining != 0) {
        printf("  FAIL: %s: expected remaining=0, got %u\n", name, remaining);
        failures++;
    } else {
        printf("  ok: %s: transport=NULL remaining=0\n", name);
    }

    trace_destroy_packet(packet);
    trace_destroy(trace);
}

/* Feeds trace_get_payload_from_ip6() an exactly-sized heap buffer that
 * ends where the capture ends. 'caplen' is 40 (base IPv6 header only) or
 * 41 (one truncated extension-header byte); nxt is hop-by-hop in both.
 * Before the bounds check in lib/protocols_l3.c, the extension-header
 * walk reads the "len" field (payload[1]) before looking at 'remaining',
 * i.e. past the end of the buffer: with AddressSanitizer this aborts
 * with a heap-buffer-overflow READ of size 1. Either way, no transport
 * may be returned and remaining must be zeroed. */
static void check_direct(size_t caplen)
{
    unsigned char *buf;
    uint8_t proto = 0;
    uint32_t remaining = (uint32_t)caplen;
    void *ret;

    buf = malloc(caplen); /* ASan redzone immediately after the packet */
    memset(buf, 0, caplen);
    buf[0] = 0x60;                 /* version 6 */
    buf[4] = (unsigned char)((caplen - 40) >> 8);  /* payload length */
    buf[5] = (unsigned char)((caplen - 40) & 0xff);
    buf[6] = 0x00;                 /* nxt = hop-by-hop options */
    buf[7] = 0x40;                 /* hop limit */

    ret = trace_get_payload_from_ip6((libtrace_ip6_t *)buf, &proto,
                                     &remaining);
    if (ret != NULL || remaining != 0) {
        printf("  FAIL: %zu-byte buffer: expected NULL transport and "
               "remaining=0, got transport=%p remaining=%u\n", caplen, ret,
               remaining);
        failures++;
    } else {
        printf("  ok: %zu-byte buffer: transport=NULL remaining=0\n", caplen);
    }

    free(buf);
}

int main(int argc, char *argv[])
{
    /* Optional argument: directory holding the trace files, with a
     * trailing slash. Defaults to "traces/", like the other tests
     * that are run from within this directory. */
    const char *dir = (argc > 1) ? argv[1] : "traces/";
    char uri[1024];

    snprintf(uri, sizeof(uri), "%sah_misparse_eth.pcap", dir);
    printf("AH parsed with RFC 4302 length units (%s):\n", uri);
    check_tcp("ah_misparse_eth.pcap", uri, 78, 36);

    snprintf(uri, sizeof(uri), "%scontrol_hopopts_eth.pcap", dir);
    printf("hop-by-hop baseline, unchanged behaviour (%s):\n", uri);
    check_tcp("control_hopopts_eth.pcap", uri, 62, 24);

    snprintf(uri, sizeof(uri), "%soob_ip6_truncated_eth.pcap", dir);
    printf("truncated ext header, Ethernet framing (%s):\n", uri);
    check_truncated("oob_ip6_truncated_eth.pcap", uri);

    snprintf(uri, sizeof(uri), "%soob_ip6_truncated.pcap", dir);
    printf("truncated ext header, LINKTYPE_RAW framing (%s):\n", uri);
    check_truncated("oob_ip6_truncated.pcap", uri);

    printf("exactly-sized heap buffers via trace_get_payload_from_ip6():\n");
    check_direct(40); /* capture ends at the IPv6 fixed header */
    check_direct(41); /* one truncated extension-header byte */

    if (failures) {
        printf("test-ip6-ext: %d check(s) failed\n", failures);
        return 1;
    }
    printf("test-ip6-ext: all checks passed\n");
    return 0;
}
