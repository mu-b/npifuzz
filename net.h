/*
 * Copyright (C) 2008 - Neil Kettle
 *  - neil@digit-labs.org
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#ifndef _NET_H
#define _NET_H

#include <pcap.h>

#define NET_MAX_PKT 4096

struct pktlist
{
  struct pktlist *next;

  int pbuf_len;
  unsigned char pbuf[NET_MAX_PKT];
};

typedef struct pktlist pktlist_t;

struct pkthead
{
  int npkts;
  int nbytes;
  int pkt_off;

  struct pktlist *list;
};

typedef struct pkthead pkthead_t;

int net_pktlist_get_max_len(struct pkthead *, int, int *);
struct pktlist *net_pktlist_add(struct pkthead *head, const unsigned char *pbuf,
                                const int pbuf_len);
int net_pktlist_add_item(struct pkthead *head, const unsigned char *pbuf,
                         const int pbuf_len, struct pktlist **list);
void net_pktlist_free(struct pktlist *list);

int net_read_pkts_pcap_file(pcap_t *pcap_handle, struct pkthead *head,
                            const int layer_offset, const int max_npkts);

struct pkthead *net_pkthead_init(void);
void net_pkthead_free(struct pkthead *head);

int net_send_raw(const char *iface, const unsigned char *buf, const int len);
int net_read_live(const char *iface, struct pkthead *head,
                  const int layer_offset, const int max_npkts,
                  const int timeout_ms);

/* Named layer-offset resolution.
 * Accepts a '/'-separated stack of protocol tokens (e.g. "eth/ip/udp")
 * or a compound preset shortcut ("udp", "tcp", "dns", "http", …).
 * Returns the total byte offset to skip, or NPIF_ERR on unknown token. */
int net_layer_offset(const char *spec);

/* Stateless UDP send */
int net_send_udp(const char *host, int port,
                 const unsigned char *buf, int len);

/* Session-based TCP connection */
struct net_tcp_conn {
  int fd;
};
typedef struct net_tcp_conn net_tcp_conn_t;

int  net_tcp_connect(net_tcp_conn_t **conn, const char *host, int port);
int  net_tcp_send(net_tcp_conn_t *conn, const unsigned char *buf, int len);
int  net_tcp_recv(net_tcp_conn_t *conn, unsigned char *buf,
                  int max_len, int timeout_ms);
void net_tcp_close(net_tcp_conn_t *conn);

#endif
