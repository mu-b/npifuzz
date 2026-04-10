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

#include <stdio.h>
#include <stdlib.h>

#ifdef HAVE_CONFIG_H
# include "config.h"
#endif

#ifdef DEBUG_ASSERT
# include <assert.h>
#endif
#ifdef HAVE_INTTYPES_H
# include <inttypes.h>
#endif

#include <pcap.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <errno.h>

#include "common.h"
#include "net.h"

#include "npifuzz.h"

int
net_pktlist_get_max_len(struct pkthead *head, int hdr_len,
                        int *pbuf_len_max)
{
  struct pktlist *list;
  int max_len;

  if (head == NULL)
    return (NPIF_ERR);

  max_len = 0;

  list = head->list;
  while (list != NULL) {
    if (list->pbuf_len < hdr_len)
      return (NPIF_ERR);
    else {
      if (list->pbuf_len > max_len)
        max_len = list->pbuf_len;
    }

    list = list->next;
  }

  if (pbuf_len_max)
    *pbuf_len_max = max_len;

  return (NPIF_OK);
}

struct pktlist *
net_pktlist_add(struct pkthead *head, const unsigned char *pbuf,
                const int pbuf_len)
{
  struct pktlist *ptr;

#ifdef DEBUG
  assert(head != NULL);
#endif

  if (pbuf == NULL || pbuf_len == 0)
    return (NULL);

  ptr = malloc(sizeof(struct pktlist));
  if (ptr == NULL)
    fatal("%s: out of memory allocating %d-bytes\n",
          __FUNCTION__, sizeof(struct pktlist));

  ptr->next = head->list;
  head->list = ptr;
  head->npkts++;
  head->nbytes += pbuf_len;

  memset(ptr->pbuf, 0, sizeof(ptr->pbuf));
  memcpy(ptr->pbuf, pbuf, pbuf_len);
  ptr->pbuf_len = pbuf_len;

  return (ptr);
}

int
net_pktlist_add_item(struct pkthead *head, const unsigned char *pbuf,
                     const int pbuf_len, struct pktlist **list)
{
  struct pktlist *ptr;

  ptr = net_pktlist_add(head, pbuf, pbuf_len);
  if (ptr == NULL)
    return (NPIF_ERR);

  if (list)
    *list = ptr;

  return (NPIF_OK);
}

void
net_pktlist_free(struct pktlist *list)
{
  while (list != NULL) {
    struct pktlist *ptr;

    ptr = list->next;
    free(list);
    list = ptr;
  }
}

int
net_read_pkts_pcap_file(pcap_t *pcap_handle, struct pkthead *head,
                        const int layer_offset, const int max_npkts)
{
  struct pcap_pkthdr hdr;
  const unsigned char *pbuf;
  int pkt_off, total_pkts;

  pkt_off = layer_offset;
  total_pkts = 0;

  while ((pbuf = pcap_next(pcap_handle, &hdr))) {
    total_pkts++;
    if (max_npkts != -1 && head->npkts >= max_npkts)
      continue;

    pbuf += pkt_off;
    int pbuf_len = hdr.len - pkt_off;
    if (pbuf_len > NET_MAX_PKT)
      continue;

    if (net_pktlist_add_item(head, pbuf, pbuf_len, NULL) == NPIF_ERR)
      goto cleanup;
  }

  if (head->npkts != total_pkts)
    warning("%s: %d packets have been discarded\n",
            __FUNCTION__, total_pkts - head->npkts);

  return (NPIF_OK);

cleanup:
  net_pktlist_free(head->list);

  return (NPIF_ERR);
}

struct pkthead *
net_pkthead_init(void)
{
  struct pkthead *head;
  
  head = malloc(sizeof (struct pkthead));
  if (head == NULL)
    fatal("%s: out of memory allocating %d-bytes\n",
          __FUNCTION__, sizeof(struct pkthead));

  head->npkts = 0;
  head->nbytes = 0;
  head->pkt_off = 0;
  head->list = NULL;

  return (head);
}

void
net_pkthead_free(struct pkthead *head)
{
  free(head);
}

int
net_send_raw(const char *iface, const unsigned char *buf, const int len)
{
  pcap_t *handle;
  char errbuf[PCAP_ERRBUF_SIZE];
  int result;

  handle = pcap_open_live(iface, len, 0, 0, errbuf);
  if (handle == NULL) {
    warning("%s: pcap_open_live failed: %s\n", __FUNCTION__, errbuf);
    return (NPIF_ERR);
  }

  result = pcap_inject(handle, buf, len);
  pcap_close(handle);

  return (result == len ? NPIF_OK : NPIF_ERR);
}

int
net_read_live(const char *iface, struct pkthead *head,
              const int layer_offset, const int max_npkts,
              const int timeout_ms)
{
  pcap_t *handle;
  char errbuf[PCAP_ERRBUF_SIZE];
  int result;

  handle = pcap_open_live(iface, NET_MAX_PKT, 1, timeout_ms, errbuf);
  if (handle == NULL) {
    warning("%s: pcap_open_live failed: %s\n", __FUNCTION__, errbuf);
    return (NPIF_ERR);
  }

  result = net_read_pkts_pcap_file(handle, head, layer_offset, max_npkts);
  pcap_close(handle);

  return (result);
}

/* ------------------------------------------------------------------ */
/* Named layer-offset resolution                                       */
/* ------------------------------------------------------------------ */

/* Individual protocol header sizes (minimum/fixed). */
static int
net_token_size(const char *tok)
{
  if (strcmp(tok, "raw") == 0)                       return 0;
  if (strcmp(tok, "eth") == 0 ||
      strcmp(tok, "ethernet") == 0)                  return 14;
  if (strcmp(tok, "ppp") == 0)                       return 4;
  if (strcmp(tok, "slip") == 0)                      return 16;
  if (strcmp(tok, "ip") == 0 ||
      strcmp(tok, "ipv4") == 0)                      return 20;
  if (strcmp(tok, "ipv6") == 0)                      return 40;
  if (strcmp(tok, "tcp") == 0)                       return 20;
  if (strcmp(tok, "udp") == 0)                       return 8;
  if (strcmp(tok, "icmp") == 0)                      return 8;
  if (strcmp(tok, "sctp") == 0)                      return 12;
  return NPIF_ERR;
}

/*
 * Compound presets: single-word shortcuts that expand to a typical
 * Ethernet-encapsulated stack.  Returns the total offset or NPIF_ERR.
 */
static int
net_preset_offset(const char *spec)
{
  /* eth/ip → 34 */
  if (strcmp(spec, "ip") == 0 || strcmp(spec, "ipv4") == 0)
    return 14 + 20;

  /* eth/ip/tcp → 54 */
  if (strcmp(spec, "tcp") == 0 ||
      strcmp(spec, "http") == 0 ||
      strcmp(spec, "https") == 0)
    return 14 + 20 + 20;

  /* eth/ip/udp → 42 */
  if (strcmp(spec, "udp") == 0 ||
      strcmp(spec, "dns") == 0)
    return 14 + 20 + 8;

  /* eth/ip/icmp → 42 */
  if (strcmp(spec, "icmp") == 0)
    return 14 + 20 + 8;

  return NPIF_ERR;
}

int
net_layer_offset(const char *spec)
{
  char buf[128];
  char *tok, *saveptr;
  int total, sz;

  if (spec == NULL || *spec == '\0')
    return NPIF_ERR;

  /* If no '/' present, try compound preset first, then single token */
  if (strchr(spec, '/') == NULL) {
    int preset = net_preset_offset(spec);
    if (preset != NPIF_ERR)
      return preset;
    return net_token_size(spec);
  }

  /* Chainable form: sum individual token sizes */
  if (strlen(spec) >= sizeof buf) {
    warning("%s: layer spec too long\n", __FUNCTION__);
    return NPIF_ERR;
  }
  strncpy(buf, spec, sizeof buf - 1);
  buf[sizeof buf - 1] = '\0';

  total = 0;
  tok = strtok_r(buf, "/", &saveptr);
  while (tok != NULL) {
    sz = net_token_size(tok);
    if (sz == NPIF_ERR) {
      warning("%s: unknown layer token '%s'\n", __FUNCTION__, tok);
      return NPIF_ERR;
    }
    total += sz;
    tok = strtok_r(NULL, "/", &saveptr);
  }

  return total;
}

/* ------------------------------------------------------------------ */
/* UDP stateless send                                                  */
/* ------------------------------------------------------------------ */

int
net_send_udp(const char *host, int port,
             const unsigned char *buf, int len)
{
  struct addrinfo hints, *res, *rp;
  char port_str[16];
  int sockfd, result;

  snprintf(port_str, sizeof port_str, "%d", port);

  memset(&hints, 0, sizeof hints);
  hints.ai_family   = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;

  result = getaddrinfo(host, port_str, &hints, &res);
  if (result != 0) {
    warning("%s: getaddrinfo: %s\n", __FUNCTION__, gai_strerror(result));
    return NPIF_ERR;
  }

  sockfd = -1;
  for (rp = res; rp != NULL; rp = rp->ai_next) {
    sockfd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
    if (sockfd < 0)
      continue;

    if (sendto(sockfd, buf, len, 0, rp->ai_addr, rp->ai_addrlen) == len) {
      freeaddrinfo(res);
      close(sockfd);
      return NPIF_OK;
    }

    close(sockfd);
    sockfd = -1;
  }

  freeaddrinfo(res);
  warning("%s: failed to send UDP packet to %s:%d\n", __FUNCTION__, host, port);
  return NPIF_ERR;
}

/* ------------------------------------------------------------------ */
/* TCP session                                                         */
/* ------------------------------------------------------------------ */

int
net_tcp_connect(net_tcp_conn_t **conn, const char *host, int port)
{
  struct addrinfo hints, *res, *rp;
  char port_str[16];
  int sockfd, result;
  net_tcp_conn_t *c;

  snprintf(port_str, sizeof port_str, "%d", port);

  memset(&hints, 0, sizeof hints);
  hints.ai_family   = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;

  result = getaddrinfo(host, port_str, &hints, &res);
  if (result != 0) {
    warning("%s: getaddrinfo: %s\n", __FUNCTION__, gai_strerror(result));
    return NPIF_ERR;
  }

  sockfd = -1;
  for (rp = res; rp != NULL; rp = rp->ai_next) {
    sockfd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
    if (sockfd < 0)
      continue;

    if (connect(sockfd, rp->ai_addr, rp->ai_addrlen) == 0)
      break;

    close(sockfd);
    sockfd = -1;
  }

  freeaddrinfo(res);

  if (sockfd < 0) {
    warning("%s: failed to connect to %s:%d\n", __FUNCTION__, host, port);
    return NPIF_ERR;
  }

  c = malloc(sizeof(*c));
  if (!c) {
    close(sockfd);
    return NPIF_ERR;
  }

  c->fd  = sockfd;
  *conn  = c;
  return NPIF_OK;
}

int
net_tcp_send(net_tcp_conn_t *conn, const unsigned char *buf, int len)
{
  int sent = 0, n;

  while (sent < len) {
    n = send(conn->fd, buf + sent, len - sent, 0);
    if (n <= 0) {
      warning("%s: send failed: %s\n", __FUNCTION__, strerror(errno));
      return NPIF_ERR;
    }
    sent += n;
  }

  return NPIF_OK;
}

int
net_tcp_recv(net_tcp_conn_t *conn, unsigned char *buf,
             int max_len, int timeout_ms)
{
  struct timeval tv;
  int n;

  tv.tv_sec  = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;

  if (setsockopt(conn->fd, SOL_SOCKET, SO_RCVTIMEO,
                 &tv, sizeof tv) < 0) {
    warning("%s: setsockopt(SO_RCVTIMEO) failed: %s\n",
            __FUNCTION__, strerror(errno));
    return NPIF_ERR;
  }

  n = recv(conn->fd, buf, max_len, 0);

  if (n < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK)
      return 0;   /* timeout — caller treats 0 as "no data" */
    warning("%s: recv failed: %s\n", __FUNCTION__, strerror(errno));
    return NPIF_ERR;
  }

  return n;   /* 0 = peer closed, >0 = bytes read */
}

void
net_tcp_close(net_tcp_conn_t *conn)
{
  if (conn) {
    close(conn->fd);
    free(conn);
  }
}
