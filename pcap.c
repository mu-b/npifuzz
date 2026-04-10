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

#include "config.h"

#ifdef DEBUG
# include <assert.h>
#endif
#ifdef HAVE_INTTYPES_H
# include <inttypes.h>
#endif

#include <pcap.h>

#include "common.h"

#include "npifuzz.h"

int
pcap_get_hdr_len(pcap_t *pcap_handle, int *pcap_pkt_offset)
{
  int dlink, pcap_offset;

#ifdef DEBUG
  assert(pcap_handle != NULL);
#endif

  dlink = pcap_datalink(pcap_handle);
  switch (dlink) {
  case DLT_EN10MB:
    pcap_offset = 14;
    break;

  case DLT_NULL:
  case DLT_PPP:
    pcap_offset = 4;
    break;

  case DLT_SLIP:
    pcap_offset = 16;
    break;

  case DLT_RAW:
    pcap_offset = 0;
    break;

  case DLT_SLIP_BSDOS:
  case DLT_PPP_BSDOS:
    pcap_offset = 24;
    break;

  case DLT_ATM_RFC1483:
    pcap_offset = 8;
    break;

  case DLT_IEEE802:
    pcap_offset = 22;
    break;

  default:
    warning("%s: unknown datalink type (%d)", __FUNCTION__, dlink);
    return (NPIF_ERR);
  }

  if (pcap_pkt_offset)
    *pcap_pkt_offset = pcap_offset;

  return (NPIF_OK);
}

#if DONOTCOMPILE

int
pcap_get_pkt_tos(pcap_t *pcap_handle, int *pkt_tos)
{
  struct pcap_pkthdr hdr;
  const unsigned char *ppkt;
  int pkt_off, tos;
  int result;

  if (pcap_handle == NULL)
    return (NPIF_ERR);

  result = pcap_get_hdr_len(pcap_handle, &pkt_off);
  if (result != NPIF_OK)
    return (NPIF_ERR);

  tos = 0;
  first = false;
  while ((ppkt = pcap_next(pcap_handle, &hdr))) {
    if (hdr.len < pkt_off + 3)
      return (NPIF_ERR);

    if (tos != ppkt[pkt_off + 2]) {
      if (first)
        return (NPIF_ERR);
      else {
        first = true;
        tos = ppkt[pkt_off + 2];
      }
    }
  }

  if (pkt_tos)
    *pkt_tos = tos;

  return (NPIF_OK);
}

#endif
