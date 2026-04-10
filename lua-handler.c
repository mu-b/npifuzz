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

#include <lua.h>
#include <lualib.h>
#include <lauxlib.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "db.h"
#include "net.h"
#include "console.h"
#include "npifuzz.h"
#include "common.h"

/* Metatable names used as type tags for full userdata */
#define MT_DB      "npifuzz.DB_Manager"
#define MT_PKT     "npifuzz.pkthead"
#define MT_CONSOLE "npifuzz.console"

static lua_State *L_global = NULL;

/* ================================================================== */
/* Helper macros                                                       */
/* ================================================================== */

/* Push a new full-userdata that holds a pointer, and set its metatable. */
static void
push_userdata_ptr(lua_State *L, void *ptr, const char *mt_name)
{
  void **ud = (void **)lua_newuserdata(L, sizeof(void *));
  *ud = ptr;
  luaL_setmetatable(L, mt_name);
}

/* Retrieve and validate a pointer from a full-userdata argument. */
static void *
check_userdata_ptr(lua_State *L, int idx, const char *mt_name)
{
  void **ud = (void **)luaL_checkudata(L, idx, mt_name);
  if (*ud == NULL)
    luaL_error(L, "attempt to use a freed %s handle", mt_name);
  return *ud;
}

/* ================================================================== */
/* DB metatable __gc                                                   */
/* ================================================================== */

static int
lua_db_gc(lua_State *L)
{
  void **ud = (void **)luaL_checkudata(L, 1, MT_DB);
  if (*ud) {
    DB_Free((struct DB_Manager *)*ud);
    *ud = NULL;
  }
  return 0;
}

static int
lua_pkt_gc(lua_State *L)
{
  void **ud = (void **)luaL_checkudata(L, 1, MT_PKT);
  if (*ud) {
    struct pkthead *head = (struct pkthead *)*ud;
    net_pktlist_free(head->list);
    net_pkthead_free(head);
    *ud = NULL;
  }
  return 0;
}

static int
lua_console_gc(lua_State *L)
{
  void **ud = (void **)luaL_checkudata(L, 1, MT_CONSOLE);
  if (*ud) {
    struct console_handler *con = (struct console_handler *)*ud;
    console_free(con);
    free(con);
    *ud = NULL;
  }
  return 0;
}

/* ================================================================== */
/* DB functions                                                        */
/* ================================================================== */

/* npifuzz.db_create([approx[, reorder[, gc]]]) -> db_handle */
static int
lua_db_create(lua_State *L)
{
  int approx  = luaL_optinteger(L, 1, DB_APPROX_ON);
  int reorder = luaL_optinteger(L, 2, DB_REORDER_ON);
  int gc      = luaL_optinteger(L, 3, DB_GARBAGE_ON);
  struct DB_Manager *mgr = DB_Initialise(approx, reorder, gc);
  if (!mgr)
    return luaL_error(L, "DB_Initialise failed");
  push_userdata_ptr(L, mgr, MT_DB);
  return 1;
}

/* npifuzz.db_free(db_handle) */
static int
lua_db_free(lua_State *L)
{
  void **ud = (void **)luaL_checkudata(L, 1, MT_DB);
  if (*ud) {
    DB_Free((struct DB_Manager *)*ud);
    *ud = NULL;
  }
  return 0;
}

/* npifuzz.db_load(db_handle, path) */
static int
lua_db_load(lua_State *L)
{
  struct DB_Manager *mgr =
      (struct DB_Manager *)check_userdata_ptr(L, 1, MT_DB);
  const char *path = luaL_checkstring(L, 2);
  FILE *f;

  DB_SetFilename(mgr, path);
  f = fopen(path, "r");
  if (!f)
    return luaL_error(L, "cannot open '%s': %s", path, strerror(0));

  if (DB_ReadFile(mgr, f) != NPIF_OK) {
    fclose(f);
    return luaL_error(L, "DB_ReadFile failed for '%s'", path);
  }
  fclose(f);
  return 0;
}

/* npifuzz.db_save(db_handle, path) */
static int
lua_db_save(lua_State *L)
{
  struct DB_Manager *mgr =
      (struct DB_Manager *)check_userdata_ptr(L, 1, MT_DB);
  const char *path = luaL_checkstring(L, 2);
  FILE *f;

  DB_SetFilename(mgr, path);
  f = fopen(path, "w");
  if (!f)
    return luaL_error(L, "cannot open '%s' for writing", path);

  if (DB_WriteFile(mgr, f) != NPIF_OK) {
    fclose(f);
    return luaL_error(L, "DB_WriteFile failed for '%s'", path);
  }
  fclose(f);
  return 0;
}

/* npifuzz.db_init_bytes(db_handle, num_bytes) */
static int
lua_db_init_bytes(lua_State *L)
{
  struct DB_Manager *mgr =
      (struct DB_Manager *)check_userdata_ptr(L, 1, MT_DB);
  int num_bytes = (int)luaL_checkinteger(L, 2);

  if (DB_InitBytes(mgr, num_bytes) != NPIF_OK)
    return luaL_error(L, "DB_InitBytes failed");
  return 0;
}

/* npifuzz.db_build_from_pcap(db_handle, pkt_handle) */
static int
lua_db_build_from_pcap(lua_State *L)
{
  struct DB_Manager *mgr =
      (struct DB_Manager *)check_userdata_ptr(L, 1, MT_DB);
  struct pkthead *head =
      (struct pkthead *)check_userdata_ptr(L, 2, MT_PKT);

  if (DB_Build_FromPcap(mgr, head) != NPIF_OK)
    return luaL_error(L, "DB_Build_FromPcap failed");
  return 0;
}

/* npifuzz.db_build_bytes_from_pkt(db_handle, data_string) -> node_handle */
static int
lua_db_build_bytes_from_pkt(lua_State *L)
{
  struct DB_Manager *mgr =
      (struct DB_Manager *)check_userdata_ptr(L, 1, MT_DB);
  size_t buf_len;
  const char *buf = luaL_checklstring(L, 2, &buf_len);
  DdNode *node;

  node = DB_Build_BytesFromPkt(mgr, (const unsigned char *)buf, (int)buf_len);
  if (node == NULL)
    return luaL_error(L, "DB_Build_BytesFromPkt failed");

  /* Use light userdata — caller must pass to db_nodes_add_cube immediately */
  lua_pushlightuserdata(L, node);
  return 1;
}

/* npifuzz.db_nodes_add_cube(db_handle, node_handle) */
static int
lua_db_nodes_add_cube(lua_State *L)
{
  struct DB_Manager *mgr =
      (struct DB_Manager *)check_userdata_ptr(L, 1, MT_DB);
  DdNode *node;

  if (!lua_islightuserdata(L, 2))
    return luaL_error(L, "db_nodes_add_cube: expected node handle (light userdata)");
  node = (DdNode *)lua_touserdata(L, 2);

  if (DB_NodesAddCube(mgr, node) != NPIF_OK)
    return luaL_error(L, "DB_NodesAddCube failed");
  return 0;
}

/* npifuzz.db_count_nodes(db_handle) -> total, shared */
static int
lua_db_count_nodes(lua_State *L)
{
  struct DB_Manager *mgr =
      (struct DB_Manager *)check_userdata_ptr(L, 1, MT_DB);
  int total = 0, shared = 0;

  DB_CountNodes(mgr, &total, &shared);
  lua_pushinteger(L, total);
  lua_pushinteger(L, shared);
  return 2;
}

/* npifuzz.db_reorder(db_handle[, level]) */
static int
lua_db_reorder(lua_State *L)
{
  struct DB_Manager *mgr =
      (struct DB_Manager *)check_userdata_ptr(L, 1, MT_DB);
  int level = (int)luaL_optinteger(L, 2, 0);
  DB_ReorderVariables(mgr, level);
  return 0;
}

/* npifuzz.db_approximate(db_handle[, algo[, quality]]) */
static int
lua_db_approximate(lua_State *L)
{
  struct DB_Manager *mgr =
      (struct DB_Manager *)check_userdata_ptr(L, 1, MT_DB);
  int algo    = (int)luaL_optinteger(L, 2, NPI_APPROX_SHORTPRIME);
  int quality = (int)luaL_optinteger(L, 3, 0);
  DB_ApproximateFunctions(mgr, (ApproximationType)algo, quality);
  return 0;
}

/* ================================================================== */
/* Packet functions                                                    */
/* ================================================================== */

/* npifuzz.pkt_create() -> pkt_handle */
static int
lua_pkt_create(lua_State *L)
{
  struct pkthead *head = net_pkthead_init();
  if (!head)
    return luaL_error(L, "net_pkthead_init failed");
  push_userdata_ptr(L, head, MT_PKT);
  return 1;
}

/* npifuzz.pkt_free(pkt_handle) */
static int
lua_pkt_free(lua_State *L)
{
  void **ud = (void **)luaL_checkudata(L, 1, MT_PKT);
  if (*ud) {
    struct pkthead *head = (struct pkthead *)*ud;
    net_pktlist_free(head->list);
    net_pkthead_free(head);
    *ud = NULL;
  }
  return 0;
}

/* npifuzz.pkt_add(pkt_handle, data_string) */
static int
lua_pkt_add(lua_State *L)
{
  struct pkthead *head =
      (struct pkthead *)check_userdata_ptr(L, 1, MT_PKT);
  size_t buf_len;
  const char *buf = luaL_checklstring(L, 2, &buf_len);

  if ((int)buf_len > NET_MAX_PKT)
    return luaL_error(L, "packet too large (%zu > %d)", buf_len, NET_MAX_PKT);

  if (net_pktlist_add(head, (const unsigned char *)buf, (int)buf_len) == NULL)
    return luaL_error(L, "net_pktlist_add failed");
  return 0;
}

/* npifuzz.pkt_read_pcap(pkt_handle, path[, layer_offset[, max_pkts]]) */
static int
lua_pkt_read_pcap(lua_State *L)
{
  struct pkthead *head =
      (struct pkthead *)check_userdata_ptr(L, 1, MT_PKT);
  const char *path    = luaL_checkstring(L, 2);
  int layer_offset    = (int)luaL_optinteger(L, 3, 28);
  int max_pkts        = (int)luaL_optinteger(L, 4, -1);
  pcap_t *pcap_handle;
  char errbuf[PCAP_ERRBUF_SIZE];

  pcap_handle = pcap_open_offline(path, errbuf);
  if (!pcap_handle)
    return luaL_error(L, "pcap_open_offline: %s", errbuf);

  if (net_read_pkts_pcap_file(pcap_handle, head, layer_offset, max_pkts)
      != NPIF_OK) {
    pcap_close(pcap_handle);
    return luaL_error(L, "net_read_pkts_pcap_file failed");
  }

  pcap_close(pcap_handle);
  return 0;
}

/* npifuzz.pkt_read_live(pkt_handle, iface[, layer_offset[, max_pkts[, timeout_ms]]]) */
static int
lua_pkt_read_live(lua_State *L)
{
  struct pkthead *head =
      (struct pkthead *)check_userdata_ptr(L, 1, MT_PKT);
  const char *iface = luaL_checkstring(L, 2);
  int layer_offset  = (int)luaL_optinteger(L, 3, 0);
  int max_pkts      = (int)luaL_optinteger(L, 4, -1);
  int timeout_ms    = (int)luaL_optinteger(L, 5, 1000);

  if (net_read_live(iface, head, layer_offset, max_pkts, timeout_ms)
      != NPIF_OK)
    return luaL_error(L, "net_read_live failed on '%s'", iface);
  return 0;
}

/* npifuzz.pkt_send_raw(iface, data_string) */
static int
lua_pkt_send_raw(lua_State *L)
{
  const char *iface = luaL_checkstring(L, 1);
  size_t buf_len;
  const char *buf = luaL_checklstring(L, 2, &buf_len);

  if (net_send_raw(iface, (const unsigned char *)buf, (int)buf_len) != NPIF_OK)
    return luaL_error(L, "net_send_raw failed on '%s'", iface);
  return 0;
}

/* ================================================================== */
/* Layer-offset helpers                                                */
/* ================================================================== */

/* npifuzz.layer_offset(spec) -> integer */
static int
lua_layer_offset(lua_State *L)
{
  const char *spec = luaL_checkstring(L, 1);
  int offset = net_layer_offset(spec);
  if (offset == NPIF_ERR)
    return luaL_error(L,
        "unknown layer spec '%s' -- try: raw, eth, ip, tcp, udp, dns, eth/ip/udp, ...",
        spec);
  lua_pushinteger(L, offset);
  return 1;
}

/* ================================================================== */
/* UDP / TCP socket sending                                            */
/* ================================================================== */

/* npifuzz.net_send_udp(host, port, data_string) */
static int
lua_net_send_udp(lua_State *L)
{
  const char *host = luaL_checkstring(L, 1);
  int port         = (int)luaL_checkinteger(L, 2);
  size_t buf_len;
  const char *buf  = luaL_checklstring(L, 3, &buf_len);

  if (net_send_udp(host, port, (const unsigned char *)buf, (int)buf_len) != NPIF_OK)
    return luaL_error(L, "net_send_udp to %s:%d failed", host, port);
  return 0;
}

/* -- TCP session --------------------------------------------------- */

#define MT_TCP "npifuzz.tcp_conn"

static int
lua_tcp_conn_gc(lua_State *L)
{
  void **ud = (void **)luaL_checkudata(L, 1, MT_TCP);
  if (*ud) {
    net_tcp_close((net_tcp_conn_t *)*ud);
    *ud = NULL;
  }
  return 0;
}

/* npifuzz.tcp_connect(host, port) -> tcp_conn handle */
static int
lua_tcp_connect(lua_State *L)
{
  const char *host = luaL_checkstring(L, 1);
  int port         = (int)luaL_checkinteger(L, 2);
  net_tcp_conn_t *conn = NULL;

  if (net_tcp_connect(&conn, host, port) != NPIF_OK)
    return luaL_error(L, "tcp_connect to %s:%d failed", host, port);

  push_userdata_ptr(L, conn, MT_TCP);
  return 1;
}

/* npifuzz.tcp_send(tcp_conn, data_string) */
static int
lua_tcp_send(lua_State *L)
{
  net_tcp_conn_t *conn =
      (net_tcp_conn_t *)check_userdata_ptr(L, 1, MT_TCP);
  size_t buf_len;
  const char *buf = luaL_checklstring(L, 2, &buf_len);

  if (net_tcp_send(conn, (const unsigned char *)buf, (int)buf_len) != NPIF_OK)
    return luaL_error(L, "tcp_send failed");
  return 0;
}

/* npifuzz.tcp_recv(tcp_conn[, max_len[, timeout_ms]]) -> string or nil */
static int
lua_tcp_recv(lua_State *L)
{
  net_tcp_conn_t *conn =
      (net_tcp_conn_t *)check_userdata_ptr(L, 1, MT_TCP);
  int max_len    = (int)luaL_optinteger(L, 2, 4096);
  int timeout_ms = (int)luaL_optinteger(L, 3, 1000);
  unsigned char *buf;
  int n;

  buf = (unsigned char *)malloc(max_len);
  if (!buf)
    return luaL_error(L, "out of memory in tcp_recv");

  n = net_tcp_recv(conn, buf, max_len, timeout_ms);
  if (n < 0) {
    free(buf);
    return luaL_error(L, "tcp_recv failed");
  }
  if (n == 0) {      /* timeout or peer closed */
    free(buf);
    lua_pushnil(L);
    return 1;
  }

  lua_pushlstring(L, (char *)buf, n);
  free(buf);
  return 1;
}

/* npifuzz.tcp_close(tcp_conn) */
static int
lua_tcp_close(lua_State *L)
{
  void **ud = (void **)luaL_checkudata(L, 1, MT_TCP);
  if (*ud) {
    net_tcp_close((net_tcp_conn_t *)*ud);
    *ud = NULL;
  }
  return 0;
}

/* ================================================================== */
/* Console functions                                                   */
/* ================================================================== */

/* npifuzz.console_create([level[, buffered[, num_lines]]]) -> console_handle */
static int
lua_console_create(lua_State *L)
{
  int level     = (int)luaL_optinteger(L, 1, DB_LOG_LEVEL_LOW);
  int buffered  = (int)luaL_optinteger(L, 2, 0);
  int num_lines = (int)luaL_optinteger(L, 3, 128);
  struct console_handler *con;

  con = (struct console_handler *)malloc(sizeof(*con));
  if (!con)
    return luaL_error(L, "out of memory allocating console_handler");

  if (console_initialise(con, level, buffered, num_lines) != NPIF_OK) {
    free(con);
    return luaL_error(L, "console_initialise failed");
  }

  push_userdata_ptr(L, con, MT_CONSOLE);
  return 1;
}

/* npifuzz.console_free(console_handle) */
static int
lua_console_free(lua_State *L)
{
  void **ud = (void **)luaL_checkudata(L, 1, MT_CONSOLE);
  if (*ud) {
    struct console_handler *con = (struct console_handler *)*ud;
    console_free(con);
    free(con);
    *ud = NULL;
  }
  return 0;
}

/* npifuzz.console_print(console_handle, level, message) */
static int
lua_console_print_fn(lua_State *L)
{
  struct console_handler *con =
      (struct console_handler *)check_userdata_ptr(L, 1, MT_CONSOLE);
  int level       = (int)luaL_checkinteger(L, 2);
  const char *msg = luaL_checkstring(L, 3);
  console_print(con, level, "%s", msg);
  return 0;
}

/* ================================================================== */
/* Module registration                                                 */
/* ================================================================== */

static const luaL_Reg npifuzz_lib[] = {
  /* DB */
  { "db_create",          lua_db_create          },
  { "db_free",            lua_db_free            },
  { "db_load",            lua_db_load            },
  { "db_save",            lua_db_save            },
  { "db_init_bytes",      lua_db_init_bytes      },
  { "db_build_from_pcap",      lua_db_build_from_pcap      },
  { "db_build_bytes_from_pkt", lua_db_build_bytes_from_pkt },
  { "db_nodes_add_cube",       lua_db_nodes_add_cube       },
  { "db_count_nodes",          lua_db_count_nodes          },
  { "db_reorder",         lua_db_reorder         },
  { "db_approximate",     lua_db_approximate     },
  /* Packets */
  { "pkt_create",         lua_pkt_create         },
  { "pkt_free",           lua_pkt_free           },
  { "pkt_add",            lua_pkt_add            },
  { "pkt_read_pcap",      lua_pkt_read_pcap      },
  { "pkt_read_live",      lua_pkt_read_live      },
  { "pkt_send_raw",       lua_pkt_send_raw       },
  /* Layer offset */
  { "layer_offset",       lua_layer_offset       },
  /* UDP / TCP */
  { "net_send_udp",       lua_net_send_udp       },
  { "tcp_connect",        lua_tcp_connect        },
  { "tcp_send",           lua_tcp_send           },
  { "tcp_recv",           lua_tcp_recv           },
  { "tcp_close",          lua_tcp_close          },
  /* Console */
  { "console_create",     lua_console_create     },
  { "console_free",       lua_console_free       },
  { "console_print",      lua_console_print_fn   },
  { NULL, NULL }
};

static void
register_metatable(lua_State *L, const char *name, lua_CFunction gc)
{
  luaL_newmetatable(L, name);
  lua_pushstring(L, "__gc");
  lua_pushcfunction(L, gc);
  lua_settable(L, -3);
  lua_pop(L, 1);
}

static int
luaopen_npifuzz(lua_State *L)
{
  register_metatable(L, MT_DB,      lua_db_gc);
  register_metatable(L, MT_PKT,     lua_pkt_gc);
  register_metatable(L, MT_CONSOLE, lua_console_gc);
  register_metatable(L, MT_TCP,     lua_tcp_conn_gc);

  luaL_newlib(L, npifuzz_lib);

  /* Approximation algorithm constants */
  lua_pushinteger(L, NPI_APPROX_SHORTPRIME);
  lua_setfield(L, -2, "APPROX_SHORTPRIME");
  lua_pushinteger(L, NPI_APPROX_RANDOMPRIME);
  lua_setfield(L, -2, "APPROX_RANDOMPRIME");
  lua_pushinteger(L, NPI_APPROX_KPRIME);
  lua_setfield(L, -2, "APPROX_KPRIME");

  /* Log level constants */
  lua_pushinteger(L, DB_LOG_LEVEL_NONE);
  lua_setfield(L, -2, "LOG_NONE");
  lua_pushinteger(L, DB_LOG_LEVEL_LOW);
  lua_setfield(L, -2, "LOG_LOW");
  lua_pushinteger(L, DB_LOG_LEVEL_ALL);
  lua_setfield(L, -2, "LOG_ALL");

  return 1;
}

/* ================================================================== */
/* C-level interface called from npifuzz.c                             */
/* ================================================================== */

int
lua_handler_initialise(const char *progname)
{
  (void)progname;

  L_global = luaL_newstate();
  if (!L_global)
    return NPIF_ERR;

  luaL_openlibs(L_global);

  /* Pre-register the npifuzz module so scripts can use require("npifuzz") */
  luaL_requiref(L_global, "npifuzz", luaopen_npifuzz, 1);
  lua_pop(L_global, 1);

  return NPIF_OK;
}

int
lua_handler_run_script(const char *script_path)
{
  if (!L_global)
    return NPIF_ERR;

  if (luaL_dofile(L_global, script_path) != LUA_OK) {
    warning("lua_handler_run_script: %s\n",
            lua_tostring(L_global, -1));
    lua_pop(L_global, 1);
    return NPIF_ERR;
  }

  return NPIF_OK;
}

void
lua_handler_free(void)
{
  if (L_global) {
    lua_close(L_global);
    L_global = NULL;
  }
}
