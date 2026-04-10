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

#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>
#include <pcap.h>

#include "common.h"
#include "db.h"
#include "net.h"
#include "console.h"
#include "npifuzz.h"

/* PyCapsule names for type-checking opaque handles */
#define CAPSULE_DB      "npifuzz.DB_Manager"
#define CAPSULE_PKT     "npifuzz.pkthead"
#define CAPSULE_CONSOLE "npifuzz.console"
#define CAPSULE_NODE    "npifuzz.DdNode"

static bool py_init = false;

/* ---- destructor callbacks for PyCapsule ---- */

static void
capsule_db_destructor(PyObject *cap)
{
  struct DB_Manager *mgr = PyCapsule_GetPointer(cap, CAPSULE_DB);
  if (mgr)
    DB_Free(mgr);
}

static void
capsule_pkt_destructor(PyObject *cap)
{
  struct pkthead *head = PyCapsule_GetPointer(cap, CAPSULE_PKT);
  if (head) {
    net_pktlist_free(head->list);
    net_pkthead_free(head);
  }
}

static void
capsule_console_destructor(PyObject *cap)
{
  struct console_handler *con = PyCapsule_GetPointer(cap, CAPSULE_CONSOLE);
  if (con) {
    console_free(con);
    free(con);
  }
}

/* ================================================================== */
/* DB functions                                                        */
/* ================================================================== */

/* npifuzz.db_create(approx, reorder, gc) -> db_handle */
static PyObject *
py_db_create(PyObject *self, PyObject *args)
{
  int approx = DB_APPROX_ON;
  int reorder = DB_REORDER_ON;
  int gc = DB_GARBAGE_ON;
  struct DB_Manager *mgr;

  if (!PyArg_ParseTuple(args, "|iii", &approx, &reorder, &gc))
    return NULL;

  mgr = DB_Initialise(approx, reorder, gc);
  if (mgr == NULL) {
    PyErr_SetString(PyExc_RuntimeError, "DB_Initialise failed");
    return NULL;
  }

  return PyCapsule_New(mgr, CAPSULE_DB, capsule_db_destructor);
}

/* npifuzz.db_free(db_handle) */
static PyObject *
py_db_free(PyObject *self, PyObject *args)
{
  PyObject *cap;
  struct DB_Manager *mgr;

  if (!PyArg_ParseTuple(args, "O", &cap))
    return NULL;

  mgr = PyCapsule_GetPointer(cap, CAPSULE_DB);
  if (!mgr)
    return NULL;

  DB_Free(mgr);
  PyCapsule_SetDestructor(cap, NULL);
  PyCapsule_SetPointer(cap, NULL);

  Py_RETURN_NONE;
}

/* npifuzz.db_load(db_handle, path) */
static PyObject *
py_db_load(PyObject *self, PyObject *args)
{
  PyObject *cap;
  const char *path;
  struct DB_Manager *mgr;
  FILE *f;

  if (!PyArg_ParseTuple(args, "Os", &cap, &path))
    return NULL;

  mgr = PyCapsule_GetPointer(cap, CAPSULE_DB);
  if (!mgr)
    return NULL;

  DB_SetFilename(mgr, path);

  f = fopen(path, "r");
  if (!f) {
    PyErr_SetFromErrnoWithFilenameObject(PyExc_OSError,
                                         PyUnicode_FromString(path));
    return NULL;
  }

  if (DB_ReadFile(mgr, f) != NPIF_OK) {
    fclose(f);
    PyErr_SetString(PyExc_RuntimeError, "DB_ReadFile failed");
    return NULL;
  }

  fclose(f);
  Py_RETURN_NONE;
}

/* npifuzz.db_save(db_handle, path) */
static PyObject *
py_db_save(PyObject *self, PyObject *args)
{
  PyObject *cap;
  const char *path;
  struct DB_Manager *mgr;
  FILE *f;

  if (!PyArg_ParseTuple(args, "Os", &cap, &path))
    return NULL;

  mgr = PyCapsule_GetPointer(cap, CAPSULE_DB);
  if (!mgr)
    return NULL;

  DB_SetFilename(mgr, path);

  f = fopen(path, "w");
  if (!f) {
    PyErr_SetFromErrnoWithFilenameObject(PyExc_OSError,
                                         PyUnicode_FromString(path));
    return NULL;
  }

  if (DB_WriteFile(mgr, f) != NPIF_OK) {
    fclose(f);
    PyErr_SetString(PyExc_RuntimeError, "DB_WriteFile failed");
    return NULL;
  }

  fclose(f);
  Py_RETURN_NONE;
}

/* npifuzz.db_init_bytes(db_handle, num_bytes) */
static PyObject *
py_db_init_bytes(PyObject *self, PyObject *args)
{
  PyObject *cap;
  int num_bytes;
  struct DB_Manager *mgr;

  if (!PyArg_ParseTuple(args, "Oi", &cap, &num_bytes))
    return NULL;

  mgr = PyCapsule_GetPointer(cap, CAPSULE_DB);
  if (!mgr)
    return NULL;

  if (DB_InitBytes(mgr, num_bytes) != NPIF_OK) {
    PyErr_SetString(PyExc_RuntimeError, "DB_InitBytes failed");
    return NULL;
  }

  Py_RETURN_NONE;
}

/* npifuzz.db_build_from_pcap(db_handle, pkt_handle) */
static PyObject *
py_db_build_from_pcap(PyObject *self, PyObject *args)
{
  PyObject *db_cap, *pkt_cap;
  struct DB_Manager *mgr;
  struct pkthead *head;

  if (!PyArg_ParseTuple(args, "OO", &db_cap, &pkt_cap))
    return NULL;

  mgr = PyCapsule_GetPointer(db_cap, CAPSULE_DB);
  if (!mgr)
    return NULL;

  head = PyCapsule_GetPointer(pkt_cap, CAPSULE_PKT);
  if (!head)
    return NULL;

  if (DB_Build_FromPcap(mgr, head) != NPIF_OK) {
    PyErr_SetString(PyExc_RuntimeError, "DB_Build_FromPcap failed");
    return NULL;
  }

  Py_RETURN_NONE;
}

/* npifuzz.db_build_bytes_from_pkt(db_handle, bytes_data) -> node_handle */
static PyObject *
py_db_build_bytes_from_pkt(PyObject *self, PyObject *args)
{
  PyObject *db_cap;
  struct DB_Manager *mgr;
  const unsigned char *buf;
  Py_ssize_t buf_len;
  DdNode *node;

  if (!PyArg_ParseTuple(args, "Oy#", &db_cap, &buf, &buf_len))
    return NULL;

  mgr = PyCapsule_GetPointer(db_cap, CAPSULE_DB);
  if (!mgr)
    return NULL;

  node = DB_Build_BytesFromPkt(mgr, buf, (int)buf_len);
  if (node == NULL) {
    PyErr_SetString(PyExc_RuntimeError, "DB_Build_BytesFromPkt failed");
    return NULL;
  }

  return PyCapsule_New(node, CAPSULE_NODE, NULL);
}

/* npifuzz.db_nodes_add_cube(db_handle, node_handle) */
static PyObject *
py_db_nodes_add_cube(PyObject *self, PyObject *args)
{
  PyObject *db_cap, *node_cap;
  struct DB_Manager *mgr;
  DdNode *node;

  if (!PyArg_ParseTuple(args, "OO", &db_cap, &node_cap))
    return NULL;

  mgr = PyCapsule_GetPointer(db_cap, CAPSULE_DB);
  if (!mgr)
    return NULL;

  node = PyCapsule_GetPointer(node_cap, CAPSULE_NODE);
  if (!node)
    return NULL;

  if (DB_NodesAddCube(mgr, node) != NPIF_OK) {
    PyErr_SetString(PyExc_RuntimeError, "DB_NodesAddCube failed");
    return NULL;
  }

  Py_RETURN_NONE;
}

/* npifuzz.db_count_nodes(db_handle) -> (total, shared) */
static PyObject *
py_db_count_nodes(PyObject *self, PyObject *args)
{
  PyObject *cap;
  struct DB_Manager *mgr;
  int total = 0, shared = 0;

  if (!PyArg_ParseTuple(args, "O", &cap))
    return NULL;

  mgr = PyCapsule_GetPointer(cap, CAPSULE_DB);
  if (!mgr)
    return NULL;

  DB_CountNodes(mgr, &total, &shared);

  return Py_BuildValue("(ii)", total, shared);
}

/* npifuzz.db_reorder(db_handle, level) */
static PyObject *
py_db_reorder(PyObject *self, PyObject *args)
{
  PyObject *cap;
  int level = 0;
  struct DB_Manager *mgr;

  if (!PyArg_ParseTuple(args, "O|i", &cap, &level))
    return NULL;

  mgr = PyCapsule_GetPointer(cap, CAPSULE_DB);
  if (!mgr)
    return NULL;

  DB_ReorderVariables(mgr, level);

  Py_RETURN_NONE;
}

/* npifuzz.db_approximate(db_handle, algo, quality) */
static PyObject *
py_db_approximate(PyObject *self, PyObject *args)
{
  PyObject *cap;
  int algo = NPI_APPROX_SHORTPRIME;
  int quality = 0;
  struct DB_Manager *mgr;

  if (!PyArg_ParseTuple(args, "O|ii", &cap, &algo, &quality))
    return NULL;

  mgr = PyCapsule_GetPointer(cap, CAPSULE_DB);
  if (!mgr)
    return NULL;

  DB_ApproximateFunctions(mgr, (ApproximationType)algo, quality);

  Py_RETURN_NONE;
}

/* ================================================================== */
/* Packet functions                                                    */
/* ================================================================== */

/* npifuzz.pkt_create() -> pkt_handle */
static PyObject *
py_pkt_create(PyObject *self, PyObject *args)
{
  struct pkthead *head = net_pkthead_init();
  if (!head) {
    PyErr_SetString(PyExc_RuntimeError, "net_pkthead_init failed");
    return NULL;
  }
  return PyCapsule_New(head, CAPSULE_PKT, capsule_pkt_destructor);
}

/* npifuzz.pkt_free(pkt_handle) */
static PyObject *
py_pkt_free(PyObject *self, PyObject *args)
{
  PyObject *cap;
  struct pkthead *head;

  if (!PyArg_ParseTuple(args, "O", &cap))
    return NULL;

  head = PyCapsule_GetPointer(cap, CAPSULE_PKT);
  if (!head)
    return NULL;

  net_pktlist_free(head->list);
  net_pkthead_free(head);
  PyCapsule_SetDestructor(cap, NULL);
  PyCapsule_SetPointer(cap, NULL);

  Py_RETURN_NONE;
}

/* npifuzz.pkt_add(pkt_handle, bytes_data) */
static PyObject *
py_pkt_add(PyObject *self, PyObject *args)
{
  PyObject *cap;
  const unsigned char *buf;
  Py_ssize_t buf_len;
  struct pkthead *head;

  if (!PyArg_ParseTuple(args, "Oy#", &cap, &buf, &buf_len))
    return NULL;

  head = PyCapsule_GetPointer(cap, CAPSULE_PKT);
  if (!head)
    return NULL;

  if (buf_len > NET_MAX_PKT) {
    PyErr_Format(PyExc_ValueError, "packet too large (%zd > %d)",
                 buf_len, NET_MAX_PKT);
    return NULL;
  }

  if (net_pktlist_add(head, buf, (int)buf_len) == NULL) {
    PyErr_SetString(PyExc_RuntimeError, "net_pktlist_add failed");
    return NULL;
  }

  Py_RETURN_NONE;
}

/* npifuzz.pkt_read_pcap(pkt_handle, path, layer_offset, max_pkts) */
static PyObject *
py_pkt_read_pcap(PyObject *self, PyObject *args)
{
  PyObject *cap;
  const char *path;
  int layer_offset = 28;
  int max_pkts = -1;
  struct pkthead *head;
  pcap_t *pcap_handle;
  char errbuf[PCAP_ERRBUF_SIZE];

  if (!PyArg_ParseTuple(args, "Os|ii", &cap, &path, &layer_offset, &max_pkts))
    return NULL;

  head = PyCapsule_GetPointer(cap, CAPSULE_PKT);
  if (!head)
    return NULL;

  pcap_handle = pcap_open_offline(path, errbuf);
  if (!pcap_handle) {
    PyErr_SetString(PyExc_RuntimeError, errbuf);
    return NULL;
  }

  if (net_read_pkts_pcap_file(pcap_handle, head, layer_offset, max_pkts)
      != NPIF_OK) {
    pcap_close(pcap_handle);
    PyErr_SetString(PyExc_RuntimeError, "net_read_pkts_pcap_file failed");
    return NULL;
  }

  pcap_close(pcap_handle);
  Py_RETURN_NONE;
}

/* npifuzz.pkt_read_live(pkt_handle, iface, layer_offset, max_pkts, timeout_ms) */
static PyObject *
py_pkt_read_live(PyObject *self, PyObject *args)
{
  PyObject *cap;
  const char *iface;
  int layer_offset = 0;
  int max_pkts = -1;
  int timeout_ms = 1000;
  struct pkthead *head;

  if (!PyArg_ParseTuple(args, "Os|iii", &cap, &iface,
                        &layer_offset, &max_pkts, &timeout_ms))
    return NULL;

  head = PyCapsule_GetPointer(cap, CAPSULE_PKT);
  if (!head)
    return NULL;

  if (net_read_live(iface, head, layer_offset, max_pkts, timeout_ms)
      != NPIF_OK) {
    PyErr_SetString(PyExc_RuntimeError, "net_read_live failed");
    return NULL;
  }

  Py_RETURN_NONE;
}

/* npifuzz.pkt_send_raw(iface, bytes_data) */
static PyObject *
py_pkt_send_raw(PyObject *self, PyObject *args)
{
  const char *iface;
  const unsigned char *buf;
  Py_ssize_t buf_len;

  if (!PyArg_ParseTuple(args, "sy#", &iface, &buf, &buf_len))
    return NULL;

  if (net_send_raw(iface, buf, (int)buf_len) != NPIF_OK) {
    PyErr_SetString(PyExc_RuntimeError, "net_send_raw failed");
    return NULL;
  }

  Py_RETURN_NONE;
}

/* ================================================================== */
/* Layer-offset helpers                                                */
/* ================================================================== */

/* npifuzz.layer_offset(spec) -> int */
static PyObject *
py_layer_offset(PyObject *self, PyObject *args)
{
  const char *spec;
  int offset;

  if (!PyArg_ParseTuple(args, "s", &spec))
    return NULL;

  offset = net_layer_offset(spec);
  if (offset == NPIF_ERR) {
    PyErr_Format(PyExc_ValueError,
                 "unknown layer spec '%s' -- "
                 "try: raw, eth, ip, tcp, udp, dns, eth/ip/udp, ...",
                 spec);
    return NULL;
  }

  return PyLong_FromLong(offset);
}

/* ================================================================== */
/* UDP / TCP socket sending                                            */
/* ================================================================== */

/* npifuzz.net_send_udp(host, port, bytes_data) */
static PyObject *
py_net_send_udp(PyObject *self, PyObject *args)
{
  const char *host;
  int port;
  const unsigned char *buf;
  Py_ssize_t buf_len;

  if (!PyArg_ParseTuple(args, "siy#", &host, &port, &buf, &buf_len))
    return NULL;

  if (net_send_udp(host, port, buf, (int)buf_len) != NPIF_OK) {
    PyErr_Format(PyExc_RuntimeError, "net_send_udp to %s:%d failed", host, port);
    return NULL;
  }

  Py_RETURN_NONE;
}

/* PyCapsule destructor for tcp_conn */
#define CAPSULE_TCP "npifuzz.tcp_conn"

static void
capsule_tcp_destructor(PyObject *cap)
{
  net_tcp_conn_t *conn = PyCapsule_GetPointer(cap, CAPSULE_TCP);
  if (conn)
    net_tcp_close(conn);
}

/* npifuzz.tcp_connect(host, port) -> tcp_conn_handle */
static PyObject *
py_tcp_connect(PyObject *self, PyObject *args)
{
  const char *host;
  int port;
  net_tcp_conn_t *conn = NULL;

  if (!PyArg_ParseTuple(args, "si", &host, &port))
    return NULL;

  if (net_tcp_connect(&conn, host, port) != NPIF_OK) {
    PyErr_Format(PyExc_ConnectionRefusedError,
                 "tcp_connect to %s:%d failed", host, port);
    return NULL;
  }

  return PyCapsule_New(conn, CAPSULE_TCP, capsule_tcp_destructor);
}

/* npifuzz.tcp_send(tcp_conn_handle, bytes_data) */
static PyObject *
py_tcp_send(PyObject *self, PyObject *args)
{
  PyObject *cap;
  const unsigned char *buf;
  Py_ssize_t buf_len;
  net_tcp_conn_t *conn;

  if (!PyArg_ParseTuple(args, "Oy#", &cap, &buf, &buf_len))
    return NULL;

  conn = PyCapsule_GetPointer(cap, CAPSULE_TCP);
  if (!conn)
    return NULL;

  if (net_tcp_send(conn, buf, (int)buf_len) != NPIF_OK) {
    PyErr_SetString(PyExc_BrokenPipeError, "tcp_send failed");
    return NULL;
  }

  Py_RETURN_NONE;
}

/* npifuzz.tcp_recv(tcp_conn_handle, max_len, timeout_ms) -> bytes or None */
static PyObject *
py_tcp_recv(PyObject *self, PyObject *args)
{
  PyObject *cap;
  int max_len = 4096;
  int timeout_ms = 1000;
  net_tcp_conn_t *conn;
  unsigned char *buf;
  int n;
  PyObject *result;

  if (!PyArg_ParseTuple(args, "O|ii", &cap, &max_len, &timeout_ms))
    return NULL;

  conn = PyCapsule_GetPointer(cap, CAPSULE_TCP);
  if (!conn)
    return NULL;

  buf = malloc(max_len);
  if (!buf) {
    PyErr_NoMemory();
    return NULL;
  }

  n = net_tcp_recv(conn, buf, max_len, timeout_ms);
  if (n < 0) {
    free(buf);
    PyErr_SetString(PyExc_RuntimeError, "tcp_recv failed");
    return NULL;
  }
  if (n == 0) {           /* timeout or peer closed */
    free(buf);
    Py_RETURN_NONE;
  }

  result = PyBytes_FromStringAndSize((char *)buf, n);
  free(buf);
  return result;
}

/* npifuzz.tcp_close(tcp_conn_handle) */
static PyObject *
py_tcp_close(PyObject *self, PyObject *args)
{
  PyObject *cap;
  net_tcp_conn_t *conn;

  if (!PyArg_ParseTuple(args, "O", &cap))
    return NULL;

  conn = PyCapsule_GetPointer(cap, CAPSULE_TCP);
  if (!conn)
    return NULL;

  net_tcp_close(conn);
  PyCapsule_SetDestructor(cap, NULL);
  PyCapsule_SetPointer(cap, NULL);

  Py_RETURN_NONE;
}

/* ================================================================== */
/* Console functions                                                   */
/* ================================================================== */

/* npifuzz.console_create(level, buffered, num_lines) -> console_handle */
static PyObject *
py_console_create(PyObject *self, PyObject *args)
{
  int level = DB_LOG_LEVEL_LOW;
  int buffered = 0;
  int num_lines = 128;
  struct console_handler *con;

  if (!PyArg_ParseTuple(args, "|iii", &level, &buffered, &num_lines))
    return NULL;

  con = malloc(sizeof(*con));
  if (!con) {
    PyErr_NoMemory();
    return NULL;
  }

  if (console_initialise(con, level, buffered, num_lines) != NPIF_OK) {
    free(con);
    PyErr_SetString(PyExc_RuntimeError, "console_initialise failed");
    return NULL;
  }

  return PyCapsule_New(con, CAPSULE_CONSOLE, capsule_console_destructor);
}

/* npifuzz.console_free(console_handle) */
static PyObject *
py_console_free(PyObject *self, PyObject *args)
{
  PyObject *cap;
  struct console_handler *con;

  if (!PyArg_ParseTuple(args, "O", &cap))
    return NULL;

  con = PyCapsule_GetPointer(cap, CAPSULE_CONSOLE);
  if (!con)
    return NULL;

  console_free(con);
  free(con);
  PyCapsule_SetDestructor(cap, NULL);
  PyCapsule_SetPointer(cap, NULL);

  Py_RETURN_NONE;
}

/* npifuzz.console_print(console_handle, level, message) */
static PyObject *
py_console_print(PyObject *self, PyObject *args)
{
  PyObject *cap;
  int level;
  char *msg;
  struct console_handler *con;

  if (!PyArg_ParseTuple(args, "Ois", &cap, &level, &msg))
    return NULL;

  con = PyCapsule_GetPointer(cap, CAPSULE_CONSOLE);
  if (!con)
    return NULL;

  console_print(con, level, "%s", msg);

  Py_RETURN_NONE;
}

/* ================================================================== */
/* Module definition                                                   */
/* ================================================================== */

static PyMethodDef npifuzz_methods[] = {
  /* DB */
  { "db_create",          py_db_create,          METH_VARARGS,
    "db_create([approx, reorder, gc]) -> db_handle\n"
    "Create a DB_Manager. approx/reorder/gc default to ON." },
  { "db_free",            py_db_free,            METH_VARARGS,
    "db_free(db_handle) -- release the DB_Manager" },
  { "db_load",            py_db_load,            METH_VARARGS,
    "db_load(db_handle, path) -- load database from file" },
  { "db_save",            py_db_save,            METH_VARARGS,
    "db_save(db_handle, path) -- save database to file" },
  { "db_init_bytes",      py_db_init_bytes,      METH_VARARGS,
    "db_init_bytes(db_handle, num_bytes) -- initialise BDD byte variables" },
  { "db_build_from_pcap",      py_db_build_from_pcap,      METH_VARARGS,
    "db_build_from_pcap(db_handle, pkt_handle) -- build DB from packet list" },
  { "db_build_bytes_from_pkt", py_db_build_bytes_from_pkt, METH_VARARGS,
    "db_build_bytes_from_pkt(db_handle, bytes_data) -> node_handle\n"
    "Build a BDD cube for a single packet (bytes/bytearray)." },
  { "db_nodes_add_cube",       py_db_nodes_add_cube,       METH_VARARGS,
    "db_nodes_add_cube(db_handle, node_handle) -- OR a packet cube into the DB" },
  { "db_count_nodes",          py_db_count_nodes,          METH_VARARGS,
    "db_count_nodes(db_handle) -> (total, shared)" },
  { "db_reorder",         py_db_reorder,         METH_VARARGS,
    "db_reorder(db_handle[, level]) -- run variable reordering" },
  { "db_approximate",     py_db_approximate,     METH_VARARGS,
    "db_approximate(db_handle[, algo, quality]) -- apply approximation" },

  /* Packets */
  { "pkt_create",         py_pkt_create,         METH_NOARGS,
    "pkt_create() -> pkt_handle" },
  { "pkt_free",           py_pkt_free,           METH_VARARGS,
    "pkt_free(pkt_handle)" },
  { "pkt_add",            py_pkt_add,            METH_VARARGS,
    "pkt_add(pkt_handle, bytes_data) -- add a raw packet (bytes/bytearray)" },
  { "pkt_read_pcap",      py_pkt_read_pcap,      METH_VARARGS,
    "pkt_read_pcap(pkt_handle, path[, layer_offset, max_pkts])" },
  { "pkt_read_live",      py_pkt_read_live,      METH_VARARGS,
    "pkt_read_live(pkt_handle, iface[, layer_offset, max_pkts, timeout_ms])" },
  { "pkt_send_raw",       py_pkt_send_raw,       METH_VARARGS,
    "pkt_send_raw(iface, bytes_data) -- inject a raw packet on iface" },

  /* Layer offset helpers */
  { "layer_offset",       py_layer_offset,       METH_VARARGS,
    "layer_offset(spec) -> int\n"
    "Resolve a named layer spec to a byte offset.\n"
    "Accepts slash-separated tokens (eth/ip/udp) or presets (udp, tcp, dns)." },

  /* UDP / TCP socket sending */
  { "net_send_udp",       py_net_send_udp,       METH_VARARGS,
    "net_send_udp(host, port, bytes_data)" },
  { "tcp_connect",        py_tcp_connect,        METH_VARARGS,
    "tcp_connect(host, port) -> tcp_conn_handle" },
  { "tcp_send",           py_tcp_send,           METH_VARARGS,
    "tcp_send(tcp_conn_handle, bytes_data)" },
  { "tcp_recv",           py_tcp_recv,           METH_VARARGS,
    "tcp_recv(tcp_conn_handle[, max_len, timeout_ms]) -> bytes or None" },
  { "tcp_close",          py_tcp_close,          METH_VARARGS,
    "tcp_close(tcp_conn_handle)" },

  /* Console */
  { "console_create",     py_console_create,     METH_VARARGS,
    "console_create([level, buffered, num_lines]) -> console_handle" },
  { "console_free",       py_console_free,       METH_VARARGS,
    "console_free(console_handle)" },
  { "console_print",      py_console_print,      METH_VARARGS,
    "console_print(console_handle, level, message)" },

  { NULL, NULL, 0, NULL }
};

static struct PyModuleDef npifuzz_module = {
  PyModuleDef_HEAD_INIT,
  "npifuzz",
  "npifuzz BDD protocol analysis and fuzzing bindings",
  -1,
  npifuzz_methods
};

PyMODINIT_FUNC
PyInit_npifuzz(void)
{
  PyObject *m = PyModule_Create(&npifuzz_module);
  if (!m)
    return NULL;

  /* Approximation algorithm constants */
  PyModule_AddIntConstant(m, "APPROX_SHORTPRIME",  NPI_APPROX_SHORTPRIME);
  PyModule_AddIntConstant(m, "APPROX_RANDOMPRIME",  NPI_APPROX_RANDOMPRIME);
  PyModule_AddIntConstant(m, "APPROX_KPRIME",       NPI_APPROX_KPRIME);

  /* Log level constants */
  PyModule_AddIntConstant(m, "LOG_NONE", DB_LOG_LEVEL_NONE);
  PyModule_AddIntConstant(m, "LOG_LOW",  DB_LOG_LEVEL_LOW);
  PyModule_AddIntConstant(m, "LOG_ALL",  DB_LOG_LEVEL_ALL);

  return m;
}

/* ================================================================== */
/* C-level interface called from npifuzz.c                             */
/* ================================================================== */

int
py_initialise(char *progname)
{
  wchar_t *wname = Py_DecodeLocale(progname, NULL);
  if (wname) {
    Py_SetProgramName(wname);
    PyMem_RawFree(wname);
  }

  if (PyImport_AppendInittab("npifuzz", &PyInit_npifuzz) == -1)
    return NPIF_ERR;

  Py_Initialize();
  py_init = true;

  return NPIF_OK;
}

int
py_run_script(const char *script_path)
{
  FILE *f;
  int result;

  if (!py_init)
    return NPIF_ERR;

  f = fopen(script_path, "r");
  if (!f) {
    warning("py_run_script: cannot open '%s'\n", script_path);
    return NPIF_ERR;
  }

  result = PyRun_SimpleFile(f, script_path);
  fclose(f);

  return (result == 0 ? NPIF_OK : NPIF_ERR);
}

void
py_free(void)
{
  if (py_init) {
    Py_Finalize();
    py_init = false;
  }
}
