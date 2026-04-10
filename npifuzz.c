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
#ifdef HAVE_GETOPT_H
# include <getopt.h>
#endif
#ifdef HAVE_INTTYPES_H
# include <inttypes.h>
#endif
#include <time.h>
#include <signal.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>

#include "common.h"
#include "db.h"
#include "net.h"

#ifdef ENABLE_PYTHON
# include "py-handler.h"
#endif
#ifdef ENABLE_LUA
# include "lua-handler.h"
#endif

#include "npifuzz.h"

/* global variables */
char *arg_progname;             /* program name   */

/* static variables */
#ifdef HAVE_GETOPT_LONG
static const struct option npifuzz_options[] = {
  {"pcap-file", required_argument, 0, 'f'},   /* pcap file      */
  {"db", required_argument, 0, 'D'},          /* database file  */
  {"out-db", required_argument, 0, 'o'},      /* output database file  */
  {"layer-offset", required_argument, 0, 'l'},  /* layer offset in bytes */
  {"layer-name",   required_argument, 0, 'L'},  /* layer offset by name  */
  {"no-auto-reorder", no_argument, 0, 'R'},     /* automatic variable
                                                 * reordering */
  {"no-auto-garbage", no_argument, 0, 'G'},     /* automatic garbage
                                                 * collection  */
  {"script", required_argument, 0, 'S'},      /* scripting support */
  {"version", no_argument, 0, 'V'},   /* version        */
  {"verbose", no_argument, 0, 'v'},   /* verbose output */
  {"help", no_argument, 0, 'h'},      /* print usage    */
  {NULL, 0, 0, 0}
};
#endif

/* static argument variables */
static int arg_pcap_file;
static char arg_pcap_filename[MAX_ARGSIZE];
static int arg_db_file;
static char arg_db_filename[MAX_ARGSIZE];
static int arg_outdb_file;
static char arg_outdb_filename[MAX_ARGSIZE];
static int arg_layeroffset;
static int arg_maxpcappackets;
static int arg_autoreorder;
static int arg_autogarbage;
static int arg_verbose;
static int arg_script;
static char arg_script_filename[MAX_ARGSIZE];

static void
print_usage(char **argv)
{
  fprintf(stdout, "Usage: %s [db options] [options]\n\n", argv[0]);
  fprintf(stdout,
#ifdef HAVE_GETOPT_LONG
          "[db options]\n"
          "-f --pcap-file\t\tspecify pcap file to load\n"
          "-D --db\t\t\tspecify database file to load\n"
          "-o --out-db\t\tspecify output database file\n"
          "-l --layer-offset\toffset in bytes to the layer to be analysed\n"
          "\t\t\t[default: %d-bytes]\n"
          "-L --layer-name\t\tnamed layer offset (e.g. udp, tcp, dns, eth/ip/udp)\n"
          "-m --max-packets\tmaximum packets to read from the pcap file\n"
          "\t\t\t[default: %d (-1: unlimited)]\n"
          "-R --no-auto-reorder\tdisable automatic variable reordering\n"
          "\t\t\t[not recommended]\n"
          "-G --no-auto-garbage\tdisable automatic garbage collection\n"
          "\t\t\t[not recommended]\n\n"

          "[options]\n"
          "-S --script\t\trun Python (.py) or Lua (.lua) script\n"
          "-V --version\t\tprint version information\n"
          "-v --verbose\t\tverbose output\n"
          "-h --help\t\tprint this message\n"
#else
          "[db options]\n"
          "-f\t\tspecify pcap file to load\n"
          "-D\t\tspecify database file to load\n"
          "-o\t\tspecify output database file\n"
          "-l\t\toffset in bytes to the layer to be analysed\n"
          "\t\t[default: %d-bytes]\n"
          "-L\t\tnamed layer offset (e.g. udp, tcp, eth/ip/udp)\n"
          "-m\t\tmaximum packets to read from the pcap file\n"
          "\t\t[default: %d (-1: unlimited)]\n"
          "-R\t\tdisable automatic variable reordering [not recommended]\n"
          "-G\t\tdisable automatic garbage collection [not recommended]\n\n"

          "[options]\n"
          "-S\t\trun Python (.py) or Lua (.lua) script\n"
          "-V\t\tprint version information\n"
          "-v\t\tverbose output\n"
          "-h\t\tprint this message\n"
#endif
    , NPIFUZZ_DEFLAYEROFFSET, NPIFUZZ_DEFMAXPCAPPKTS);
}

static void
parse_args(int argc, char **argv)
{
  extern char *optarg;
  char *opt_tmp;
  int ch, opt_len;

  if (argc <= 1) {
    print_usage(argv);
    exit(EXIT_SUCCESS);
  }
  /* initialise argument globals */
  arg_progname = argv[0];

  arg_pcap_file = 0;
  memset(arg_pcap_filename, 0, sizeof arg_pcap_filename);
  arg_db_file = 0;
  memset(arg_db_filename, 0, sizeof arg_db_filename);

  arg_layeroffset = NPIFUZZ_DEFLAYEROFFSET;
  arg_maxpcappackets = NPIFUZZ_DEFMAXPCAPPKTS;
  arg_autoreorder = NPIFUZZ_DEFREORDER;
  arg_autogarbage = NPIFUZZ_DEFGARBAGE;
  arg_verbose = DB_LOG_LEVEL_NONE;
  arg_script = 0;
  memset(arg_script_filename, 0, sizeof arg_script_filename);

#ifndef HAVE_GETOPT_LONG
  while ((ch = getopt(argc, argv, "f:D:o:l:L:m:S:RGVvh")) != -1)
#else
  while ((ch = getopt_long(argc, argv, "f:D:o:l:L:m:S:RGVvh", npifuzz_options,
                           NULL)) != -1)
#endif
  {
    switch (ch) {
    case 'f':
      opt_len = strlen(optarg);
      if (opt_len > sizeof arg_pcap_filename - 1) {
        warning("%s: pcap file name to long (>%d-bytes)\n",
                arg_progname, sizeof arg_pcap_filename);
        goto failed;
      }
      arg_pcap_file = 1;
      strncpy(arg_pcap_filename, optarg, sizeof arg_pcap_filename - 1);
      arg_pcap_filename[sizeof arg_pcap_filename - 1] = '\0';
      break;

    case 'D':
      opt_len = strlen(optarg);
      if (opt_len > sizeof arg_db_filename - 1) {
        warning("%s: database file name to long (>%d-bytes)\n",
                arg_progname, sizeof arg_db_filename);
        goto failed;
      }
      arg_db_file = 1;
      strncpy(arg_db_filename, optarg, sizeof arg_db_filename - 1);
      arg_db_filename[sizeof arg_db_filename - 1] = '\0';
      break;

    case 'o':
      opt_len = strlen(optarg);
      if (opt_len > sizeof arg_outdb_filename - 1) {
        warning("%s: database file name to long (>%d-bytes)\n",
                arg_progname, sizeof arg_db_filename);
        goto failed;
      }
      arg_outdb_file = 1;
      strncpy(arg_outdb_filename, optarg, sizeof arg_outdb_filename - 1);
      arg_outdb_filename[sizeof arg_outdb_filename - 1] = '\0';
      break;

    case 'l':
      arg_layeroffset = strtol(optarg, &opt_tmp, 10);
      if (optarg[0] == '+' || optarg[0] == '-' || *opt_tmp != '\0') {
        warning("%s: invalid layer offset\n", arg_progname);
        goto failed;
      }
      break;

    case 'L': {
      int lo = net_layer_offset(optarg);
      if (lo == NPIF_ERR) {
        warning("%s: unknown layer name '%s'\n", arg_progname, optarg);
        goto failed;
      }
      arg_layeroffset = lo;
      break;
    }

    case 'm':
      arg_maxpcappackets = strtol(optarg, &opt_tmp, 10);
      if (optarg[0] == '+' || optarg[0] == '-' || *opt_tmp != '\0') {
        warning("%s: invalid layer offset\n", arg_progname);
        goto failed;
      }
      break;

    case 'S':
      opt_len = strlen(optarg);
      if (opt_len > sizeof arg_script_filename - 1) {
        warning("%s: script file name too long (>%d-bytes)\n",
                arg_progname, (int)(sizeof arg_script_filename));
        goto failed;
      }
      arg_script = 1;
      strncpy(arg_script_filename, optarg, sizeof arg_script_filename - 1);
      arg_script_filename[sizeof arg_script_filename - 1] = '\0';
      break;

    case 'R':
      arg_autoreorder = DB_REORDER_OFF;
      break;
    case 'G':
      arg_autogarbage = DB_GARBAGE_OFF;
      break;
    case 'V':
      exit(EXIT_SUCCESS);
      break;
    case 'v':
      arg_verbose++;
      break;
    case 'h':
      print_usage(argv);
    default:
      exit(EXIT_FAILURE);
    }
  }

  return;

failed:
  /* at least one argument is incorrect.. */
  fatal("Try `%s -h' for more information\n", arg_progname);
}

static void
npifuzz_handle_signal(int signum)
{
  static int count = 0;

  if (count++ == 0)
    warning("%s: received, again to close...\n",
            signum == SIGHUP ? "SIGHUP" : "SIGINT");
  else {
    warning("%s: received, closing...\n",
            signum == SIGHUP ? "SIGHUP" : "SIGINT");

    exit(EXIT_SUCCESS);
  }
}

int
main(int argc, char **argv)
{
  char *filen, pcap_errbuf[PCAP_ERRBUF_SIZE];
  struct DB_Manager *Manager;
  int result;

  /* print the header and parse the arguments */
  print_header();
  parse_args(argc, argv);

  signal(SIGHUP, npifuzz_handle_signal);
  signal(SIGINT, npifuzz_handle_signal);

  /* scripting mode: delegate to Python or Lua interpreter */
  if (arg_script) {
    const char *ext = strrchr(arg_script_filename, '.');
    int script_result = NPIF_ERR;

    if (ext == NULL) {
      fatal("%s: cannot determine script type from filename '%s' "
            "(expected .py or .lua extension)\n",
            arg_progname, arg_script_filename);
    }

#ifdef ENABLE_PYTHON
    if (strcmp(ext, ".py") == 0) {
      if (py_initialise(arg_progname) != NPIF_OK)
        fatal("%s: failed to initialise Python interpreter\n", arg_progname);
      script_result = py_run_script(arg_script_filename);
      py_free();
      return (script_result == NPIF_OK ? EXIT_SUCCESS : EXIT_FAILURE);
    }
#endif

#ifdef ENABLE_LUA
    if (strcmp(ext, ".lua") == 0) {
      if (lua_handler_initialise(arg_progname) != NPIF_OK)
        fatal("%s: failed to initialise Lua interpreter\n", arg_progname);
      script_result = lua_handler_run_script(arg_script_filename);
      lua_handler_free();
      return (script_result == NPIF_OK ? EXIT_SUCCESS : EXIT_FAILURE);
    }
#endif

    fatal("%s: unsupported script extension '%s' "
          "(built with: "
#ifdef ENABLE_PYTHON
          "python "
#endif
#ifdef ENABLE_LUA
          "lua"
#endif
          ")\n",
          arg_progname, ext);
  }

  filen = arg_pcap_filename;

  /* initialise the database */
  Manager = DB_Initialise(DB_APPROX_ON,   /* approximation */
                          arg_autoreorder, arg_autogarbage);
  if (Manager == NULL)
    fatal("%s: failed to initialise the database manager\n",
          arg_progname);

  /* set database filename */
  if (arg_db_file)
    DB_SetFilename(Manager, arg_db_filename);

  /* read in an already existing database */
  if (arg_db_file) {
    FILE *db_file;
    char *filen;

    filen = arg_db_filename;
    if ((db_file = fopen(filen, "r")) == NULL)
      fatal("%s: failed opening database file '%s' for input\n",
            arg_progname, filen);

    fprintf(stdout, "[%s] loading database from file: %s... ",
            __FUNCTION__, filen);

    if (DB_ReadFile(Manager, db_file) != NPIF_OK)
      warning("%s: failed reading database from file\n",
              arg_progname);

    fprintf(stdout, "done\n");
    fclose(db_file);
  }

  if (arg_pcap_file) {
    struct pkthead *pkt_head;
    pcap_t *pcap_handle;

    fprintf(stdout, "[db_build] loading pcap file\n");

    if ((pcap_handle = pcap_open_offline(filen, pcap_errbuf)) == NULL)
      fatal("%s: pcap_fopen_offline: failed opening/reading pcap file '%s'\n",
            arg_progname, filen);

    pkt_head = net_pkthead_init();

    result = net_read_pkts_pcap_file(pcap_handle, pkt_head, arg_layeroffset,
                                     arg_maxpcappackets);
    if (result != NPIF_OK)
      fatal("%s: failed reading packet data from pcap file '%s'\n",
            arg_progname, filen);

    pcap_close(pcap_handle);

    fprintf(stdout, "[db_build] buffered %d packets [%d-bytes]\n",
            pkt_head->npkts, pkt_head->nbytes);

    /* build the database */
    fprintf(stdout, "[db_build] building database\n");

    DB_Build_FromPcap(Manager, pkt_head);

    net_pktlist_free(pkt_head->list);
    net_pkthead_free(pkt_head);
  }

  fprintf(stdout, "[db_build] database is %d nodes large\n", Cudd_DagSize(Manager->DB_nodes[0].node));
  fprintf(stdout, "[db_build] database is %d variables\n", Cudd_SupportSize(Manager->Cudd_mgr, Manager->DB_nodes[0].node));
  fprintf(stdout, "[db_build] node has %lf-paths\n", Cudd_CountPath(Manager->DB_nodes[0].node));

  fprintf(stdout, "[db_build] finished building database\n\n");

  if (arg_outdb_file) {
    FILE *db_file;
    char *filen;

    filen = arg_outdb_filename;
    if ((db_file = fopen(filen, "w")) == NULL)
      fatal("%s: failed opening database file '%s' for output\n",
            arg_progname, filen);

    if (DB_WriteFile(Manager, db_file) != NPIF_OK)
      warning("%s: failed saving database to file!\n",
              arg_progname);

    fclose(db_file);
  }

  return (EXIT_SUCCESS);
}
