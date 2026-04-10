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

#include "npifuzz.h"

/* global variables */
char *arg_progname;             /* program name   */

/* static variables */
#ifdef HAVE_GETOPT_LONG
static const struct option npifuzz_options[] = {
  {"db", required_argument, 0, 'D'},        /* database file          */
  {"db-out", required_argument, 0, 'o'},    /* output database file   */
  {"level", required_argument, 0, 'l'},     /* reorder level          */
  {"no-auto-garbage", no_argument, 0, 'G'},     /* automatic garbage
                                                 * collection         */
  {"version", no_argument, 0, 'V'},   /* version        */
  {"verbose", no_argument, 0, 'v'},   /* verbose output */
  {"help", no_argument, 0, 'h'},      /* print usage    */
  {NULL, 0, 0, 0}
};
#endif

/* static argument variables */
static int arg_db_file;
static int arg_db_out_file;
static char arg_db_filename[MAX_ARGSIZE];
static char arg_db_out_filename[MAX_ARGSIZE];
static int arg_reorderlevel;
static int arg_autogarbage;
static int arg_verbose;

static void
print_usage(char **argv)
{
  fprintf(stdout, "Usage: %s [db options] [options]\n\n", argv[0]);
  fprintf(stdout,
#ifdef HAVE_GETOPT_LONG
          "[db options]\n"
          "-D --db\t\t\tspecify database file to load\n"
          "-o --db-out\t\tspecify database file to output\n"
          "-l --level\t\tspecify reorder level to attempt\n"
          "-G --no-auto-garbage\tdisable automatic garbage collection\n"
          "\t\t\t[not recommended]\n\n"

          "[options]\n"
          "-V --version\t\tprint version information\n"
          "-v --verbose\t\tverbose output\n"
          "-h --help\t\tprint this message\n"
#else
          "[db options]\n"
          "-D\t\tspecify database file to load\n"
          "-o --db-out\t\t\tspecify database file to output\n"
          "-l\t\tspecify reorder level to attempt\n"
          "-G\t\tdisable automatic garbage collection [not recommended]\n\n"

          "[options]\n"
          "-V\t\tprint version information\n"
          "-v\t\tverbose output\n"
          "-h\t\tprint this message\n"
#endif
    );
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

  arg_db_file = arg_db_out_file = 0;
  memset(arg_db_filename, 0, sizeof arg_db_filename);
  memset(arg_db_out_filename, 0, sizeof arg_db_out_filename);

  arg_reorderlevel = 1;
  arg_autogarbage = NPIFUZZ_DEFGARBAGE;
  arg_verbose = DB_LOG_LEVEL_NONE;

#ifndef HAVE_GETOPT_LONG
  while ((ch = getopt(argc, argv, "D:o:l:GVvh")) != -1)
#else
  while ((ch = getopt_long(argc, argv, "D:o:l:GVvh", npifuzz_options,
                           NULL)) != -1)
#endif
  {
    switch (ch) {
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
      if (opt_len > sizeof arg_db_out_filename - 1) {
        warning("%s: database file name to long (>%d-bytes)\n",
                arg_progname, sizeof arg_db_out_filename);
        goto failed;
      }
      arg_db_out_file = 1;
      strncpy(arg_db_out_filename, optarg, sizeof arg_db_out_filename - 1);
      arg_db_out_filename[sizeof arg_db_out_filename - 1] = '\0';
      break;

    case 'l':
      arg_reorderlevel = strtol(optarg, &opt_tmp, 10);
      if (optarg[0] == '+' || optarg[0] == '-' || *opt_tmp != '\0') {
        warning("%s: invalid reorder level\n", arg_progname);
        goto failed;
      }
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

  if (arg_db_file == 0) {
    warning("%s: database file name not specified\n", arg_progname);
    goto failed;
  }


  if (arg_db_out_file != 0)
    if (!strcmp(arg_db_filename, arg_db_out_filename)) {
      warning("%s: input and output database are the same filename "
              "(don't specify the \'-o\' option)\n", arg_progname);
      goto failed;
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
  struct DB_Manager *Manager;
  int result;

  /* print the header and parse the arguments */
  print_header();
  parse_args(argc, argv);

  signal(SIGHUP, npifuzz_handle_signal);
  signal(SIGINT, npifuzz_handle_signal);

  /* initialise the database */
  Manager = DB_Initialise(DB_APPROX_OFF,   /* approximation */
                          DB_REORDER_OFF, arg_autogarbage);
  if (Manager == NULL)
    fatal("%s: failed to initialise the database manager\n",
          arg_progname);

#ifdef DEBUG_ASSERT
  assert(arg_db_file);
#endif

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

  int totalNodes, totalSharedNodes;
  result = DB_CountNodes(Manager, &totalNodes, &totalSharedNodes);
  fprintf(stdout, "[%s] database has %d-%s, %d-nodes [%.2f-nodes/root]\n",
          __FUNCTION__, Manager->DB_numNodes,
          Manager->DB_numNodes > 1 ? "roots" : "root",
          totalSharedNodes, ((float) totalSharedNodes) / Manager->DB_numNodes);

  fprintf(stdout, "[%s] finished building database\n\n", __FUNCTION__);

  DB_ApproximateFunctions(Manager, 0, 0);

  fprintf(stdout, "[%s] reordering completed\n\n", __FUNCTION__);

  result = DB_CountNodes(Manager, &totalNodes, &totalSharedNodes);
  fprintf(stdout, "[%s] database has %d-%s, %d-nodes [%.2f-nodes/root]\n",
          __FUNCTION__, Manager->DB_numNodes,
          Manager->DB_numNodes > 1 ? "roots" : "root",
          totalNodes, ((float) totalNodes) / Manager->DB_numNodes);

  if (arg_db_file || arg_db_out_file) {
    FILE *db_file;
    char *filen;

    filen = arg_db_out_file ? arg_db_out_filename : arg_db_filename;
    if ((db_file = fopen(filen, "w")) == NULL)
      fatal("%s: failed opening database file '%s' for output\n",
            arg_progname, filen);

    if (DB_WriteFile(Manager, db_file) != NPIF_OK)
      warning("%s: failed saving database to file\n",
              arg_progname);

    fclose(db_file);
  }

  return (EXIT_SUCCESS);
}
