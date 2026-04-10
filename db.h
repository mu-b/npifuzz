/*
 * Copyright (C) 2008 - Neil Kettle
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version 2
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
 */

#ifndef _DB_H
#define _DB_H

#include <limits.h>

#include "cudd.h"

#include "net.h"

/* options values */
#define DB_APPROX_OFF       0
#define DB_APPROX_ON        1
#define DB_REORDER_OFF      0
#define DB_REORDER_ON       1
#define DB_GARBAGE_OFF      0
#define DB_GARBAGE_ON       1
#define DB_LOG_LEVEL_NONE   0
#define DB_LOG_LEVEL_LOW    1
#define DB_LOG_LEVEL_ALL    2

/* data structure values */
#define NET_MAX_BYTE_VARS   8
#define DB_MAX_NODES        8

/* CUDD library values */
#define CUDD_DEFAULT_VARS   (128*8)

/* approximation algos */
typedef enum {
  NPI_APPROX_SHORTPRIME,
  NPI_APPROX_RANDOMPRIME,
  NPI_APPROX_KPRIME
} ApproximationType;

typedef DdNode *(*ApproxFunc)(DdManager *, DdNode *, void *);

/* compression algos */
typedef enum {
  NPI_COMPRESS_SIFT = 1,
  NPI_COMPRESS_SIFT_GROUP = 1 << 1,
  NPI_COMPRESS_SIFT_SYMM = 1 << 2,
  NPI_COMPRESS_WINDOW = 1 << 3,
  NPI_COMPRESS_LINEAR = 1 << 4,
  NPI_COMPRESS_RANDOM = 1 << 5,

  NPI_COMPRESS_MAX = 1 << 6,
} CompressType;

struct DB_Byte {
  int numVars;
  DdNode *bits[NET_MAX_BYTE_VARS];
};

typedef struct db_byte db_byte_t;

struct DB_Node {
  DdNode *node;

  /* is this node an approximation? */
  char is_approx : 1;
  char over_approx : 1;
};

typedef struct db_nodes db_nodes_t;

struct DB_Manager {
  /* database */
  DdManager *Cudd_mgr;

  /* cached variables */
  int      Cudd_numVars;
  DdNode **Cudd_vars;
  struct DB_Byte *Cudd_bytes;

  DdNode  *Cudd_one;
  DdNode  *Cudd_zero;

  /* the database nodes */
  int DB_numNodes;
  struct DB_Node DB_nodes[DB_MAX_NODES];

  char DB_fileName[PATH_MAX];

  /* options  */
  char enable_approx      : 1;
  char enable_autoreorder : 1;
  char enable_autogarbage : 1;
  int enabled_reorder_algos;
};

/* functions */

void DB_Free(struct DB_Manager *Manager);
struct DB_Manager *DB_Initialise(int approx, int autoreorder, int autogarbage);
void DB_SetFilename(struct DB_Manager *Manager, const char *fileName);

int DB_CountNodes(struct DB_Manager *Manager, int *totalNodes, int *totalSharedNodes);
void DB_DisableReordering(struct DB_Manager *Manager);
void DB_EnableReordering(struct DB_Manager *Manager, Cudd_ReorderingType method);
void DB_SetReorderingAlgos(struct DB_Manager *Manager, const int algoTypes);
void DB_ReorderVariables(struct DB_Manager *Manager, const int level);
void DB_ReorderVariablesWithAlgo(struct DB_Manager *Manager, const int algo);
void DB_ReorderVariablesHueristic(struct DB_Manager *Manager, int *terminate);
int DB_ParseReorderTypes(const char *algoString, int *types);

void DB_ApproximateFunctions(struct DB_Manager *Manager, ApproximationType algo,
                             const int quality);

int DB_WriteFile(struct DB_Manager *Manager, FILE *filen);
int DB_SaveFile(struct DB_Manager *Manager);

int DB_ReadFile(struct DB_Manager *Manager, FILE *filen);
int DB_LoadFile(struct DB_Manager *Manager);

void DB_InitByte(struct DB_Manager *Manager, int byteIndex, int numVars);
int DB_InitVariables(struct DB_Manager *Manager, int numVars);
int DB_InitBytes(struct DB_Manager *Manager, int numBytes);
DdNode *DB_Build_ByteFromChar(struct DB_Manager *Manager, int byteIndex,
                              unsigned char byteChar);
DdNode *DB_Build_BytesFromPkt(struct DB_Manager *Manager,
                               const unsigned char *pbuf, int pbuf_len);
int DB_NodesAddCube(struct DB_Manager *Manager, DdNode *cube);
int DB_Build_FromPcap(struct DB_Manager *Manager, struct pkthead *pkt_head);

#endif
